#include "LocalHistoryStore.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSqlError>
#include <QSqlQuery>
#include <QStandardPaths>
#include <QUuid>

#include "KeyDerivation.h"
#include "SecureMessage.h"
#include "SecureRandom.h"

#include <cstdint>
#include <exception>

#include <algorithm>
#include <cstring>
#include <utility>

namespace hyro::client {
namespace {
constexpr char kVerifier[] = "HyroGramm local-history verifier v2";
constexpr std::uint32_t kLocalKdfIterations = 150000;
constexpr qsizetype kSaltSize = 16;
constexpr char kLocalDomain[] = "HyroGramm/local-sqlite/v2";

std::span<const std::uint8_t> view(const QByteArray& data) {
    return {reinterpret_cast<const std::uint8_t*>(data.constData()),
            static_cast<std::size_t>(data.size())};
}

QByteArray toQt(const crypto::Bytes& data) {
    return QByteArray(reinterpret_cast<const char*>(data.data()), qsizetype(data.size()));
}

const crypto::MessageOptions kLocalOptions = {
    crypto::CipherId::Camellia, encryptionMethods::CTR, paddingMethods::PKCS7
};
constexpr int kMaxBody = int(AttachmentCodec::maxFileBytes + 4096);

bool fail(QString* error, const QString& description) {
    if (error) *error = description;
    return false;
}

bool validId(const QString& id) {
    static const QRegularExpression pattern(QStringLiteral("^[1-9][0-9]{0,18}$"));
    return pattern.match(id).hasMatch();
}

QByteArray serialized(const StoredMessage& message) {
    return QJsonDocument(QJsonObject{
        {"v", 1}, {"room", message.roomId}, {"id", message.messageId},
        {"author", message.author}, {"text", message.body},
        {"timestamp", message.timestamp}, {"outgoing", message.outgoing},
        {"filename", message.attachmentName}, {"mime", message.attachmentMime}
    }).toJson(QJsonDocument::Compact);
}

bool parseMessage(const QByteArray& plaintext, const QString& roomId,
                  const QString& messageId, StoredMessage* result) {
    QJsonParseError parseError{};
    const auto doc = QJsonDocument::fromJson(plaintext, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) return false;
    const QJsonObject obj = doc.object();
    if (obj.value(QStringLiteral("v")).toInt() != 1 ||
        obj.value(QStringLiteral("room")).toString() != roomId ||
        obj.value(QStringLiteral("id")).toString() != messageId ||
        !obj.value(QStringLiteral("outgoing")).isBool() ||
        !obj.value(QStringLiteral("text")).isString() ||
        !obj.value(QStringLiteral("timestamp")).isString() ||
        !obj.value(QStringLiteral("author")).isString()) return false;
    const QString filename = obj.value(QStringLiteral("filename")).toString();
    const QString mime = obj.value(QStringLiteral("mime")).toString();
    if (filename.isEmpty() != mime.isEmpty() ||
        (!filename.isEmpty() && (!AttachmentCodec::validFilename(filename) ||
                                 !AttachmentCodec::validMime(mime)))) return false;
    if (result) {
        result->roomId = roomId;
        result->messageId = messageId;
        result->author = obj.value(QStringLiteral("author")).toString();
        result->body = obj.value(QStringLiteral("text")).toString();
        result->timestamp = obj.value(QStringLiteral("timestamp")).toString();
        result->outgoing = obj.value(QStringLiteral("outgoing")).toBool();
        result->attachmentName = filename;
        result->attachmentMime = mime;
    }
    return true;
}
} // namespace

LocalHistoryStore::~LocalHistoryStore() { close(); }

bool LocalHistoryStore::isOpen() const noexcept {
    return keyReady_ && database_.isValid() && database_.isOpen();
}

void LocalHistoryStore::close() {
    if (database_.isValid()) database_.close();
    database_ = QSqlDatabase{};
    if (!connectionName_.isEmpty()) {
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
    }
    crypto::secure_erase(key_.data(), key_.size());
    keyReady_ = false;
    accountId_.clear();
    databasePath_.clear();
}

QByteArray LocalHistoryStore::encrypt(const QByteArray& plaintext) const {
    if (!isOpen() || plaintext.isEmpty() || plaintext.size() > kMaxBody) return {};
    try {
        const QByteArray aad(kLocalDomain);
        return toQt(crypto::SecureMessage::seal(view(plaintext), key_,
                                                 kLocalOptions, view(aad)));
    } catch (const std::exception&) {
        return {};
    }
}

bool LocalHistoryStore::decrypt(const QByteArray& ciphertext, QByteArray* plaintext) const {
    if (!isOpen() || !plaintext ||
        ciphertext.size() < qsizetype(crypto::SecureMessage::header_size +
                                     crypto::SecureMessage::tag_size + 16) ||
        ciphertext.size() > kMaxBody + qsizetype(crypto::SecureMessage::header_size +
                                                 crypto::SecureMessage::tag_size + 16))
        return false;
    try {
        const QByteArray aad(kLocalDomain);
        auto opened = crypto::SecureMessage::open(view(ciphertext), key_, view(aad));
        if (opened.options.cipher != kLocalOptions.cipher ||
            opened.options.mode != kLocalOptions.mode ||
            opened.options.padding != kLocalOptions.padding) {
            crypto::secure_erase(opened.plaintext.data(), opened.plaintext.size());
            return false;
        }
        *plaintext = toQt(opened.plaintext);
        crypto::secure_erase(opened.plaintext.data(), opened.plaintext.size());
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool LocalHistoryStore::initializeKey(const QString& password, QString* error) {
    QByteArray salt;
    QByteArray verifier;
    {
        QSqlQuery query(database_);
        if (!query.exec(QStringLiteral("SELECT name, value FROM local_meta WHERE name IN ('salt','verifier')")))
            return fail(error, query.lastError().text());
        while (query.next()) {
            const QString name = query.value(0).toString();
            if (name == QStringLiteral("salt")) salt = query.value(1).toByteArray();
            if (name == QStringLiteral("verifier")) verifier = query.value(1).toByteArray();
        }
    }
    const bool fresh = salt.isEmpty() && verifier.isEmpty();
    if (!fresh && (salt.size() != kSaltSize || verifier.isEmpty()))
        return fail(error, QStringLiteral("Повреждены параметры шифрования локальной истории."));
    if (fresh) {
        try {
            const auto random = crypto::secure_random(kSaltSize);
            salt = toQt(random);
        } catch (const std::exception&) {
            return fail(error, QStringLiteral("Не удалось получить случайную соль."));
        }
    }

    QByteArray utf8 = password.toUtf8();
    try {
        auto derived = crypto::pbkdf2_hmac_sha256(view(utf8), view(salt),
                                                   kLocalKdfIterations, key_.size());
        std::copy(derived.begin(), derived.end(), key_.begin());
        crypto::secure_erase(derived.data(), derived.size());
    } catch (const std::exception&) {
        crypto::secure_erase(utf8.data(), static_cast<std::size_t>(utf8.size()));
        return fail(error, QStringLiteral("Не удалось вывести ключ локальной истории."));
    }
    crypto::secure_erase(utf8.data(), static_cast<std::size_t>(utf8.size()));
    keyReady_ = true;

    if (fresh) {
        const QByteArray encrypted = encrypt(QByteArray(kVerifier));
        if (encrypted.isEmpty()) return fail(error, QStringLiteral("Не удалось зашифровать метаданные."));
        if (!database_.transaction()) return fail(error, database_.lastError().text());
        bool ok = false;
        {
            QSqlQuery query(database_);
            if (query.prepare(QStringLiteral("INSERT INTO local_meta(name, value) VALUES(:name, :value)"))) {
                query.bindValue(QStringLiteral(":name"), QStringLiteral("salt"));
                query.bindValue(QStringLiteral(":value"), salt);
                ok = query.exec();
            }
            if (ok && query.prepare(QStringLiteral("INSERT INTO local_meta(name, value) VALUES(:name, :value)"))) {
                query.bindValue(QStringLiteral(":name"), QStringLiteral("verifier"));
                query.bindValue(QStringLiteral(":value"), encrypted);
                ok = query.exec();
            } else if (ok) ok = false;
            if (!ok && error) *error = query.lastError().text();
        }
        if (!ok) { database_.rollback(); return false; }
        if (!database_.commit()) return fail(error, database_.lastError().text());
    } else {
        QByteArray verified;
        if (!decrypt(verifier, &verified) || verified != QByteArray(kVerifier)) {
            crypto::secure_erase(verified.data(), static_cast<std::size_t>(verified.size()));
            return fail(error, QStringLiteral("Не удалось открыть историю: неправильный пароль или повреждена база."));
        }
        crypto::secure_erase(verified.data(), static_cast<std::size_t>(verified.size()));
    }
    return true;
}

bool LocalHistoryStore::openAccount(const QString& accountId, const QString& password,
                                    QString* error, const QString& baseDirectory) {
    close();
    if (error) error->clear();
    if (!validId(accountId) || password.isEmpty())
        return fail(error, QStringLiteral("Некорректный аккаунт или пустой пароль."));

    const QString directory = baseDirectory.isEmpty()
        ? QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)
        : baseDirectory;
    if (directory.isEmpty() || !QDir().mkpath(directory))
        return fail(error, QStringLiteral("Не удалось создать каталог локальных данных."));

    connectionName_ = QUuid::createUuid().toString(QUuid::WithoutBraces);
    databasePath_ = QDir(directory).filePath(QStringLiteral("history_%1.sqlite").arg(accountId));
    accountId_ = accountId;
    database_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    database_.setDatabaseName(databasePath_);
    database_.setConnectOptions(QStringLiteral("QSQLITE_BUSY_TIMEOUT=5000"));
    if (!database_.open()) {
        const QString description = database_.lastError().text();
        close();
        return fail(error, QStringLiteral("SQLite: ") + description);
    }
    bool created = false;
    {
        QSqlQuery q(database_);
        created = q.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS local_meta(name TEXT PRIMARY KEY, value BLOB NOT NULL)")) &&
            q.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS messages("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
            "room_id TEXT NOT NULL, message_id TEXT NOT NULL, payload BLOB NOT NULL, "
            "UNIQUE(room_id, message_id))")) &&
            q.exec(QStringLiteral(
            "CREATE INDEX IF NOT EXISTS messages_room_seq ON messages(room_id, seq)")) &&
            q.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS attachments("
            "room_id TEXT NOT NULL, message_id TEXT NOT NULL, payload BLOB NOT NULL, "
            "PRIMARY KEY(room_id, message_id))")) &&
            q.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS pending_fragments("
            "room_id TEXT NOT NULL, packet_id TEXT NOT NULL, sender_id TEXT NOT NULL, "
            "fragment_index INTEGER NOT NULL, fragment_total INTEGER NOT NULL, "
            "payload BLOB NOT NULL, "
            "PRIMARY KEY(room_id, packet_id, fragment_index))")) &&
            q.exec(QStringLiteral(
            "CREATE INDEX IF NOT EXISTS pending_fragments_room "
            "ON pending_fragments(room_id, packet_id)"));
        if (!created && error) *error = q.lastError().text();
    }
    if (!created || !initializeKey(password, error)) { close(); return false; }
    return true;
}

bool LocalHistoryStore::save(const StoredMessage& message, bool* inserted, QString* error) {
    if (inserted) *inserted = false;
    if (!isOpen() || !validId(message.roomId) || message.messageId.isEmpty() ||
        message.messageId.size() > 90 || message.body.toUtf8().size() > 131072)
        return fail(error, QStringLiteral("Некорректная запись истории."));
    const QByteArray payload = encrypt(serialized(message));
    if (payload.isEmpty()) return fail(error, QStringLiteral("Не удалось зашифровать историю."));
    {
        QSqlQuery q(database_);
        if (!q.prepare(QStringLiteral(
            "INSERT OR IGNORE INTO messages(room_id, message_id, payload) "
            "VALUES(:room, :id, :payload)"))) return fail(error, q.lastError().text());
        q.bindValue(QStringLiteral(":room"), message.roomId);
        q.bindValue(QStringLiteral(":id"), message.messageId);
        q.bindValue(QStringLiteral(":payload"), payload);
        if (!q.exec()) return fail(error, q.lastError().text());
        if (q.numRowsAffected() == 1) {
            if (inserted) *inserted = true;
            return true;
        }
    }
    // Only acknowledge duplicate transport packets if their local content is
    // identical to the already authenticated and stored record.
    QSqlQuery existing(database_);
    if (!existing.prepare(QStringLiteral("SELECT payload FROM messages WHERE room_id=:room AND message_id=:id")))
        return fail(error, existing.lastError().text());
    existing.bindValue(QStringLiteral(":room"), message.roomId);
    existing.bindValue(QStringLiteral(":id"), message.messageId);
    if (!existing.exec() || !existing.next()) return fail(error, QStringLiteral("История: запись дубликата не найдена."));
    QByteArray oldPlain;
    StoredMessage old;
    if (!decrypt(existing.value(0).toByteArray(), &oldPlain) ||
        !parseMessage(oldPlain, message.roomId, message.messageId, &old))
        return fail(error, QStringLiteral("История: не удалось проверить существующую запись."));
    if (old.author != message.author || old.body != message.body ||
        old.outgoing != message.outgoing ||
        old.attachmentName != message.attachmentName ||
        old.attachmentMime != message.attachmentMime)
        return fail(error, QStringLiteral("История: конфликт идентификатора сообщения."));
    return true;
}

namespace {
QByteArray attachmentBinding(const QString& room, const QString& message) {
    return QByteArray("HYRO-LOCAL-ATT1\n") + room.toUtf8() + '\n' + message.toUtf8() + '\n';
}
}

bool LocalHistoryStore::saveAttachment(const StoredMessage& message,
                                       const AttachmentPayload& attachment,
                                       bool* inserted, QString* error) {
    if (inserted) *inserted = false;
    if (!isOpen() || !AttachmentCodec::validFilename(attachment.filename) ||
        !AttachmentCodec::validMime(attachment.mimeType) ||
        attachment.content.size() > AttachmentCodec::maxFileBytes ||
        message.attachmentName != attachment.filename ||
        message.attachmentMime != attachment.mimeType ||
        message.body != (attachment.caption.isEmpty()
            ? QStringLiteral("📎 ") + attachment.filename : attachment.caption))
        return fail(error, QStringLiteral("Некорректное вложение."));
    const QByteArray plain = attachmentBinding(message.roomId, message.messageId) + attachment.content;
    const QByteArray sealed = encrypt(plain);
    if (sealed.isEmpty()) return fail(error, QStringLiteral("Ошибка шифрования вложения."));
    if (!database_.transaction()) return fail(error, database_.lastError().text());
    bool messageInserted = false;
    if (!save(message, &messageInserted, error)) { database_.rollback(); return false; }
    QSqlQuery q(database_);
    if (!q.prepare(QStringLiteral(
            "INSERT OR IGNORE INTO attachments(room_id, message_id, payload) "
            "VALUES(:room, :message, :payload)"))) {
        database_.rollback(); return fail(error, q.lastError().text());
    }
    q.bindValue(QStringLiteral(":room"), message.roomId);
    q.bindValue(QStringLiteral(":message"), message.messageId);
    q.bindValue(QStringLiteral(":payload"), sealed);
    if (!q.exec()) { database_.rollback(); return fail(error, q.lastError().text()); }
    const bool fileInserted = q.numRowsAffected() == 1;
    if (fileInserted != messageInserted) {
        database_.rollback();
        return fail(error, QStringLiteral("Неконсистентная история вложений."));
    }
    if (!fileInserted) {
        QSqlQuery existing(database_);
        if (!existing.prepare(QStringLiteral(
                "SELECT payload FROM attachments WHERE room_id=:room AND message_id=:message"))) {
            database_.rollback(); return fail(error, existing.lastError().text());
        }
        existing.bindValue(QStringLiteral(":room"), message.roomId);
        existing.bindValue(QStringLiteral(":message"), message.messageId);
        if (!existing.exec() || !existing.next()) {
            database_.rollback(); return fail(error, QStringLiteral("Вложение-дубликат не найдено."));
        }
        QByteArray old;
        if (!decrypt(existing.value(0).toByteArray(), &old) || old != plain) {
            database_.rollback();
            return fail(error, QStringLiteral("Конфликт идентификатора вложения."));
        }
    }
    if (!database_.commit()) {
        database_.rollback(); return fail(error, database_.lastError().text());
    }
    if (inserted) *inserted = messageInserted;
    return true;
}

bool LocalHistoryStore::loadAttachment(const QString& roomId, const QString& messageId,
                                       AttachmentPayload* attachment, QString* error) {
    if (!attachment || !isOpen() || !validId(roomId) || messageId.isEmpty())
        return fail(error, QStringLiteral("Некорректный запрос вложения."));
    QSqlQuery q(database_);
    if (!q.prepare(QStringLiteral(
            "SELECT m.payload, a.payload FROM messages m JOIN attachments a "
            "ON m.room_id=a.room_id AND m.message_id=a.message_id "
            "WHERE m.room_id=:room AND m.message_id=:message")))
        return fail(error, q.lastError().text());
    q.bindValue(QStringLiteral(":room"), roomId);
    q.bindValue(QStringLiteral(":message"), messageId);
    if (!q.exec() || !q.next()) return fail(error, QStringLiteral("Вложение не найдено."));
    QByteArray messagePlain, filePlain;
    StoredMessage message;
    if (!decrypt(q.value(0).toByteArray(), &messagePlain) ||
        !parseMessage(messagePlain, roomId, messageId, &message) ||
        !decrypt(q.value(1).toByteArray(), &filePlain))
        return fail(error, QStringLiteral("Повреждена запись вложения."));
    const QByteArray prefix = attachmentBinding(roomId, messageId);
    if (!filePlain.startsWith(prefix) || message.attachmentName.isEmpty())
        return fail(error, QStringLiteral("Проверка привязки вложения не пройдена."));
    attachment->filename = message.attachmentName;
    attachment->mimeType = message.attachmentMime;
    const QString legacyLabel = QStringLiteral("📎 ") + message.attachmentName;
    attachment->caption = message.body == legacyLabel ? QString() : message.body;
    attachment->content = filePlain.mid(prefix.size());
    if (attachment->content.size() > AttachmentCodec::maxFileBytes) {
        *attachment = {};
        return fail(error, QStringLiteral("Вложение превышает допустимый размер."));
    }
    return true;
}

bool LocalHistoryStore::loadRoom(const QString& roomId, QVector<StoredMessage>* messages,
                                 QString* error) {
    if (!isOpen() || !messages || !validId(roomId))
        return fail(error, QStringLiteral("Некорректный запрос к истории."));
    QSqlQuery q(database_);
    q.setForwardOnly(true);
    if (!q.prepare(QStringLiteral(
        "SELECT message_id, payload FROM messages WHERE room_id=:room ORDER BY seq ASC")))
        return fail(error, q.lastError().text());
    q.bindValue(QStringLiteral(":room"), roomId);
    if (!q.exec()) return fail(error, q.lastError().text());
    QVector<StoredMessage> result;
    while (q.next()) {
        const QString messageId = q.value(0).toString();
        const QByteArray cipher = q.value(1).toByteArray();
        QByteArray plain;
        StoredMessage item;
        if (!decrypt(cipher, &plain) || !parseMessage(plain, roomId, messageId, &item))
            return fail(error, QStringLiteral("Повреждена зашифрованная запись истории (HMAC/данные)."));
        result.push_back(std::move(item));
    }
    *messages = std::move(result);
    return true;
}



namespace {
QByteArray fragmentBinding(const QString& roomId, const StagedFragment& part) {
    return QByteArray("HYRO-PENDING-FRAGMENT-1\n") + roomId.toUtf8() + '\n' +
           part.packetId.toUtf8() + '\n' + part.senderId.toUtf8() + '\n' +
           QByteArray::number(part.index) + '\n' + QByteArray::number(part.total) + '\n';
}
}

bool LocalHistoryStore::stageFragment(const QString& roomId, const StagedFragment& part,
                                      QString* error) {
    if (!isOpen() || !validId(roomId) || !validId(part.senderId) ||
        QUuid(part.packetId).isNull() || part.total < 1 || part.total > 1280 ||
        part.index < 0 || part.index >= part.total || part.ciphertext.isEmpty() ||
        part.ciphertext.size() > 64 * 1024)
        return fail(error, QStringLiteral("Некорректный фрагмент для SQLite."));
    const QByteArray content = fragmentBinding(roomId, part) + part.ciphertext;
    const QByteArray sealed = encrypt(content);
    if (sealed.isEmpty()) return fail(error, QStringLiteral("Ошибка шифрования фрагмента."));
    QSqlQuery query(database_);
    if (!query.prepare(QStringLiteral(
        "INSERT OR IGNORE INTO pending_fragments "
        "(room_id, packet_id, sender_id, fragment_index, fragment_total, payload) "
        "VALUES(:room, :packet, :sender, :idx, :total, :payload)")))
        return fail(error, query.lastError().text());
    query.bindValue(QStringLiteral(":room"), roomId);
    query.bindValue(QStringLiteral(":packet"), part.packetId);
    query.bindValue(QStringLiteral(":sender"), part.senderId);
    query.bindValue(QStringLiteral(":idx"), part.index);
    query.bindValue(QStringLiteral(":total"), part.total);
    query.bindValue(QStringLiteral(":payload"), sealed);
    if (!query.exec()) return fail(error, query.lastError().text());
    if (query.numRowsAffected() == 1) return true;

    // An existing part must be an exact match (packet/index replay protection).
    QSqlQuery old(database_);
    if (!old.prepare(QStringLiteral(
            "SELECT sender_id, fragment_total, payload FROM pending_fragments "
            "WHERE room_id=:room AND packet_id=:packet AND fragment_index=:idx")))
        return fail(error, old.lastError().text());
    old.bindValue(QStringLiteral(":room"), roomId);
    old.bindValue(QStringLiteral(":packet"), part.packetId);
    old.bindValue(QStringLiteral(":idx"), part.index);
    if (!old.exec() || !old.next()) return fail(error, QStringLiteral("Фрагмент не найден."));
    QByteArray decrypted;
    if (old.value(0).toString() != part.senderId || old.value(1).toInt() != part.total ||
        !decrypt(old.value(2).toByteArray(), &decrypted) || decrypted != content)
        return fail(error, QStringLiteral("Конфликт данных повторного фрагмента."));
    return true;
}

bool LocalHistoryStore::loadStagedRoom(const QString& roomId,
                                        QList<StagedFragment>* parts, QString* error) {
    if (!parts || !isOpen() || !validId(roomId))
        return fail(error, QStringLiteral("Некорректный запрос фрагментов."));
    parts->clear();
    QSqlQuery query(database_);
    if (!query.prepare(QStringLiteral(
            "SELECT packet_id, sender_id, fragment_index, fragment_total, payload "
            "FROM pending_fragments WHERE room_id=:room ORDER BY packet_id, fragment_index")))
        return fail(error, query.lastError().text());
    query.bindValue(QStringLiteral(":room"), roomId);
    if (!query.exec()) return fail(error, query.lastError().text());
    while (query.next()) {
        StagedFragment part;
        part.packetId = query.value(0).toString();
        part.senderId = query.value(1).toString();
        part.index = query.value(2).toInt();
        part.total = query.value(3).toInt();
        QByteArray plain;
        if (part.total < 1 || part.total > 1280 || part.index < 0 ||
            part.index >= part.total || QUuid(part.packetId).isNull() ||
            !validId(part.senderId) || !decrypt(query.value(4).toByteArray(), &plain))
            return fail(error, QStringLiteral("Повреждена локальная очередь фрагментов."));
        const QByteArray prefix = fragmentBinding(roomId, part);
        if (!plain.startsWith(prefix) || plain.size() <= prefix.size() ||
            plain.size() - prefix.size() > 64 * 1024)
            return fail(error, QStringLiteral("Нарушена целостность сохранённого фрагмента."));
        part.ciphertext = plain.mid(prefix.size());
        parts->append(std::move(part));
    }
    return true;
}

bool LocalHistoryStore::discardStagedPacket(const QString& roomId,
                                             const QString& packetId, QString* error) {
    if (!isOpen() || !validId(roomId) || QUuid(packetId).isNull())
        return fail(error, QStringLiteral("Некорректный ID пакета."));
    QSqlQuery q(database_);
    if (!q.prepare(QStringLiteral(
            "DELETE FROM pending_fragments WHERE room_id=:room AND packet_id=:packet")))
        return fail(error, q.lastError().text());
    q.bindValue(QStringLiteral(":room"), roomId);
    q.bindValue(QStringLiteral(":packet"), packetId);
    if (!q.exec()) return fail(error, q.lastError().text());
    return true;
}

bool LocalHistoryStore::saveContactEvent(const StoredMessage& message, bool removed,
                                          bool* inserted, QString* error) {
    if (inserted) *inserted = false;
    if (!isOpen() || !database_.transaction())
        return fail(error, QStringLiteral("Не удалось начать транзакцию уведомления."));
    bool newlyInserted = false;
    if (!save(message, &newlyInserted, error) ||
        (removed && newlyInserted && !discardStagedRoom(message.roomId, error))) {
        database_.rollback();
        return false;
    }
    if (!database_.commit()) {
        if (error) *error = database_.lastError().text();
        database_.rollback();
        return false;
    }
    if (inserted) *inserted = newlyInserted;
    return true;
}

bool LocalHistoryStore::discardStagedRoom(const QString& roomId, QString* error) {
    if (!isOpen() || !validId(roomId))
        return fail(error, QStringLiteral("Некорректный ID комнаты."));
    QSqlQuery query(database_);
    if (!query.prepare(QStringLiteral("DELETE FROM pending_fragments WHERE room_id = :room")))
        return fail(error, query.lastError().text());
    query.bindValue(QStringLiteral(":room"), roomId);
    return query.exec() ? true : fail(error, query.lastError().text());
}

} // namespace hyro::client
