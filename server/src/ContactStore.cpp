#include "ContactStore.h"
#include "ContactRules.h"

#include <QFile>
#include <QDateTime>
#include <QJsonObject>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <utility>

namespace hyro::server {
namespace {

QString idString(const QVariant& value) { return QString::number(value.toLongLong()); }

bool applyStatements(QSqlDatabase& db, const QString& filename) {
    QFile file(filename);
    if (!file.open(QIODevice::ReadOnly)) return false;
    if (!db.transaction()) return false;
    for (const QString& statement : QString::fromUtf8(file.readAll()).split(u';', Qt::SkipEmptyParts)) {
        if (statement.trimmed().isEmpty()) continue;
        QSqlQuery query(db);
        if (!query.exec(statement)) {
            db.rollback();
            return false;
        }
    }
    return db.commit();
}

ContactActionResult changeRequest(QSqlDatabase& db, qint64 userId, qint64 requestId,
                                  const QString& sql) {
    QSqlQuery q(db);
    if (!q.prepare(sql)) return ContactActionResult::Failed;
    q.bindValue(QStringLiteral(":me_requested"), userId);
    if (sql.contains(QStringLiteral(":me_low"))) q.bindValue(QStringLiteral(":me_low"), userId);
    if (sql.contains(QStringLiteral(":me_high"))) q.bindValue(QStringLiteral(":me_high"), userId);
    q.bindValue(QStringLiteral(":id"), requestId);
    if (!q.exec()) return ContactActionResult::Failed;
    return q.next() ? ContactActionResult::Done : ContactActionResult::NotFound;
}

} // namespace

ContactStore::ContactStore(QSqlDatabase connection) : db_(std::move(connection)) {}

bool ContactStore::applySchema(const QString& filename) { return applyStatements(db_, filename); }

bool ContactStore::searchUsers(qint64 requesterId, const QString& prefix, QJsonArray* users) {
    if (!users || !validContactSearchPrefix(prefix)) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT id, login FROM users "
        "WHERE id <> :me AND left(login, :prefix_len) = :prefix "
        "ORDER BY login LIMIT 20"))) return false;
    q.bindValue(QStringLiteral(":me"), requesterId);
    q.bindValue(QStringLiteral(":prefix"), prefix);
    q.bindValue(QStringLiteral(":prefix_len"), int(prefix.size()));
    if (!q.exec()) return false;
    QJsonArray found;
    while (q.next()) found.append(QJsonObject{{"id", idString(q.value(0))},
                                            {"login", q.value(1).toString()}});
    *users = found;
    return true;
}

ContactRequestResult ContactStore::sendRequest(qint64 senderId, const QString& recipientLogin,
                                                qint64* requestId) {
    QSqlQuery recipient(db_);
    if (!recipient.prepare(QStringLiteral("SELECT id FROM users WHERE login = :login")))
        return ContactRequestResult::Failed;
    recipient.bindValue(QStringLiteral(":login"), recipientLogin);
    if (!recipient.exec()) return ContactRequestResult::Failed;
    if (!recipient.next()) return ContactRequestResult::RecipientNotFound;
    const qint64 recipientId = recipient.value(0).toLongLong();
    if (senderId == recipientId) return ContactRequestResult::SelfRequest;
    const auto [low, high] = orderedUserIds(senderId, recipientId);

    QSqlQuery insert(db_);
    if (!insert.prepare(QStringLiteral(
        "INSERT INTO contact_links(user_low_id, user_high_id, requested_by, status) "
        "VALUES (:low, :high, :sender, 'pending') "
        "ON CONFLICT (user_low_id, user_high_id) DO NOTHING RETURNING id")))
        return ContactRequestResult::Failed;
    insert.bindValue(QStringLiteral(":low"), low);
    insert.bindValue(QStringLiteral(":high"), high);
    insert.bindValue(QStringLiteral(":sender"), senderId);
    if (!insert.exec()) return ContactRequestResult::Failed;
    if (insert.next()) {
        if (requestId) *requestId = insert.value(0).toLongLong();
        return ContactRequestResult::Created;
    }

    QSqlQuery existing(db_);
    if (!existing.prepare(QStringLiteral(
        "SELECT status, requested_by FROM contact_links "
        "WHERE user_low_id = :low AND user_high_id = :high")))
        return ContactRequestResult::Failed;
    existing.bindValue(QStringLiteral(":low"), low);
    existing.bindValue(QStringLiteral(":high"), high);
    if (!existing.exec() || !existing.next()) return ContactRequestResult::Failed;
    if (existing.value(0).toString() == QStringLiteral("accepted"))
        return ContactRequestResult::AlreadyContacts;
    return existing.value(1).toLongLong() == senderId
        ? ContactRequestResult::AlreadyRequested : ContactRequestResult::IncomingRequestExists;
}

bool ContactStore::listRequests(qint64 userId, QJsonArray* incoming, QJsonArray* outgoing) {
    if (!incoming || !outgoing) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT l.id, l.requested_by, l.created_at, "
        "u.id, u.login "
        "FROM contact_links l "
        "JOIN users u ON u.id = CASE WHEN l.user_low_id = :me_case "
        "THEN l.user_high_id ELSE l.user_low_id END "
        "WHERE l.status = 'pending' AND (l.user_low_id = :me_low OR l.user_high_id = :me_high) "
        "ORDER BY l.created_at DESC, l.id DESC"))) return false;
    q.bindValue(QStringLiteral(":me_case"), userId);
    q.bindValue(QStringLiteral(":me_low"), userId);
    q.bindValue(QStringLiteral(":me_high"), userId);
    if (!q.exec()) return false;
    QJsonArray in, out;
    while (q.next()) {
        QJsonObject entry{{"request_id", idString(q.value(0))},
                          {"user_id", idString(q.value(3))},
                          {"login", q.value(4).toString()},
                          {"created_at", q.value(2).toDateTime().toUTC().toString(Qt::ISODateWithMs)}};
        if (q.value(1).toLongLong() == userId) out.append(entry);
        else in.append(entry);
    }
    *incoming = in;
    *outgoing = out;
    return true;
}

bool ContactStore::listContacts(qint64 userId, QJsonArray* contacts) {
    if (!contacts) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT u.id, u.login, l.accepted_at FROM contact_links l "
        "JOIN users u ON u.id = CASE WHEN l.user_low_id = :me_case "
        "THEN l.user_high_id ELSE l.user_low_id END "
        "WHERE l.status = 'accepted' AND (l.user_low_id = :me_low OR l.user_high_id = :me_high) "
        "ORDER BY u.login"))) return false;
    q.bindValue(QStringLiteral(":me_case"), userId);
    q.bindValue(QStringLiteral(":me_low"), userId);
    q.bindValue(QStringLiteral(":me_high"), userId);
    if (!q.exec()) return false;
    QJsonArray found;
    while (q.next()) found.append(QJsonObject{{"user_id", idString(q.value(0))},
                                            {"login", q.value(1).toString()},
                                            {"accepted_at", q.value(2).toDateTime().toUTC().toString(Qt::ISODateWithMs)}});
    *contacts = found;
    return true;
}

ContactActionResult ContactStore::accept(qint64 userId, qint64 requestId) {
    return changeRequest(db_, userId, requestId, QStringLiteral(
        "UPDATE contact_links SET status = 'accepted', accepted_at = now() "
        "WHERE id = :id AND status = 'pending' AND requested_by <> :me_requested "
        "AND (user_low_id = :me_low OR user_high_id = :me_high) RETURNING id"));
}

ContactActionResult ContactStore::reject(qint64 userId, qint64 requestId) {
    return changeRequest(db_, userId, requestId, QStringLiteral(
        "DELETE FROM contact_links WHERE id = :id AND status = 'pending' "
        "AND requested_by <> :me_requested AND (user_low_id = :me_low OR user_high_id = :me_high) "
        "RETURNING id"));
}

ContactActionResult ContactStore::cancel(qint64 userId, qint64 requestId) {
    return changeRequest(db_, userId, requestId, QStringLiteral(
        "DELETE FROM contact_links WHERE id = :id AND status = 'pending' "
        "AND requested_by = :me_requested RETURNING id"));
}

ContactActionResult ContactStore::remove(qint64 userId, qint64 otherUserId) {
    if (userId == otherUserId || otherUserId <= 0) return ContactActionResult::NotFound;
    const auto [low, high] = orderedUserIds(userId, otherUserId);
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "DELETE FROM contact_links WHERE user_low_id = :low AND user_high_id = :high "
        "AND status = 'accepted' RETURNING id"))) return ContactActionResult::Failed;
    q.bindValue(QStringLiteral(":low"), low);
    q.bindValue(QStringLiteral(":high"), high);
    if (!q.exec()) return ContactActionResult::Failed;
    return q.next() ? ContactActionResult::Done : ContactActionResult::NotFound;
}

} // namespace hyro::server
