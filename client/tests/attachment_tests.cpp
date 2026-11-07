#include "AttachmentCodec.h"
#include "ChatCrypto.h"
#include "LocalHistoryStore.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QUuid>

#include <iostream>
#include <stdexcept>

using namespace hyro::client;

void require(bool okay, const char* what) {
    if (!okay) throw std::runtime_error(what);
}

void cryptoTransfer(const RoomOptions& mode, const AttachmentPayload& file) {
    ChatCrypto a, b;
    const QString aPub = a.startExchange();
    const QString bPub = b.startExchange();
    const QByteArray context = ChatCrypto::expectedContext("61", "26", "27", mode);
    a.finishExchange(bPub, context, context);
    b.finishExchange(aPub, context, context);
    const QByteArray encrypted = a.sealAttachment(file, mode);
    const auto split = ChatCrypto::fragmentPacket(
        encrypted, QUuid::createUuid().toString(QUuid::WithoutBraces));
    require(!split.empty(), "no fragments produced");
    QByteArray reassembled;
    for (int i = 0; i < split.size(); ++i) {
        require(split[i].value("index").toInt(-1) == i, "wrong index");
        require(split[i].value("total").toInt(-1) == split.size(), "wrong total");
        const auto fragment = ChatCrypto::decodeBase64Canonical(
            split[i].value("ciphertext_base64").toString(), 64*1024);
        require(!fragment.isEmpty(), "invalid fragment base64");
        reassembled.append(fragment);
    }
    require(reassembled == encrypted, "reassembled ciphertext differs");
    // Detached snapshots allow crypto to run safely on worker threads even
    // after the UI changes rooms. Progress must be monotone and cancellable.
    const auto detached = a.snapshot();
    std::size_t lastProgress = 0;
    const auto detachedPacket = ChatCrypto::sealAttachmentDetached(file, mode, detached,
        [&](std::size_t done, std::size_t total) {
            require(done >= lastProgress && total > 0, "detached progress is not monotone");
            lastProgress = done;
            return true;
        });
    require(lastProgress > 0, "detached seal did not report progress");
    const auto detachedOpened = ChatCrypto::openPacketDetached(
        detachedPacket, mode, b.snapshot());
    require(detachedOpened.isAttachment && detachedOpened.attachment.content == file.content &&
            detachedOpened.attachment.caption == file.caption,
            "detached file + caption roundtrip mismatch");
    bool cancelled = false;
    try {
        (void)ChatCrypto::sealAttachmentDetached(file, mode, detached,
            [](std::size_t, std::size_t) { return false; });
    } catch (const std::exception&) { cancelled = true; }
    require(cancelled, "detached crypto did not honour cancel");
    const auto opened = b.openPacket(reassembled, mode);
    require(opened.isAttachment && opened.attachment.filename == file.filename &&
            opened.attachment.mimeType == file.mimeType &&
            opened.attachment.caption == file.caption &&
            opened.attachment.content == file.content,
            "file roundtrip corrupted");
    QByteArray mutated = encrypted;
    mutated[mutated.size()/2] = char(mutated.at(mutated.size()/2) ^ 0x80);
    bool rejected = false;
    try { (void)b.openPacket(mutated, mode); }
    catch (const std::exception&) { rejected = true; }
    require(rejected, "tampered attachment passed HMAC");
    rejected = false;
    try { (void)b.openText(encrypted, mode); }
    catch (const std::exception&) { rejected = true; }
    require(rejected, "attachment interpreted as plain chat text");
}

void sqlPersistence(const AttachmentPayload& file) {
    QTemporaryDir dir;
    require(dir.isValid(), "temp directory");
    const QString storedText = file.caption.isEmpty() ? QStringLiteral("📎 ") + file.filename
                                                      : file.caption;
    const StoredMessage entry{"22", "test-file-id", "Вы", storedText,
                              "12:00:01", true, file.filename, file.mimeType};
    QString error;
    QString path;
    {
        LocalHistoryStore sql;
        require(sql.openAccount("26", "An adequate password with entropy", &error, dir.path()),
                "SQLite open failed");
        path = sql.databasePath();
        bool inserted = false;
        require(sql.saveAttachment(entry, file, &inserted, &error) && inserted,
                "SQLite saveAttachment failed");
        require(sql.saveAttachment(entry, file, &inserted, &error) && !inserted,
                "SQLite attachment duplicate not accepted");
        AttachmentPayload conflict = file;
        conflict.content.append('Z');
        require(!sql.saveAttachment(entry, conflict, &inserted, &error),
                "SQLite accepted conflicting attachment ID");
        AttachmentPayload load;
        require(sql.loadAttachment("22", entry.messageId, &load, &error),
                "SQLite loadAttachment failed");
        require(load.content == file.content && load.filename == file.filename &&
                load.caption == file.caption, "SQLite file or caption changed");
        QVector<StoredMessage> messages;
        require(sql.loadRoom("22", &messages, &error) && messages.size() == 1 &&
                messages[0].attachmentName == file.filename &&
                messages[0].body == storedText, "SQLite message/caption not linked to attachment");
    }
    {
        QFile raw(path);
        require(raw.open(QIODevice::ReadOnly), "SQLite read raw");
        const auto contents = raw.readAll();
        require(!contents.contains("known-file-content-marker-123"), "SQLite stored plaintext bytes");
        if (!file.caption.isEmpty())
            require(!contents.contains(file.caption.toUtf8()), "SQLite stored plaintext caption");
    }
    {
        LocalHistoryStore sql;
        require(sql.openAccount("26", "An adequate password with entropy", &error, dir.path()),
                "SQLite reopened failed");
        AttachmentPayload recovered;
        require(sql.loadAttachment("22", entry.messageId, &recovered, &error) &&
                recovered.content == file.content && recovered.caption == file.caption,
                "Attachment/caption not persistent after restart");
    }
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        require(!AttachmentCodec::validFilename("../escape.png"), "filename traversal accepted");
        require(!AttachmentCodec::validFilename("unsafe\\name.zip"), "path accepted");
        require(!AttachmentCodec::validMime("text/html; charset=utf-8"), "bad MIME accepted");
        AttachmentPayload file{"album.png", "image/png", "known-file-content-marker-123"};
        file.content += QByteArray(1024 * 256, char(0x9f));
        require(AttachmentCodec::isAttachment(AttachmentCodec::encode(file)), "bad signature");
        require(AttachmentCodec::decode(AttachmentCodec::encode(file)).content == file.content,
                "attachment codec mismatch");
        cryptoTransfer({"Camellia", "CBC", "PKCS7"}, file);
        cryptoTransfer({"RC6", "CTR", "Zeros"}, file);
        sqlPersistence(file);
        // Combined file + text travels as ONE authenticated packet. The v2
        // caption must survive crypto, fragmentation, and SQLite restart.
        file.caption = QString::fromUtf8("Подпись к файлу: привет! 🧩\nВторая строка < & >");
        const auto withCaption = AttachmentCodec::encode(file);
        require(withCaption.startsWith(QByteArray::fromHex("895948524f46494c4502")),
                "caption must use v2 attachment envelope");
        const auto restored = AttachmentCodec::decode(withCaption);
        require(restored.caption == file.caption && restored.content == file.content,
                "v2 caption file codec mismatch");
        cryptoTransfer({"Camellia", "CBC", "PKCS7"}, file);
        cryptoTransfer({"RC6", "CTR", "Zeros"}, file);
        sqlPersistence(file);
        // Truncation of a combined packet must be rejected at the codec layer.
        bool malformedRejected = false;
        try { (void)AttachmentCodec::decode(withCaption.left(withCaption.size() - 1)); }
        catch (const std::invalid_argument&) { malformedRejected = true; }
        require(malformedRejected, "bad v2 packet lengths accepted");
        AttachmentPayload excessiveCaption = file;
        excessiveCaption.caption = QString(AttachmentCodec::maxCaptionBytes + 1, u'z');
        malformedRejected = false;
        try { (void)AttachmentCodec::encode(excessiveCaption); }
        catch (const std::invalid_argument&) { malformedRejected = true; }
        require(malformedRejected, "oversized file caption accepted");
        // More than 32 fragments: the server consumer must rotate pages,
        // otherwise fragment ACKs cannot start and the receiver deadlocks.
        file.filename = "big-file.bin";
        file.mimeType = "application/octet-stream";
        file.content = QByteArray(2 * 1024 * 1024, char(0x3a));
        const auto encoded = AttachmentCodec::encode(file);
        require(encoded.size() > 2 * 1024 * 1024, "large attachment length");
        ChatCrypto a, b;
        const auto x = a.startExchange(), y = b.startExchange();
        const RoomOptions opts{"Camellia", "CFB", "PKCS7"};
        const auto context = ChatCrypto::expectedContext("81", "26", "27", opts);
        a.finishExchange(y, context, context);
        b.finishExchange(x, context, context);
        const QByteArray packet = a.sealAttachment(file, opts);
        const auto pieces = ChatCrypto::fragmentPacket(
            packet, QUuid::createUuid().toString(QUuid::WithoutBraces));
        require(pieces.size() > 32, "large packet needs at least 33 fragments");
        const auto again = b.openPacket(packet, opts);
        require(again.isAttachment && again.attachment.content == file.content,
                "large attachment decrypt mismatch");
        // A 50-MiB attachment needs more than 1024 x 48-KiB fragments.
        // Verify both the attachment envelope and the transport boundary.
        file.caption = QString(AttachmentCodec::maxCaptionBytes, u'x');
        file.content = QByteArray(AttachmentCodec::maxFileBytes, char(0x65));
        const QByteArray maxEncoded = AttachmentCodec::encode(file);
        const auto maxDecoded = AttachmentCodec::decode(maxEncoded);
        require(maxDecoded.content == file.content &&
                maxDecoded.caption == file.caption,
                "50-MiB file plus 128-KiB caption is not supported");
        const auto bigPieces = ChatCrypto::fragmentPacket(
            QByteArray(AttachmentCodec::maxSealedBytes, char(0x59)),
            QUuid::createUuid().toString(QUuid::WithoutBraces));
        require(bigPieces.size() > 1024 && bigPieces.size() <= 1280,
                "50-MiB packet fragment bound mismatch");
        file.content.append(char(0x55));
        bool sizeRejected = false;
        try { (void)AttachmentCodec::encode(file); }
        catch (const std::invalid_argument&) { sizeRejected = true; }
        require(sizeRejected, "attachment larger than 50 MiB was accepted");
        std::cout << "HyroAttachmentTest: PASS (Camellia, RC6, V1/V2 captions, SQL, 50 MiB, >1024 fragments)\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "HyroAttachmentTest FAILED: " << e.what() << '\n';
        return 1;
    }
}
