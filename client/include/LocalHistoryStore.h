#pragma once

#include "AttachmentCodec.h"

#include <QByteArray>
#include <QSqlDatabase>
#include <QList>
#include <QString>
#include <QVector>

#include <array>

namespace hyro::client {

struct StoredMessage {
    QString roomId;
    QString messageId;
    QString author;
    QString body;
    QString timestamp;
    bool outgoing = false;
    QString attachmentName;  // empty for legacy text messages
    QString attachmentMime;
};

// Local SQLite message cache. Only opaque, authenticated ciphertext is stored
// in SQLite; the encryption key is derived from the login password and lives
// only in this process. The database is per server account ID.
struct StagedFragment {
    QString packetId;
    QString senderId;
    int index = 0;
    int total = 0;
    QByteArray ciphertext;
};

class LocalHistoryStore final {
public:
    LocalHistoryStore() = default;
    ~LocalHistoryStore();
    LocalHistoryStore(const LocalHistoryStore&) = delete;
    LocalHistoryStore& operator=(const LocalHistoryStore&) = delete;

    // For tests, baseDirectory can point to a QTemporaryDir. In production
    // QStandardPaths::AppLocalDataLocation is used.
    [[nodiscard]] bool openAccount(const QString& accountId, const QString& password,
                                   QString* error, const QString& baseDirectory = {});
    void close();
    [[nodiscard]] bool isOpen() const noexcept;
    [[nodiscard]] QString databasePath() const { return databasePath_; }

    // inserted=false denotes an already-persisted message with the same ID.
    // A conflicting message ID is an error, never silently overwritten.
    [[nodiscard]] bool save(const StoredMessage& message, bool* inserted, QString* error);
    // Atomically record a contact event and, on the first observed removal,
    // discard only incomplete fragments in this room.
    [[nodiscard]] bool saveContactEvent(const StoredMessage& message, bool removed,
                                         bool* inserted, QString* error);
    [[nodiscard]] bool loadRoom(const QString& roomId, QVector<StoredMessage>* messages,
                                QString* error);
    // Save the visible message and encrypted file bytes in one SQLite transaction.
    [[nodiscard]] bool saveAttachment(const StoredMessage& message,
                                      const AttachmentPayload& attachment,
                                      bool* inserted, QString* error);
    [[nodiscard]] bool loadAttachment(const QString& roomId, const QString& messageId,
                                      AttachmentPayload* attachment, QString* error);

    // Each encrypted fragment is committed before its RabbitMQ delivery is ACKed.
    // This prevents prefetch/QoS deadlock without losing fragments on a client crash.
    [[nodiscard]] bool stageFragment(const QString& roomId, const StagedFragment& part,
                                     QString* error);
    [[nodiscard]] bool loadStagedRoom(const QString& roomId, QList<StagedFragment>* parts,
                                      QString* error);
    [[nodiscard]] bool discardStagedPacket(const QString& roomId, const QString& packetId,
                                            QString* error);
    // Remove incomplete transfer data for a pair that is no longer a contact.
    // Completed messages and attachments are not touched.
    [[nodiscard]] bool discardStagedRoom(const QString& roomId, QString* error);

private:
    [[nodiscard]] QByteArray encrypt(const QByteArray& plaintext) const;
    [[nodiscard]] bool decrypt(const QByteArray& ciphertext, QByteArray* plaintext) const;
    [[nodiscard]] bool initializeKey(const QString& password, QString* error);

    QSqlDatabase database_;
    QString connectionName_;
    QString databasePath_;
    QString accountId_;
    std::array<unsigned char, 32> key_{};
    bool keyReady_ = false;
};

} // namespace hyro::client
