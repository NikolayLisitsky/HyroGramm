#pragma once

#include "AttachmentCodec.h"

#include <QByteArray>
#include <QSqlDatabase>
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
    [[nodiscard]] bool loadRoom(const QString& roomId, QVector<StoredMessage>* messages,
                                QString* error);
    // Save the visible message and encrypted file bytes in one SQLite transaction.
    [[nodiscard]] bool saveAttachment(const StoredMessage& message,
                                      const AttachmentPayload& attachment,
                                      bool* inserted, QString* error);
    [[nodiscard]] bool loadAttachment(const QString& roomId, const QString& messageId,
                                      AttachmentPayload* attachment, QString* error);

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
