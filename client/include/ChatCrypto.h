#pragma once

#include "DiffieHellman.h"
#include "AttachmentCodec.h"
#include "SecureMessage.h"

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace hyro::client {

struct RoomOptions {
    QString cipher;
    QString mode;
    QString padding;
};

// The DH identity is NOT authenticated by the current server. The app must
// remain a localhost-only educational prototype until this is addressed.
struct OpenedChatPacket {
    bool isAttachment = false;
    QString text;
    AttachmentPayload attachment;
};

class ChatCrypto final {
public:
    struct SessionSnapshot {
        crypto::Bytes key;
        QByteArray context;
        ~SessionSnapshot();
        SessionSnapshot() = default;
        SessionSnapshot(const SessionSnapshot&) = default;
        SessionSnapshot& operator=(const SessionSnapshot&) = default;
        SessionSnapshot(SessionSnapshot&&) = default;
        SessionSnapshot& operator=(SessionSnapshot&&) = default;
    };

    ChatCrypto() = default;
    ChatCrypto(const ChatCrypto&) = delete;
    ChatCrypto& operator=(const ChatCrypto&) = delete;
    ~ChatCrypto();

    void reset() noexcept;
    [[nodiscard]] QString startExchange(); // 768 lowercase hex characters
    void finishExchange(const QString& peerHex, const QByteArray& keyContext,
                        const QByteArray& expectedContext);
    [[nodiscard]] bool ready() const noexcept { return sessionKey_.size() == 32; }
    [[nodiscard]] QString peerFingerprint() const { return peerFingerprint_; }
    // A detached copy of the DH-derived session; independent of room changes.
    [[nodiscard]] SessionSnapshot snapshot() const;
    [[nodiscard]] static QByteArray sealAttachmentDetached(
        const AttachmentPayload& file, const RoomOptions& options,
        const SessionSnapshot& session, crypto::BlockProgress progress = {});
    [[nodiscard]] static OpenedChatPacket openPacketDetached(
        const QByteArray& packet, const RoomOptions& options,
        const SessionSnapshot& session, crypto::BlockProgress progress = {});
    [[nodiscard]] QByteArray sealText(const QString& text, const RoomOptions& options) const;
    [[nodiscard]] QString openText(const QByteArray& packet, const RoomOptions& options) const;
    [[nodiscard]] QByteArray sealAttachment(const AttachmentPayload& file,
                                            const RoomOptions& options) const;
    [[nodiscard]] OpenedChatPacket openPacket(const QByteArray& packet,
                                             const RoomOptions& options) const;

    static QByteArray expectedContext(const QString& roomId,
                                      const QString& creatorId, const QString& peerId,
                                      const RoomOptions& options);
    static QList<QJsonObject> fragmentPacket(const QByteArray& packet, const QString& packetId,
                                            crypto::BlockProgress progress = {});
    static QByteArray decodeBase64Canonical(const QString& value, qsizetype maxBytes);

private:
    crypto::DhKeyPair dh_;
    crypto::Bytes sessionKey_;
    QByteArray context_;
    QString peerFingerprint_;
};

} // namespace hyro::client
