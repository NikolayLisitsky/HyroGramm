#include "ChatCrypto.h"
#include "KeyDerivation.h"

#include <QUuid>

#include <algorithm>
#include <stdexcept>

namespace hyro::client {
namespace {
constexpr qsizetype chunkBytes = 48 * 1024; // base64 envelope fits RabbitMQ's 70-KiB cap
constexpr qsizetype maxTextBytes = 128 * 1024;

crypto::Bytes bytes(const QByteArray& input) {
    return crypto::Bytes(input.cbegin(), input.cend());
}
QByteArray toQt(const crypto::Bytes& input) {
    return QByteArray(reinterpret_cast<const char*>(input.data()), qsizetype(input.size()));
}

crypto::MessageOptions messageOptions(const RoomOptions& options) {
    crypto::MessageOptions result;
    if (options.cipher == QStringLiteral("Camellia")) result.cipher = crypto::CipherId::Camellia;
    else if (options.cipher == QStringLiteral("RC6")) result.cipher = crypto::CipherId::RC6;
    else throw std::invalid_argument("Unknown room cipher");

    if (options.mode == QStringLiteral("ECB")) result.mode = encryptionMethods::ECB;
    else if (options.mode == QStringLiteral("CBC")) result.mode = encryptionMethods::CBC;
    else if (options.mode == QStringLiteral("PCBC")) result.mode = encryptionMethods::PCBC;
    else if (options.mode == QStringLiteral("CFB")) result.mode = encryptionMethods::CFB;
    else if (options.mode == QStringLiteral("OFB")) result.mode = encryptionMethods::OFB;
    else if (options.mode == QStringLiteral("CTR")) result.mode = encryptionMethods::CTR;
    else if (options.mode == QStringLiteral("RandomDelta")) result.mode = encryptionMethods::Random_Delta;
    else throw std::invalid_argument("Unknown room encryption mode");

    if (options.padding == QStringLiteral("Zeros")) result.padding = paddingMethods::Zeros;
    else if (options.padding == QStringLiteral("ANSI_X923")) result.padding = paddingMethods::ANSI_X_923;
    else if (options.padding == QStringLiteral("PKCS7")) result.padding = paddingMethods::PKCS7;
    else if (options.padding == QStringLiteral("ISO10126")) result.padding = paddingMethods::ISO_10126;
    else throw std::invalid_argument("Unknown room padding");
    return result;
}

bool sameOptions(const crypto::MessageOptions& a, const crypto::MessageOptions& b) {
    return a.cipher == b.cipher && a.mode == b.mode && a.padding == b.padding;
}
}

ChatCrypto::SessionSnapshot::~SessionSnapshot() {
    crypto::secure_erase(key.data(), key.size());
}

ChatCrypto::SessionSnapshot ChatCrypto::snapshot() const {
    if (!ready()) throw std::runtime_error("Peer key not available yet");
    SessionSnapshot result;
    result.key = sessionKey_;
    result.context = context_;
    return result;
}

ChatCrypto::~ChatCrypto() { reset(); }

void ChatCrypto::reset() noexcept {
    crypto::secure_erase(dh_.private_key.data(), dh_.private_key.size());
    crypto::secure_erase(sessionKey_.data(), sessionKey_.size());
    dh_ = {};
    sessionKey_.clear();
    crypto::secure_erase(context_.data(), static_cast<std::size_t>(context_.size()));
    context_.clear();
    peerFingerprint_.clear();
    verificationCode_.clear();
}

QString ChatCrypto::startExchange() {
    reset();
    dh_ = crypto::DiffieHellman::generate_key_pair();
    if (dh_.public_key.size() != crypto::DiffieHellman::public_key_size)
        throw std::runtime_error("DH generated unexpected public key size");
    return QString::fromLatin1(toQt(dh_.public_key).toHex());
}

void ChatCrypto::finishExchange(const QString& peerHex, const QByteArray& keyContext,
                                const QByteArray& expected, const QByteArray& epoch) {
    if (dh_.private_key.empty() || keyContext.isEmpty() || keyContext != expected)
        throw std::runtime_error("No DH state or room context mismatch");
    if (peerHex.size() != 768) throw std::runtime_error("Invalid DH public key size");
    for (const QChar& ch : peerHex) {
        const auto c = ch.unicode();
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            throw std::runtime_error("Non-hex DH public key");
    }
    const QByteArray pub = QByteArray::fromHex(peerHex.toLatin1());
    const auto peer = bytes(pub);
    if (!crypto::DiffieHellman::validate_public_key(peer))
        throw std::runtime_error("Invalid DH public key subgroup");
    if (!epoch.isEmpty() && (epoch.size() > 64 || epoch.contains('|') || epoch.contains('\0')))
        throw std::runtime_error("Invalid DH session epoch");
    // Stage 13.3: a new server epoch produces a different encryption key,
    // even if the same DH key material was accidentally replayed.
    const QByteArray binding = epoch.isEmpty() ? keyContext : keyContext + "|epoch=" + epoch;
    auto derived = crypto::DiffieHellman::derive_session_key(
        dh_.private_key, dh_.public_key, peer, bytes(binding), 32);
    crypto::secure_erase(sessionKey_.data(), sessionKey_.size());
    sessionKey_ = std::move(derived);
    context_ = binding;

    // Both peers compute the same authentication code: fixed-size DH public
    // keys are sorted, then hashed along with the authenticated room context
    // and server epoch. An attacker substituting DH keys produces a different
    // code on the two endpoints unless users neglect independent comparison.
    QByteArray sasInput("HyroGramm-DH-SAS-v1|");
    sasInput += QByteArray::number(binding.size()) + '|';
    sasInput += binding;
    const QByteArray own = toQt(dh_.public_key);
    if (own < pub) { sasInput += own; sasInput += pub; }
    else { sasInput += pub; sasInput += own; }
    const auto sasDigest = crypto::sha256(bytes(sasInput));
    const QByteArray sasHex = QByteArray(
        reinterpret_cast<const char*>(sasDigest.data()), qsizetype(sasDigest.size())).toHex().left(16).toUpper();
    verificationCode_ = QStringLiteral("%1-%2-%3-%4")
        .arg(QString::fromLatin1(sasHex.mid(0, 4)), QString::fromLatin1(sasHex.mid(4, 4)),
             QString::fromLatin1(sasHex.mid(8, 4)), QString::fromLatin1(sasHex.mid(12, 4)));
    const auto fingerprint = crypto::sha256(peer);
    peerFingerprint_ = QString::fromLatin1(
        QByteArray(reinterpret_cast<const char*>(fingerprint.data()),
                   qsizetype(fingerprint.size())).toHex());
}

QByteArray ChatCrypto::sealText(const QString& text, const RoomOptions& options) const {
    if (!ready()) throw std::runtime_error("Peer key not available yet");
    const QByteArray plaintext = text.toUtf8();
    if (plaintext.isEmpty() || plaintext.size() > maxTextBytes)
        throw std::runtime_error("Message must be 1-131072 UTF-8 bytes");
    return toQt(crypto::SecureMessage::seal(bytes(plaintext), sessionKey_,
                                            messageOptions(options), bytes(context_)));
}

QByteArray ChatCrypto::sealAttachment(const AttachmentPayload& file,
                                      const RoomOptions& options) const {
    return sealAttachmentDetached(file, options, snapshot());
}

QByteArray ChatCrypto::sealAttachmentDetached(const AttachmentPayload& file,
                                              const RoomOptions& options,
                                              const SessionSnapshot& session,
                                              crypto::BlockProgress progress) {
    if (session.key.size() != 32 || session.context.isEmpty())
        throw std::runtime_error("Invalid detached DH session");
    const QByteArray data = AttachmentCodec::encode(file);
    return toQt(crypto::SecureMessage::seal(bytes(data), session.key,
                           messageOptions(options), bytes(session.context), std::move(progress)));
}

OpenedChatPacket ChatCrypto::openPacket(const QByteArray& packet,
                                        const RoomOptions& options) const {
    return openPacketDetached(packet, options, snapshot());
}

OpenedChatPacket ChatCrypto::openPacketDetached(const QByteArray& packet,
                                                const RoomOptions& options,
                                                const SessionSnapshot& session,
                                                crypto::BlockProgress progress) {
    if (session.key.size() != 32 || session.context.isEmpty() ||
        packet.size() < 89 || packet.size() > AttachmentCodec::maxSealedBytes)
        throw std::runtime_error("Invalid received encrypted packet");
    const auto opened = crypto::SecureMessage::open(
        bytes(packet), session.key, bytes(session.context), std::move(progress));
    if (!sameOptions(opened.options, messageOptions(options)))
        throw std::runtime_error("Cipher, mode or padding mismatch");
    const QByteArray plaintext = toQt(opened.plaintext);
    OpenedChatPacket result;
    if (AttachmentCodec::isAttachment(plaintext)) {
        result.isAttachment = true;
        result.attachment = AttachmentCodec::decode(plaintext);
    } else {
        if (plaintext.isEmpty() || plaintext.size() > maxTextBytes ||
            QString::fromUtf8(plaintext).toUtf8() != plaintext)
            throw std::runtime_error("Plaintext is not valid UTF-8 text");
        result.text = QString::fromUtf8(plaintext);
    }
    return result;
}

QString ChatCrypto::openText(const QByteArray& packet, const RoomOptions& options) const {
    auto result = openPacket(packet, options);
    if (result.isAttachment) throw std::runtime_error("Expected text but received attachment");
    return result.text;
}

QByteArray ChatCrypto::expectedContext(const QString& roomId,
                                       const QString& creatorId, const QString& peerId,
                                       const RoomOptions& options) {
    bool okRoom = false, okA = false, okB = false;
    const qlonglong room = roomId.toLongLong(&okRoom);
    const qlonglong a = creatorId.toLongLong(&okA);
    const qlonglong b = peerId.toLongLong(&okB);
    if (!okRoom || !okA || !okB || room <= 0 || a <= 0 || b <= 0 || a == b)
        throw std::invalid_argument("Invalid room identifiers");
    (void)messageOptions(options);
    return QByteArray("HyroGramm-room-v1|") + QByteArray::number(room) + '|'
        + QByteArray::number(std::min(a,b)) + '|'
        + QByteArray::number(std::max(a,b)) + '|'
        + options.cipher.toUtf8() + '|' + options.mode.toUtf8() + '|'
        + options.padding.toUtf8();
}

QList<QJsonObject> ChatCrypto::fragmentPacket(const QByteArray& packet,
                                             const QString& packetId,
                                             crypto::BlockProgress progress) {
    if (packet.isEmpty() || packet.size() > AttachmentCodec::maxSealedBytes || QUuid(packetId).isNull())
        throw std::invalid_argument("Invalid encrypted packet or packet ID");
    QList<QJsonObject> fragments;
    const int total = int((packet.size() + chunkBytes - 1) / chunkBytes);
    for (int i = 0; i < total; ++i) {
        if (progress && !progress(std::size_t(i), std::size_t(total)))
            throw std::runtime_error("Operation cancelled");
        const QByteArray chunk = packet.mid(qsizetype(i) * chunkBytes, chunkBytes);
        fragments.append(QJsonObject{{"packet_id", packetId}, {"index", i},
                                     {"total", total},
                                     {"ciphertext_base64", QString::fromLatin1(chunk.toBase64())}});
    }
    if (progress && !progress(std::size_t(total), std::size_t(total)))
        throw std::runtime_error("Operation cancelled");
    return fragments;
}

QByteArray ChatCrypto::decodeBase64Canonical(const QString& value, qsizetype maxBytes) {
    const QByteArray encoded = value.toLatin1();
    if (encoded.isEmpty() || encoded.size() > ((maxBytes + 2) / 3) * 4 ||
        encoded.size() % 4 != 0)
        return {};
    const QByteArray data = QByteArray::fromBase64(encoded);
    if (data.isEmpty() || data.size() > maxBytes || data.toBase64() != encoded) return {};
    return data;
}

} // namespace hyro::client
