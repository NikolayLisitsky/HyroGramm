#pragma once

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QStringList>
#include <QtGlobal>
#include <QString>

namespace hyro::server {

struct RoomOptions {
    QString cipher;
    QString mode;
    QString padding;
};

// Only the explicitly supported wire names are accepted.
inline bool validRoomOptions(const RoomOptions& o) {
    static const QStringList ciphers{QStringLiteral("Camellia"), QStringLiteral("RC6")};
    static const QStringList modes{QStringLiteral("ECB"), QStringLiteral("CBC"),
                                   QStringLiteral("PCBC"), QStringLiteral("CFB"),
                                   QStringLiteral("OFB"), QStringLiteral("CTR"),
                                   QStringLiteral("RandomDelta")};
    static const QStringList paddings{QStringLiteral("Zeros"), QStringLiteral("ANSI_X923"),
                                      QStringLiteral("PKCS7"), QStringLiteral("ISO10126")};
    return ciphers.contains(o.cipher) && modes.contains(o.mode) && paddings.contains(o.padding);
}

// The same canonical context must be used by both clients when calling
// DiffieHellman::derive_session_key. Identifiers, cipher, mode and padding
// must be taken from trusted, authenticated room metadata.
inline QByteArray roomKeyContext(qint64 roomId, qint64 aliceId, qint64 bobId,
                                 const RoomOptions& o) {
    if (roomId <= 0 || aliceId <= 0 || bobId <= 0 || aliceId == bobId || !validRoomOptions(o))
        return {};
    const qint64 low = qMin(aliceId, bobId);
    const qint64 high = qMax(aliceId, bobId);
    return QByteArray("HyroGramm-room-v1|") + QByteArray::number(roomId) + '|'
        + QByteArray::number(low) + '|' + QByteArray::number(high) + '|'
        + o.cipher.toUtf8() + '|' + o.mode.toUtf8() + '|' + o.padding.toUtf8();
}

inline bool parseRoomCreateBody(const QByteArray& bytes, RoomOptions* options, QString* peerLogin) {
    if (!options || !peerLogin || bytes.isEmpty() || bytes.size() > 2048) return false;
    QJsonParseError error;
    const auto doc = QJsonDocument::fromJson(bytes, &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) return false;
    const QJsonObject obj = doc.object();
    for (const auto* key : {"contact_login", "cipher", "mode", "padding"})
        if (!obj.value(QLatin1String(key)).isString()) return false;
    *peerLogin = obj.value(QStringLiteral("contact_login")).toString();
    *options = {obj.value(QStringLiteral("cipher")).toString(),
                obj.value(QStringLiteral("mode")).toString(),
                obj.value(QStringLiteral("padding")).toString()};
    return validRoomOptions(*options);
}

inline bool decodeDhPublicKeyHex(const QByteArray& encoded, QByteArray* decoded) {
    if (!decoded || encoded.size() != 768) return false;
    for (const char ch : encoded) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              (ch >= 'A' && ch <= 'F'))) return false;
    }
    *decoded = QByteArray::fromHex(encoded);
    return decoded->size() == 384;
}

} // namespace hyro::server
