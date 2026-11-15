#pragma once

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QString>
#include <QUuid>
#include <QtGlobal>

namespace hyro::server {

// The ciphertext is an opaque fragment of a SecureMessage packet; the server
// never has the session key and cannot read or validate its HMAC.
struct FragmentInput {
    QString packetId;
    QString epoch;
    int index = -1;
    int total = 0;
    QByteArray ciphertext;
};

inline bool decodeFragmentInput(const QByteArray& body, FragmentInput* out) {
    if (!out || body.isEmpty() || body.size() > 100 * 1024) return false;
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    if (!doc.isObject()) return false;
    const QJsonObject o = doc.object();
    const QString id = o.value(QStringLiteral("packet_id")).toString();
    const QString epoch = o.value(QStringLiteral("epoch")).toString();
    const QUuid uuid(epoch);
    if (uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != epoch) return false;
    const QJsonValue idx = o.value(QStringLiteral("index"));
    const QJsonValue count = o.value(QStringLiteral("total"));
    if (QUuid(id).isNull() || !idx.isDouble() || !count.isDouble()) return false;
    const int i = idx.toInt(-1), n = count.toInt(0);
    if (i < 0 || n <= 0 || n > 1280 || i >= n ||
        i != idx.toDouble() || n != count.toDouble()) return false;
    const QJsonValue base64 = o.value(QStringLiteral("ciphertext_base64"));
    if (!base64.isString()) return false;
    const QByteArray encoded = base64.toString().toLatin1();
    if (encoded.isEmpty() || encoded.size() > 90 * 1024 || encoded.size() % 4 != 0) return false;
    const QByteArray decoded = QByteArray::fromBase64(encoded);
    if (decoded.isEmpty() || decoded.size() > 64 * 1024 || decoded.toBase64() != encoded) return false;
    out->packetId = QUuid(id).toString(QUuid::WithoutBraces);
    out->epoch = epoch;
    out->index = i;
    out->total = n;
    out->ciphertext = decoded;
    return true;
}

inline QByteArray makeFragmentEnvelope(const FragmentInput& fragment, qint64 senderId) {
    const QJsonObject o{
        {QStringLiteral("packet_id"), fragment.packetId},
        {QStringLiteral("epoch"), fragment.epoch},
        {QStringLiteral("index"), fragment.index},
        {QStringLiteral("total"), fragment.total},
        {QStringLiteral("sender_id"), QString::number(senderId)},
        {QStringLiteral("ciphertext_base64"), QString::fromLatin1(fragment.ciphertext.toBase64())}
    };
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

} // namespace hyro::server
