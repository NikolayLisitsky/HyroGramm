#include "AttachmentCodec.h"

#include <QRegularExpression>

#include <stdexcept>

namespace hyro::client {
namespace {
const QByteArray& signatureV1() {
    static const QByteArray prefix = QByteArray::fromHex("895948524f46494c4501");
    return prefix;
}
const QByteArray& signatureV2() {
    static const QByteArray prefix = QByteArray::fromHex("895948524f46494c4502");
    return prefix;
}
void append16(QByteArray* target, unsigned value) {
    target->append(char((value >> 8) & 255));
    target->append(char(value & 255));
}
void append32(QByteArray* target, quint32 value) {
    for (int i = 3; i >= 0; --i) target->append(char((value >> (8 * i)) & 255));
}
quint32 unpack(const QByteArray& encoded, qsizetype pos, int length) {
    quint32 result = 0;
    for (int i = 0; i < length; ++i)
        result = (result << 8) | quint8(encoded.at(pos + i));
    return result;
}
}

bool AttachmentCodec::validFilename(const QString& filename) {
    if (filename.isEmpty() || filename.size() > 180 || filename == QStringLiteral(".") ||
        filename == QStringLiteral("..") || filename.endsWith(u'.') || filename.endsWith(u' ') ||
        filename.toUtf8().size() > 240) return false;
    for (QChar ch : filename) {
        const ushort code = ch.unicode();
        if (code < 0x20 || code == 0x7f || code == 0x202e || code == 0x202d ||
            code == u'/' || code == u'\\' || code == u':' || code == u'|' ||
            code == u'<' || code == u'>' || code == u'"' || code == u'*' ||
            code == u'?' || code == 0xfffd) return false;
    }
    return true;
}

bool AttachmentCodec::validMime(const QString& mime) {
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9.+-]{1,48}/[A-Za-z0-9.+-]{1,48}$"));
    return re.match(mime).hasMatch() && mime.toUtf8().size() <= 96;
}

bool AttachmentCodec::isAttachment(const QByteArray& plaintext) {
    return plaintext.startsWith(signatureV1()) || plaintext.startsWith(signatureV2());
}

QByteArray AttachmentCodec::encode(const AttachmentPayload& file) {
    const QByteArray filename = file.filename.toUtf8();
    const QByteArray mime = file.mimeType.toUtf8();
    const QByteArray caption = file.caption.toUtf8();
    if (!validFilename(file.filename) || !validMime(file.mimeType) ||
        file.content.size() > maxFileBytes ||
        caption.size() > maxCaptionBytes ||
        QString::fromUtf8(caption).toUtf8() != caption)
        throw std::invalid_argument("Invalid filename, MIME, caption, or oversized attachment");

    // V1 is retained for attachments without captions, so existing packets and
    // histories remain readable. V2 puts the optional caption into the same
    // authenticated plaintext as the file, so one HMAC covers both.
    const bool withCaption = !caption.isEmpty();
    QByteArray result;
    result.reserve((withCaption ? signatureV2().size() + 12 : signatureV1().size() + 8) +
                   filename.size() + mime.size() + caption.size() + file.content.size());
    result += withCaption ? signatureV2() : signatureV1();
    append16(&result, unsigned(filename.size()));
    append16(&result, unsigned(mime.size()));
    append32(&result, quint32(file.content.size()));
    if (withCaption) append32(&result, quint32(caption.size()));
    result += filename;
    result += mime;
    if (withCaption) result += caption;
    result += file.content;
    return result;
}

AttachmentPayload AttachmentCodec::decode(const QByteArray& encoded) {
    const bool v2 = encoded.startsWith(signatureV2());
    const qsizetype prefixLen = signatureV1().size();
    const qsizetype headerLen = prefixLen + (v2 ? 12 : 8);
    if (!isAttachment(encoded) || encoded.size() < headerLen ||
        encoded.size() > maxSealedBytes)
        throw std::invalid_argument("Invalid attachment header");

    const qsizetype nameSize = unpack(encoded, prefixLen, 2);
    const qsizetype mimeSize = unpack(encoded, prefixLen + 2, 2);
    const qsizetype contentSize = unpack(encoded, prefixLen + 4, 4);
    const qsizetype captionSize = v2 ? unpack(encoded, prefixLen + 8, 4) : 0;
    if (nameSize == 0 || nameSize > 240 || mimeSize == 0 || mimeSize > 96 ||
        contentSize > maxFileBytes || captionSize > maxCaptionBytes ||
        (v2 && captionSize == 0) ||
        headerLen + nameSize + mimeSize + captionSize + contentSize != encoded.size())
        throw std::invalid_argument("Invalid attachment lengths");

    const QByteArray nameBytes = encoded.mid(headerLen, nameSize);
    const QByteArray mimeBytes = encoded.mid(headerLen + nameSize, mimeSize);
    const QByteArray captionBytes = encoded.mid(headerLen + nameSize + mimeSize, captionSize);
    AttachmentPayload file;
    file.filename = QString::fromUtf8(nameBytes);
    file.mimeType = QString::fromUtf8(mimeBytes);
    file.caption = QString::fromUtf8(captionBytes);
    if (file.filename.toUtf8() != nameBytes || file.mimeType.toUtf8() != mimeBytes ||
        file.caption.toUtf8() != captionBytes ||
        !validFilename(file.filename) || !validMime(file.mimeType))
        throw std::invalid_argument("Noncanonical attachment metadata");
    file.content = encoded.mid(headerLen + nameSize + mimeSize + captionSize, contentSize);
    return file;
}

} // namespace hyro::client
