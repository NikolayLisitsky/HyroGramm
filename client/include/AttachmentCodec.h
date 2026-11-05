#pragma once

#include <QByteArray>
#include <QString>

namespace hyro::client {

// Authenticated file payload (encrypted as one SecureMessage packet).
// The header is deliberately binary and invalid UTF-8 so legacy plaintext
// chat messages cannot be misinterpreted as attachments.
struct AttachmentPayload {
    QString filename;
    QString mimeType;
    QByteArray content;
    QString caption; // optional text sent atomically with this attachment
};

class AttachmentCodec final {
public:
    static constexpr qsizetype maxFileBytes = 50 * 1024 * 1024;
    static constexpr qsizetype maxCaptionBytes = 128 * 1024;
    static constexpr qsizetype maxSealedBytes = maxFileBytes + maxCaptionBytes + 4096;
    [[nodiscard]] static bool validFilename(const QString& filename);
    [[nodiscard]] static bool validMime(const QString& mime);
    [[nodiscard]] static bool isAttachment(const QByteArray& plaintext);
    [[nodiscard]] static QByteArray encode(const AttachmentPayload& file);
    [[nodiscard]] static AttachmentPayload decode(const QByteArray& encoded);
};

} // namespace hyro::client
