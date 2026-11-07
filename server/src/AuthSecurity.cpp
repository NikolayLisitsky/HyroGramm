#include "AuthSecurity.h"

#include "KeyDerivation.h"
#include "SecureRandom.h"

#include <QRegularExpression>

#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace hyro::server {
namespace {
constexpr std::uint32_t kPasswordIterations = 150000;
constexpr qsizetype kSaltSize = 16;
constexpr qsizetype kDigestSize = 32;
constexpr char kPasswordPrefix[] = "$hyro-pbkdf2-sha256$v1$";

std::span<const std::uint8_t> bytes(const QByteArray& data) {
    return {reinterpret_cast<const std::uint8_t*>(data.constData()),
            static_cast<std::size_t>(data.size())};
}

bool isLowerHex(const QByteArray& data) {
    return std::all_of(data.begin(), data.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool constantTimeEqual(std::span<const std::uint8_t> a,
                       std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}
} // namespace

bool isValidLogin(const QString& login) {
    static const QRegularExpression pattern(QStringLiteral("^[a-z][a-z0-9_]{2,31}$"));
    return pattern.match(login).hasMatch();
}

bool isValidPassword(const QString& password) {
    if (password.contains(QChar(u'\0'))) return false;
    const QByteArray utf8 = password.toUtf8();
    return utf8.size() >= 10 && utf8.size() <= 256;
}

QByteArray makePasswordHash(const QString& password) {
    if (!isValidPassword(password)) throw std::invalid_argument("Invalid password");
    auto salt = crypto::secure_random(kSaltSize);
    QByteArray raw = password.toUtf8();
    auto digest = crypto::pbkdf2_hmac_sha256(bytes(raw), salt, kPasswordIterations, kDigestSize);
    crypto::secure_erase(raw.data(), static_cast<std::size_t>(raw.size()));
    const QByteArray saltHex = QByteArray::fromRawData(
        reinterpret_cast<const char*>(salt.data()), qsizetype(salt.size())).toHex();
    const QByteArray digestHex = QByteArray::fromRawData(
        reinterpret_cast<const char*>(digest.data()), qsizetype(digest.size())).toHex();
    crypto::secure_erase(digest.data(), digest.size());
    crypto::secure_erase(salt.data(), salt.size());
    return QByteArray(kPasswordPrefix) + QByteArray::number(kPasswordIterations) +
           '$' + saltHex + '$' + digestHex;
}

bool verifyPassword(const QString& password, const QByteArray& encodedHash) {
    if (!isValidPassword(password)) return false;
    const auto pieces = encodedHash.split('$');
    if (pieces.size() != 6 || !pieces[0].isEmpty() ||
        pieces[1] != "hyro-pbkdf2-sha256" || pieces[2] != "v1" ||
        pieces[3] != QByteArray::number(kPasswordIterations) ||
        pieces[4].size() != kSaltSize * 2 || pieces[5].size() != kDigestSize * 2 ||
        !isLowerHex(pieces[4]) || !isLowerHex(pieces[5])) return false;
    QByteArray salt = QByteArray::fromHex(pieces[4]);
    QByteArray expected = QByteArray::fromHex(pieces[5]);
    QByteArray raw = password.toUtf8();
    auto candidate = crypto::pbkdf2_hmac_sha256(bytes(raw), bytes(salt),
                                                kPasswordIterations, kDigestSize);
    crypto::secure_erase(raw.data(), static_cast<std::size_t>(raw.size()));
    const bool valid = constantTimeEqual(candidate, bytes(expected));
    crypto::secure_erase(candidate.data(), candidate.size());
    crypto::secure_erase(expected.data(), static_cast<std::size_t>(expected.size()));
    return valid;
}

QByteArray newSessionToken() {
    auto random = crypto::secure_random(32);
    QByteArray result = QByteArray::fromRawData(
        reinterpret_cast<const char*>(random.data()), qsizetype(random.size())).toHex();
    crypto::secure_erase(random.data(), random.size());
    return result;
}

QByteArray sessionTokenDigest(const QByteArray& hexToken) {
    if (hexToken.size() != 64 || !isLowerHex(hexToken)) return {};
    QByteArray decoded = QByteArray::fromHex(hexToken);
    if (decoded.size() != 32) return {};
    const auto digest = crypto::sha256(bytes(decoded));
    crypto::secure_erase(decoded.data(), static_cast<std::size_t>(decoded.size()));
    return QByteArray(reinterpret_cast<const char*>(digest.data()), qsizetype(digest.size()));
}

} // namespace hyro::server
