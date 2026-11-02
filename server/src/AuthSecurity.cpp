#include "AuthSecurity.h"

#include <QRegularExpression>
#include <sodium.h>

#include <stdexcept>

namespace hyro::server {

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
    QByteArray raw = password.toUtf8();
    QByteArray result(crypto_pwhash_STRBYTES, '\0');
    const int status = crypto_pwhash_str(result.data(), raw.constData(),
                                         static_cast<unsigned long long>(raw.size()),
                                         crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                         crypto_pwhash_MEMLIMIT_INTERACTIVE);
    sodium_memzero(raw.data(), static_cast<size_t>(raw.size()));
    if (status != 0) throw std::runtime_error("Argon2id password hashing failed");
    return QByteArray(result.constData());
}

bool verifyPassword(const QString& password, const QByteArray& encodedHash) {
    QByteArray raw = password.toUtf8();
    const int result = crypto_pwhash_str_verify(encodedHash.constData(), raw.constData(),
                                                 static_cast<unsigned long long>(raw.size()));
    sodium_memzero(raw.data(), static_cast<size_t>(raw.size()));
    return result == 0;
}

QByteArray newSessionToken() {
    QByteArray random(32, '\0');
    randombytes_buf(random.data(), static_cast<size_t>(random.size()));
    QByteArray token = random.toHex();
    sodium_memzero(random.data(), static_cast<size_t>(random.size()));
    return token;
}

QByteArray sessionTokenDigest(const QByteArray& hexToken) {
    if (hexToken.size() != 64) return {};
    for (const char c : hexToken) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return {};
    }
    QByteArray decoded = QByteArray::fromHex(hexToken);
    if (decoded.size() != 32) return {};
    QByteArray digest(crypto_hash_sha256_BYTES, '\0');
    crypto_hash_sha256(reinterpret_cast<unsigned char*>(digest.data()),
                       reinterpret_cast<const unsigned char*>(decoded.constData()),
                       static_cast<unsigned long long>(decoded.size()));
    sodium_memzero(decoded.data(), static_cast<size_t>(decoded.size()));
    return digest;
}

} // namespace hyro::server
