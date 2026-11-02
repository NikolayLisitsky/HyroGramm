#pragma once

#include <QByteArray>
#include <QString>

namespace hyro::server {

// Returns true only for canonical, ASCII account identifiers.
bool isValidLogin(const QString& login);
bool isValidPassword(const QString& password);

// sodium_init() must succeed once before any of these operations are called.
QByteArray makePasswordHash(const QString& password);
bool verifyPassword(const QString& password, const QByteArray& encodedHash);

// 256-bit opaque bearer tokens; only their SHA-256 digests belong in PostgreSQL.
QByteArray newSessionToken();                  // 64 lowercase hexadecimal characters
QByteArray sessionTokenDigest(const QByteArray& hexToken); // empty on invalid token

} // namespace hyro::server
