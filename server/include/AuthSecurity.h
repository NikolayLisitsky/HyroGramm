#pragma once

#include <QByteArray>
#include <QString>

namespace hyro::server {

bool isValidLogin(const QString& login);
bool isValidPassword(const QString& password);

QByteArray makePasswordHash(const QString& password);
bool verifyPassword(const QString& password, const QByteArray& encodedHash);

QByteArray newSessionToken();
QByteArray sessionTokenDigest(const QByteArray& hexToken);

}
