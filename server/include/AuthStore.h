#pragma once

#include <QByteArray>
#include <QSqlDatabase>
#include <QString>

namespace hyro::server {

struct Account {
    qint64 id = 0;
    QString login;
    QByteArray passwordHash;
};

enum class CreateAccountResult { Created, AlreadyExists, Failed };

// One connection owned by the server event-loop thread.
class AuthStore {
public:
    explicit AuthStore(QSqlDatabase connection);

    bool applySchema(const QString& filename);
    CreateAccountResult createAccount(const QString& login, const QByteArray& passwordHash,
                                      Account* created = nullptr);
    bool findAccount(const QString& login, Account* result);
    bool issueSession(qint64 userId, const QByteArray& tokenDigest);
    bool accountForSession(const QByteArray& tokenDigest, Account* account);
    bool revokeSession(const QByteArray& tokenDigest);
    bool deleteExpiredSessions();

    bool healthy() const;

private:
    QSqlDatabase db_;
};

} // namespace hyro::server
