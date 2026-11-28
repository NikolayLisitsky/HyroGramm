#pragma once

#include <QByteArray>
#include <QSqlDatabase>
#include <QString>
#include <QList>

namespace hyro::server {

struct Account {
    qint64 id = 0;
    QString login;
    QByteArray passwordHash;
};

enum class IssueSessionResult { Issued, AlreadyActive, Failed };
enum class CreateAccountResult { Created, AlreadyExists, Failed };

// One connection owned by the server event-loop thread.
class AuthStore {
public:
    explicit AuthStore(QSqlDatabase connection);

    bool applySchema(const QString& filename);
    CreateAccountResult createAccount(const QString& login, const QByteArray& passwordHash,
                                      Account* created = nullptr);
    bool findAccount(const QString& login, Account* result);
    IssueSessionResult issueSession(qint64 userId, const QByteArray& tokenDigest);
    bool accountForSession(const QByteArray& tokenDigest, Account* account, bool renewLease = false);
    bool revokeSession(const QByteArray& tokenDigest);
    bool deleteExpiredSessions(QList<QByteArray>* removed = nullptr);

    bool healthy() const;

private:
    QSqlDatabase db_;
};

} // namespace hyro::server
