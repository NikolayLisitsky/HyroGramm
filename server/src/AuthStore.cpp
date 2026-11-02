#include "AuthStore.h"

#include <QFile>
#include <QSqlError>
#include <QSqlQuery>

#include <utility>

namespace hyro::server {

AuthStore::AuthStore(QSqlDatabase connection) : db_(std::move(connection)) {}

bool AuthStore::healthy() const { return db_.isOpen(); }

bool AuthStore::applySchema(const QString& filename) {
    QFile file(filename);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const QString content = QString::fromUtf8(file.readAll());
    if (!db_.transaction()) return false;
    for (const QString& statement : content.split(u';', Qt::SkipEmptyParts)) {
        if (statement.trimmed().isEmpty()) continue;
        QSqlQuery query(db_);
        if (!query.exec(statement)) {
            db_.rollback();
            return false;
        }
    }
    return db_.commit();
}

CreateAccountResult AuthStore::createAccount(const QString& login,
                                             const QByteArray& passwordHash,
                                             Account* created) {
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "INSERT INTO users(login, password_hash) VALUES (:login, :hash) "
            "ON CONFLICT (login) DO NOTHING RETURNING id"))) return CreateAccountResult::Failed;
    query.bindValue(QStringLiteral(":login"), login);
    query.bindValue(QStringLiteral(":hash"), QString::fromUtf8(passwordHash));
    if (!query.exec()) return CreateAccountResult::Failed;
    if (!query.next()) return CreateAccountResult::AlreadyExists;
    if (created) {
        created->id = query.value(0).toLongLong();
        created->login = login;
    }
    return CreateAccountResult::Created;
}

bool AuthStore::findAccount(const QString& login, Account* result) {
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "SELECT id, login, password_hash FROM users WHERE login = :login"))) return false;
    query.bindValue(QStringLiteral(":login"), login);
    if (!query.exec() || !query.next()) return false;
    if (result) {
        result->id = query.value(0).toLongLong();
        result->login = query.value(1).toString();
        result->passwordHash = query.value(2).toString().toUtf8();
    }
    return true;
}

bool AuthStore::issueSession(qint64 userId, const QByteArray& tokenDigest) {
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "INSERT INTO auth_sessions(user_id, token_hash, expires_at) "
            "VALUES (:id, :digest, now() + interval '24 hours')"))) return false;
    query.bindValue(QStringLiteral(":id"), userId);
    query.bindValue(QStringLiteral(":digest"), tokenDigest);
    return query.exec();
}

bool AuthStore::accountForSession(const QByteArray& tokenDigest, Account* account) {
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "SELECT u.id, u.login FROM auth_sessions s "
            "JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = :digest AND s.expires_at > now()"))) return false;
    query.bindValue(QStringLiteral(":digest"), tokenDigest);
    if (!query.exec() || !query.next()) return false;
    if (account) {
        account->id = query.value(0).toLongLong();
        account->login = query.value(1).toString();
    }
    return true;
}

bool AuthStore::revokeSession(const QByteArray& tokenDigest) {
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral("DELETE FROM auth_sessions WHERE token_hash = :digest"))) return false;
    query.bindValue(QStringLiteral(":digest"), tokenDigest);
    return query.exec() && query.numRowsAffected() == 1;
}

bool AuthStore::deleteExpiredSessions() {
    QSqlQuery query(db_);
    return query.exec(QStringLiteral("DELETE FROM auth_sessions WHERE expires_at <= now()"));
}

} // namespace hyro::server
