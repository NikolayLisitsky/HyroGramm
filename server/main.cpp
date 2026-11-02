#include "AuthSecurity.h"
#include "AuthStore.h"

#include <QCoreApplication>
#include <QHostAddress>
#include <QHttpServer>
#include <QHttpServerRequest>
#include <QHttpServerResponse>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSqlDatabase>
#include <QSqlError>
#include <QTcpServer>
#include <QDebug>

#include <sodium.h>

#include <stdexcept>

namespace {
using Status = QHttpServerResponse::StatusCode;
using hyro::server::Account;
using hyro::server::AuthStore;

QHttpServerResponse errorResponse(const QString& message, Status code) {
    return QHttpServerResponse(QJsonObject{{QStringLiteral("error"), message}}, code);
}

// A small request cap protects the tutorial server from oversized JSON requests.
bool parseCredentials(const QHttpServerRequest& request, QString* login, QString* password) {
    const QByteArray bytes = request.body();
    if (bytes.size() > 8192 || bytes.isEmpty()) return false;
    if (!request.value("content-type").toLower().startsWith("application/json")) return false;
    QJsonParseError parseError;
    const QJsonDocument parsed = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !parsed.isObject()) return false;
    const QJsonObject obj = parsed.object();
    if (!obj.value("login").isString() || !obj.value("password").isString()) return false;
    *login = obj.value("login").toString();
    *password = obj.value("password").toString();
    return true;
}

QByteArray bearerDigest(const QHttpServerRequest& request) {
    const QByteArray header = request.value("authorization");
    if (!header.startsWith("Bearer ")) return {};
    return hyro::server::sessionTokenDigest(header.mid(7));
}

QString environmentOr(const char* name, const char* fallback) {
    const QString value = qEnvironmentVariable(name);
    return value.isEmpty() ? QString::fromUtf8(fallback) : value;
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    if (sodium_init() < 0) {
        qCritical() << "libsodium could not be initialized";
        return 1;
    }
    if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QPSQL"))) {
        qCritical() << "Qt QPSQL driver missing. Available drivers:" << QSqlDatabase::drivers();
        return 1;
    }
    const QByteArray dbPassword = qgetenv("HYRO_DB_PASSWORD");
    if (dbPassword.isEmpty()) {
        qCritical() << "Set HYRO_DB_PASSWORD before starting the server";
        return 1;
    }
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QPSQL"));
    db.setHostName(environmentOr("HYRO_DB_HOST", "127.0.0.1"));
    db.setPort(environmentOr("HYRO_DB_PORT", "5432").toInt());
    db.setDatabaseName(environmentOr("HYRO_DB_NAME", "hyrogramm"));
    db.setUserName(environmentOr("HYRO_DB_USER", "hyrogramm_app"));
    db.setPassword(QString::fromUtf8(dbPassword));
    db.setConnectOptions(QStringLiteral("connect_timeout=5"));
    if (!db.open()) {
        qCritical() << "Cannot connect to PostgreSQL; check credentials, service and QPSQL plugin";
        return 1;
    }

    AuthStore store(db);
    const QString schemaPath = QCoreApplication::applicationDirPath() + QStringLiteral("/001_auth.sql");
    if (!store.applySchema(schemaPath)) {
        qCritical() << "Cannot create/verify auth schema:" << schemaPath
                    << "; ensure DB user has CREATE rights";
        return 1;
    }
    store.deleteExpiredSessions();

    // Always spend an Argon2id verification on an unknown login to reduce account enumeration via timing.
    const QByteArray dummyHash = hyro::server::makePasswordHash(QStringLiteral("dummy-password-for-timing"));
    QHttpServer http;
    http.route("/health", []() {
        return QJsonObject{{"service", "HyroGrammServer"}, {"status", "ok"},
                           {"version", "0.2.0"}};
    });

    http.route("/api/auth/register", QHttpServerRequest::Method::Post,
               [&store](const QHttpServerRequest& request) -> QHttpServerResponse {
        QString login, password;
        if (!parseCredentials(request, &login, &password)) {
            return errorResponse("Expected JSON object with login and password", Status::BadRequest);
        }
        if (!hyro::server::isValidLogin(login) || !hyro::server::isValidPassword(password)) {
            return errorResponse("Login: 3-32 lowercase ASCII chars. Password: 10-256 UTF-8 bytes",
                                 Status::BadRequest);
        }
        QByteArray hash;
        try { hash = hyro::server::makePasswordHash(password); }
        catch (const std::exception&) { return errorResponse("Server error", Status::InternalServerError); }
        password.fill(QChar(u'\0'));
        Account created;
        const auto outcome = store.createAccount(login, hash, &created);
        if (outcome == hyro::server::CreateAccountResult::AlreadyExists)
            return errorResponse("Login already exists", Status::Conflict);
        if (outcome != hyro::server::CreateAccountResult::Created)
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"id", QString::number(created.id)},
                                               {"login", created.login}}, Status::Created);
    });

    http.route("/api/auth/login", QHttpServerRequest::Method::Post,
               [&store, dummyHash](const QHttpServerRequest& request) -> QHttpServerResponse {
        QString login, password;
        if (!parseCredentials(request, &login, &password))
            return errorResponse("Expected JSON object with login and password", Status::BadRequest);
        if (!hyro::server::isValidLogin(login) || !hyro::server::isValidPassword(password))
            return errorResponse("Invalid login or password", Status::Unauthorized);
        Account account;
        const bool found = store.findAccount(login, &account);
        const bool valid = hyro::server::verifyPassword(password,
                                                         found ? account.passwordHash : dummyHash);
        password.fill(QChar(u'\0'));
        if (!found || !valid) return errorResponse("Invalid login or password", Status::Unauthorized);
        const QByteArray token = hyro::server::newSessionToken();
        if (!store.issueSession(account.id, hyro::server::sessionTokenDigest(token)))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"token", QString::fromLatin1(token)},
                                               {"token_type", "Bearer"},
                                               {"expires_in", 86400},
                                               {"login", account.login}});
    });

    http.route("/api/auth/me", QHttpServerRequest::Method::Get,
               [&store](const QHttpServerRequest& request) -> QHttpServerResponse {
        const QByteArray digest = bearerDigest(request);
        Account account;
        if (digest.isEmpty() || !store.accountForSession(digest, &account))
            return errorResponse("Unauthorized", Status::Unauthorized);
        return QHttpServerResponse(QJsonObject{{"id", QString::number(account.id)},
                                               {"login", account.login}});
    });

    http.route("/api/auth/logout", QHttpServerRequest::Method::Post,
               [&store](const QHttpServerRequest& request) -> QHttpServerResponse {
        const QByteArray digest = bearerDigest(request);
        if (digest.isEmpty() || !store.revokeSession(digest))
            return errorResponse("Unauthorized", Status::Unauthorized);
        return QHttpServerResponse(QJsonObject{{"status", "logged_out"}});
    });

    // Stage 5: localhost ONLY. HTTP without TLS is unsafe on untrusted networks.
    QTcpServer tcp;
    if (!tcp.listen(QHostAddress::LocalHost, 8080) || !http.bind(&tcp)) {
        qCritical() << "Cannot bind to 127.0.0.1:8080:" << tcp.errorString();
        return 1;
    }
    qInfo() << "HyroGrammServer: PostgreSQL connected, auth API on http://127.0.0.1:8080";
    return app.exec();
}
