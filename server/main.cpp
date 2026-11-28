#include "AuthSecurity.h"
#include "AuthStore.h"
#include "ContactRules.h"
#include "ContactStore.h"
#include "RoomStore.h"
#include "RoomSessions.h"
#include "RequestLimiter.h"
#include "RoomProtocol.h"
#include "DiffieHellman.h"
#ifdef HYROGRAMM_ENABLE_RABBITMQ
#include "RabbitRelay.h"
#include "FragmentProtocol.h"
#endif

#include <QCoreApplication>
#include <QDateTime>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QHttpServer>
#include <QHttpServerRequest>
#include <QHttpServerResponse>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonArray>
#include <QUrlQuery>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>
#include <QTcpServer>
#include <QDebug>
#include <QTimer>


#include <stdexcept>
#include <memory>

namespace {
using Status = QHttpServerResponse::StatusCode;
using hyro::server::Account;
using hyro::server::AuthStore;
using hyro::server::ContactStore;
using hyro::server::ContactActionResult;
using hyro::server::ContactRequestResult;
using hyro::server::RoomInfo;
using hyro::server::RoomStore;
using hyro::server::RoomSessions;
using hyro::server::RoomLookupResult;
using hyro::server::RoomCreateResult;
using hyro::server::RoomSessionResult;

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

bool parseTargetLogin(const QHttpServerRequest& request, QString* login) {
    const QByteArray bytes = request.body();
    if (bytes.isEmpty() || bytes.size() > 512 ||
        !request.value("content-type").toLower().startsWith("application/json")) return false;
    QJsonParseError parseError;
    const QJsonDocument parsed = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !parsed.isObject()) return false;
    const QJsonValue value = parsed.object().value(QStringLiteral("login"));
    if (!value.isString()) return false;
    *login = value.toString();
    return hyro::server::isValidLogin(*login);
}

bool authenticated(const QHttpServerRequest& request, AuthStore& store, Account* account) {
    const QByteArray digest = bearerDigest(request);
    return !digest.isEmpty() && store.accountForSession(digest, account);
}

QHttpServerResponse actionResponse(ContactActionResult result, const QString& success) {
    switch (result) {
        case ContactActionResult::Done:
            return QHttpServerResponse(QJsonObject{{"status", success}});
        case ContactActionResult::NotFound:
            return errorResponse("Request or contact not found", Status::NotFound);
        case ContactActionResult::Failed:
            return errorResponse("Database operation failed", Status::InternalServerError);
    }
    return errorResponse("Server error", Status::InternalServerError);
}

QString environmentOr(const char* name, const char* fallback) {
    const QString value = qEnvironmentVariable(name);
    return value.isEmpty() ? QString::fromUtf8(fallback) : value;
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("HyroGrammServer"));
    app.setApplicationVersion(QStringLiteral(HYROGRAMM_VERSION));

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

    ContactStore contacts(db);
    const QString contactsSchemaPath = QCoreApplication::applicationDirPath()
        + QStringLiteral("/002_contacts.sql");
    if (!contacts.applySchema(contactsSchemaPath)) {
        qCritical() << "Cannot create/verify contact schema:" << contactsSchemaPath;
        return 1;
    }

    RoomStore rooms(db);
    const QString roomsSchemaPath = QCoreApplication::applicationDirPath()
        + QStringLiteral("/003_rooms.sql");
    if (!rooms.applySchema(roomsSchemaPath)) {
        qCritical() << "Cannot create/verify rooms schema:" << roomsSchemaPath;
        return 1;
    }
    const QString eventsSchemaPath = QCoreApplication::applicationDirPath()
        + QStringLiteral("/004_contact_events.sql");
    if (!contacts.applySchema(eventsSchemaPath)) {
        qCritical() << "Cannot initialize contact events:" << eventsSchemaPath;
        return 1;
    }
    RoomSessions roomSessions;
    auto cleanupSessions = [&store, &roomSessions]() {
        QList<QByteArray> removed;
        if (!store.deleteExpiredSessions(&removed)) return false;
        for (const auto& digest : removed) roomSessions.forgetToken(digest);
        return true;
    };
    QTimer sessionCleanup;
    QObject::connect(&sessionCleanup, &QTimer::timeout, &app, [&cleanupSessions] {
        if (!cleanupSessions()) qWarning() << "Expired session cleanup failed";
    });
    sessionCleanup.start(5000);
#ifdef HYROGRAMM_ENABLE_RABBITMQ
    // Packet cancellation survives server restarts. The cancel record includes
    // a recipient scoped to the authenticated sender's *other* room member.
    QSqlQuery cancelSchema(db);
    if (!cancelSchema.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS cancelled_fragments("
            "room_id BIGINT NOT NULL, recipient_id BIGINT NOT NULL, "
            "sender_id BIGINT NOT NULL, packet_id UUID NOT NULL, "
            "cancelled_at TIMESTAMPTZ NOT NULL DEFAULT now(), "
            "PRIMARY KEY(room_id, recipient_id, packet_id))"))) {
        qCritical() << "Cannot initialize packet cancellations:" << cancelSchema.lastError().text();
        return 1;
    }

    std::unique_ptr<hyro::server::RabbitRelay> broker;
    const QString brokerUser = qEnvironmentVariable("HYRO_AMQP_USER");
    const QString brokerPassword = qEnvironmentVariable("HYRO_AMQP_PASSWORD");
    if (!brokerUser.isEmpty() && !brokerPassword.isEmpty()) {
        hyro::server::RabbitRelay::Config config;
        config.username = brokerUser;
        config.password = brokerPassword;
        config.host = environmentOr("HYRO_AMQP_HOST", "127.0.0.1");
        config.port = environmentOr("HYRO_AMQP_PORT", "5672").toUShort();
        config.vhost = environmentOr("HYRO_AMQP_VHOST", "/");
        broker = std::make_unique<hyro::server::RabbitRelay>(config);
        // Restore tombstones before opening the AMQP connection. Otherwise
        // old cancelled fragments would be offered again after a restart.
        QSqlQuery cancelled(db);
        if (!cancelled.exec(QStringLiteral(
                "SELECT room_id, recipient_id, packet_id FROM cancelled_fragments"))) {
            qCritical() << "Cannot restore packet cancellation markers:" << cancelled.lastError().text();
            return 1;
        }
        while (cancelled.next())
            broker->cancelPacket(cancelled.value(0).toLongLong(),
                                 cancelled.value(1).toLongLong(),
                                 cancelled.value(2).toUuid().toString(QUuid::WithoutBraces));
        broker->start();
    } else {
        qWarning() << "RabbitMQ transport disabled: set HYRO_AMQP_USER and HYRO_AMQP_PASSWORD";
    }
#endif

    // Always spend the same PBKDF2 verification on an unknown login to reduce account enumeration via timing.
    const QByteArray dummyHash = hyro::server::makePasswordHash(QStringLiteral("dummy-password-for-timing"));
    QHttpServer http;
    hyro::server::RequestLimiter authLimiter;
    auto authAllowed = [&authLimiter](const QHttpServerRequest& request,
                                     const QString& operation, int maxRequests) {
        return authLimiter.admit(operation, request.remoteAddress().toString(),
                                 QDateTime::currentMSecsSinceEpoch(), maxRequests, 60000);
    };
    http.route("/health", []() {
        return QJsonObject{{"service", "HyroGrammServer"}, {"status", "ok"},
                           {"version", QCoreApplication::applicationVersion()}};
    });

    http.route("/api/auth/register", QHttpServerRequest::Method::Post,
               [&store, &authAllowed](const QHttpServerRequest& request) -> QHttpServerResponse {
        if (!authAllowed(request, QStringLiteral("register"), 20))
            return errorResponse("Too many registration requests", Status::TooManyRequests);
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
               [&store, dummyHash, &authAllowed, &cleanupSessions](const QHttpServerRequest& request) -> QHttpServerResponse {
        if (!authAllowed(request, QStringLiteral("login"), 30))
            return errorResponse("Too many login requests", Status::TooManyRequests);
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
        if (!cleanupSessions())
            return errorResponse("Database operation failed", Status::InternalServerError);
        const auto issued = store.issueSession(account.id, hyro::server::sessionTokenDigest(token));
        if (issued == hyro::server::IssueSessionResult::AlreadyActive)
            return errorResponse(QStringLiteral("Аккаунт уже используется. Завершите предыдущий сеанс или подождите до 90 секунд после аварийного закрытия."), Status::Conflict);
        if (issued != hyro::server::IssueSessionResult::Issued)
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"token", QString::fromLatin1(token)},
                                               {"token_type", "Bearer"},
                                               {"expires_in", 86400},
                                               {"lease_seconds", 90},
                                               {"login", account.login}});
    });

    http.route("/api/auth/me", QHttpServerRequest::Method::Get,
               [&store](const QHttpServerRequest& request) -> QHttpServerResponse {
        const QByteArray digest = bearerDigest(request);
        Account account;
        if (digest.isEmpty() || !store.accountForSession(digest, &account, true))
            return errorResponse("Unauthorized", Status::Unauthorized);
        return QHttpServerResponse(QJsonObject{{"id", QString::number(account.id)},
                                               {"login", account.login}});
    });

    http.route("/api/auth/logout", QHttpServerRequest::Method::Post,
               [&store, &roomSessions](const QHttpServerRequest& request) -> QHttpServerResponse {
        const QByteArray digest = bearerDigest(request);
        if (digest.isEmpty() || !store.revokeSession(digest))
            return errorResponse("Unauthorized", Status::Unauthorized);
        roomSessions.forgetToken(digest);
        return QHttpServerResponse(QJsonObject{{"status", "logged_out"}});
    });

    // Stage 6: users are searchable only with a valid bearer token.
    http.route("/api/users/search", QHttpServerRequest::Method::Get,
               [&store, &contacts](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        const QString prefix = request.query().queryItemValue(QStringLiteral("prefix"));
        if (!hyro::server::validContactSearchPrefix(prefix))
            return errorResponse("prefix must have 2-32 lowercase ASCII characters", Status::BadRequest);
        QJsonArray users;
        if (!contacts.searchUsers(me.id, prefix, &users))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"users", users}});
    });

    http.route("/api/contacts/requests", QHttpServerRequest::Method::Post,
               [&store, &contacts](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        QString login;
        if (!parseTargetLogin(request, &login))
            return errorResponse("Expected JSON with valid login", Status::BadRequest);
        qint64 id = 0;
        switch (contacts.sendRequest(me.id, login, &id)) {
            case ContactRequestResult::Created:
                return QHttpServerResponse(QJsonObject{{"request_id", QString::number(id)},
                                                       {"status", "pending"}}, Status::Created);
            case ContactRequestResult::SelfRequest:
                return errorResponse("Cannot add yourself", Status::BadRequest);
            case ContactRequestResult::RecipientNotFound:
                return errorResponse("User not found", Status::NotFound);
            case ContactRequestResult::AlreadyRequested:
                return errorResponse("Request already sent", Status::Conflict);
            case ContactRequestResult::IncomingRequestExists:
                return errorResponse("Incoming request already exists", Status::Conflict);
            case ContactRequestResult::AlreadyContacts:
                return errorResponse("Already contacts", Status::Conflict);
            case ContactRequestResult::Failed:
                return errorResponse("Database operation failed", Status::InternalServerError);
        }
        return errorResponse("Server error", Status::InternalServerError);
    });

    http.route("/api/contacts/requests", QHttpServerRequest::Method::Get,
               [&store, &contacts](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        QJsonArray incoming, outgoing;
        if (!contacts.listRequests(me.id, &incoming, &outgoing))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"incoming", incoming}, {"outgoing", outgoing}});
    });

    http.route("/api/contacts/requests/<arg>/accept", QHttpServerRequest::Method::Post,
               [&store, &contacts](const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        qint64 id = 0;
        if (!hyro::server::parsePositiveId(idText, &id))
            return errorResponse("Invalid request id", Status::BadRequest);
        return actionResponse(contacts.accept(me.id, id), QStringLiteral("accepted"));
    });

    http.route("/api/contacts/requests/<arg>/reject", QHttpServerRequest::Method::Post,
               [&store, &contacts](const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        qint64 id = 0;
        if (!hyro::server::parsePositiveId(idText, &id))
            return errorResponse("Invalid request id", Status::BadRequest);
        return actionResponse(contacts.reject(me.id, id), QStringLiteral("rejected"));
    });

    http.route("/api/contacts/requests/<arg>", QHttpServerRequest::Method::Delete,
               [&store, &contacts](const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        qint64 id = 0;
        if (!hyro::server::parsePositiveId(idText, &id))
            return errorResponse("Invalid request id", Status::BadRequest);
        return actionResponse(contacts.cancel(me.id, id), QStringLiteral("cancelled"));
    });

    http.route("/api/contacts", QHttpServerRequest::Method::Get,
               [&store, &contacts](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        QJsonArray list;
        if (!contacts.listContacts(me.id, &list))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"contacts", list}});
    });

    // Event IDs are monotonically increasing and are scoped to the authenticated
    // participant. Every event carries the IDs of the existing rooms of this pair.
    http.route("/api/contacts/events", QHttpServerRequest::Method::Get,
               [&store, &contacts](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        const QString afterText = request.query().queryItemValue(QStringLiteral("after"));
        bool valid = afterText.isEmpty();
        const qint64 after = afterText.isEmpty() ? 0 : afterText.toLongLong(&valid);
        if (!valid || after < 0)
            return errorResponse("Invalid event cursor", Status::BadRequest);
        QJsonArray events;
        if (!contacts.listEvents(me.id, after, &events))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"events", events}});
    });

    http.route("/api/contacts/<arg>", QHttpServerRequest::Method::Delete,
               [&store, &contacts, &rooms, &roomSessions, &db
#ifdef HYROGRAMM_ENABLE_RABBITMQ
                   , &broker
#endif
               ](
                   const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        qint64 otherId = 0;
        if (!hyro::server::parsePositiveId(idText, &otherId))
            return errorResponse("Invalid user id", Status::BadRequest);
        if (!db.transaction()) return errorResponse("Database transaction failed", Status::InternalServerError);
        const auto result = contacts.remove(me.id, otherId);
        if (result != ContactActionResult::Done) {
            db.rollback();
            return actionResponse(result, QStringLiteral("removed"));
        }
        QList<qint64> affected;
        if (!rooms.openForPair(me.id, otherId, &affected) ||
            !contacts.recordEvent(me.id, otherId, QStringLiteral("removed")) ||
            !db.commit()) {
            db.rollback();
            return errorResponse("Database operation failed", Status::InternalServerError);
        }
        // Never mark the rooms closed: each client's encrypted SQLite history
        // remains, and these same room IDs can be joined after re-acceptance.
        // The authorization gate rejects DH, send, receive, and ACK requests
        // for BOTH participants until their contact is accepted again.
        for (qint64 roomId : affected) {
            roomSessions.forget(roomId);
#ifdef HYROGRAMM_ENABLE_RABBITMQ
            // Drop undelivered ciphertext and AMQP consumers, not SQLite history.
            if (broker) broker->dropRoom(roomId, me.id, otherId);
#endif
        }
        return QHttpServerResponse(QJsonObject{{"status", "removed"}});
    });

    // Stage 7: authenticated room metadata and temporary DH public-key relay.
    // This API does NOT authenticate DH key ownership. Clients must later check
    // an independently verified identity key/signature or out-of-band fingerprints.
    http.route("/api/rooms", QHttpServerRequest::Method::Post,
               [&store, &rooms](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        if (!request.value("content-type").toLower().startsWith("application/json"))
            return errorResponse("Expected JSON", Status::BadRequest);
        hyro::server::RoomOptions options;
        QString peerLogin;
        if (!hyro::server::parseRoomCreateBody(request.body(), &options, &peerLogin) ||
            !hyro::server::isValidLogin(peerLogin))
            return errorResponse("Invalid contact_login, cipher, mode or padding", Status::BadRequest);
        RoomInfo info;
        switch (rooms.create(me.id, peerLogin, options, &info)) {
            case RoomCreateResult::Created:
                return QHttpServerResponse(hyro::server::roomInfoJson(info), Status::Created);
            case RoomCreateResult::NotContact:
                return errorResponse("User is not an accepted contact", Status::Forbidden);
            case RoomCreateResult::Failed:
                return errorResponse("Database operation failed", Status::InternalServerError);
        }
        return errorResponse("Server error", Status::InternalServerError);
    });

    http.route("/api/rooms", QHttpServerRequest::Method::Get,
               [&store, &rooms](const QHttpServerRequest& request) -> QHttpServerResponse {
        Account me;
        if (!authenticated(request, store, &me)) return errorResponse("Unauthorized", Status::Unauthorized);
        QJsonArray values;
        if (!rooms.listOpen(me.id, &values))
            return errorResponse("Database operation failed", Status::InternalServerError);
        return QHttpServerResponse(QJsonObject{{"rooms", values}});
    });

    auto authorizedRoom = [&store, &rooms](const QString& idText,
                                          const QHttpServerRequest& request,
                                          RoomInfo* room) -> Status {
        Account me;
        if (!authenticated(request, store, &me)) return Status::Unauthorized;
        qint64 id = 0;
        if (!hyro::server::parsePositiveId(idText, &id)) return Status::BadRequest;
        const auto found = rooms.findOpen(id, me.id, room);
        if (found == RoomLookupResult::Failed) return Status::InternalServerError;
        if (found == RoomLookupResult::NotFound) return Status::NotFound;
        return Status::Ok;
    };
    auto roomError = [](Status code) -> QHttpServerResponse {
        switch (code) {
            case Status::Unauthorized: return errorResponse("Unauthorized", code);
            case Status::BadRequest: return errorResponse("Invalid room id", code);
            case Status::NotFound: return errorResponse("Room not found", code);
            default: return errorResponse("Database operation failed", code);
        }
    };

    http.route("/api/rooms/<arg>", QHttpServerRequest::Method::Get,
               [authorizedRoom, roomError](const QString& idText,
                                             const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        return QHttpServerResponse(hyro::server::roomInfoJson(room));
    });

    http.route("/api/rooms/<arg>/join", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions](const QString& idText,
                                              const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        roomSessions.join(room, me.id, bearerDigest(request));
        return QHttpServerResponse(QJsonObject{{"status", "joined"},
            {"session", roomSessions.status(room, me.id, bearerDigest(request))}});
    });

    // Read-only DH epoch/status endpoint. A remaining participant sees epoch
    // change after the other leaves, logs out, or replaces its login session.
    http.route("/api/rooms/<arg>/session", QHttpServerRequest::Method::Get,
               [authorizedRoom, roomError, &store, &roomSessions](const QString& idText,
                                             const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        return QHttpServerResponse(QJsonObject{
            {"session", roomSessions.status(room, me.id, bearerDigest(request))}});
    });

    http.route("/api/rooms/<arg>/leave", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions](const QString& idText,
                                              const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (roomSessions.leave(room, me.id, bearerDigest(request)) != RoomSessionResult::Done)
            return errorResponse("Not joined", Status::Conflict);
        // Do not purge pending ciphertext on leave. It may belong to an older
        // DH epoch; clients with an archived decryption key can retrieve it.
        // Explicit room close or contact deletion purges their queues.
        return QHttpServerResponse(QJsonObject{{"status", "left"}});
    });

    http.route("/api/rooms/<arg>/dh/public-key", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions](const QString& idText,
                                              const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.isJoined(room, me.id, bearerDigest(request)))
            return errorResponse("Join room before publishing a key", Status::Conflict);
        const QByteArray data = request.body();
        if (data.isEmpty() || data.size() > 2048 ||
            !request.value("content-type").toLower().startsWith("application/json"))
            return errorResponse("Expected public_key_hex JSON", Status::BadRequest);
        QJsonParseError jsonError;
        const QJsonDocument doc = QJsonDocument::fromJson(data, &jsonError);
        if (jsonError.error != QJsonParseError::NoError || !doc.isObject() ||
            !doc.object().value(QStringLiteral("public_key_hex")).isString())
            return errorResponse("Expected public_key_hex JSON", Status::BadRequest);
        const QByteArray hex = doc.object().value(QStringLiteral("public_key_hex")).toString().toLatin1();
        QByteArray decoded;
        if (!hyro::server::decodeDhPublicKeyHex(hex, &decoded) ||
            !hyro::crypto::DiffieHellman::validate_public_key(
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(decoded.constData()),
                                              std::size_t(decoded.size()))))
            return errorResponse("Invalid ffdhe3072 public key", Status::BadRequest);
        const auto outcome = roomSessions.publish(room, me.id, bearerDigest(request), decoded);
        decoded.fill(char(0));
        if (outcome == RoomSessionResult::AlreadyPublished)
            return errorResponse("Key already published; leave and rejoin to rotate", Status::Conflict);
        if (outcome != RoomSessionResult::Done)
            return errorResponse("Not joined", Status::Conflict);
        return QHttpServerResponse(QJsonObject{{"status", "published"}});
    });

    http.route("/api/rooms/<arg>/dh/peer-key", QHttpServerRequest::Method::Get,
               [authorizedRoom, roomError, &store, &roomSessions](const QString& idText,
                                              const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.isJoined(room, me.id, bearerDigest(request)))
            return errorResponse("Not joined", Status::Conflict);
        QByteArray peer;
        const QString epoch = roomSessions.status(room, me.id, bearerDigest(request))
                                  .value("epoch").toString();
        if (!roomSessions.peerKey(room, me.id, bearerDigest(request), &peer))
            return QHttpServerResponse(QJsonObject{{"status", "waiting_for_peer"},
                                                 {"epoch", epoch}}, Status::Accepted);
        return QHttpServerResponse(QJsonObject{{"status", "available"}, {"epoch", epoch},
            {"public_key_hex", QString::fromLatin1(peer.toHex())},
            {"key_context", QString::fromUtf8(hyro::server::roomKeyContext(
                room.id, room.creatorId, room.peerId, room.options))}});
    });

#ifdef HYROGRAMM_ENABLE_RABBITMQ
    // Stage 8: the broker transports opaque ciphertext fragments only.
    // The sender advances only after a broker publisher-confirm for each fragment.
    http.route("/api/rooms/<arg>/fragments", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions, &broker](
                   const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.keysReady(room, me.id, bearerDigest(request)))
            return errorResponse("Both participants must complete DH exchange before sending", Status::Forbidden);
        if (!broker || !broker->ready())
            return errorResponse("RabbitMQ unavailable", Status::ServiceUnavailable);
        if (!request.value("content-type").toLower().startsWith("application/json"))
            return errorResponse("Expected JSON", Status::BadRequest);
        hyro::server::FragmentInput fragment;
        if (!hyro::server::decodeFragmentInput(request.body(), &fragment))
            return errorResponse("Invalid packet_id, index, total, epoch or ciphertext_base64", Status::BadRequest);
        if (!roomSessions.isCurrentEpoch(room, me.id, bearerDigest(request), fragment.epoch))
            return errorResponse("Stale DH epoch", Status::Conflict);
        const qint64 recipient = me.id == room.creatorId ? room.peerId : room.creatorId;
        if (broker->isCancelled(room.id, recipient, fragment.packetId))
            return errorResponse("Packet already cancelled", Status::Conflict);
        if (!broker->ensureInbox(room.id, recipient, false))
            return QHttpServerResponse(QJsonObject{{"status", "queue_initializing"}}, Status::Accepted);
        const auto publication = broker->publicationState(
            room.id, recipient, fragment.packetId, fragment.index);
        if (publication == hyro::server::RabbitRelay::PublishState::Confirmed)
            return QHttpServerResponse(QJsonObject{{"status", "broker_confirmed"},
                {"packet_id", fragment.packetId}, {"index", fragment.index}}, Status::Accepted);
        if (publication == hyro::server::RabbitRelay::PublishState::Unknown) {
            const QByteArray serialized = hyro::server::makeFragmentEnvelope(fragment, me.id);
            if (!broker->publish(room.id, recipient, fragment.packetId,
                                 fragment.index, serialized))
                return errorResponse("Could not queue fragment", Status::ServiceUnavailable);
        }
        // Sender must retry the SAME packet/index until a real broker ACK.
        // The server deduplicates these retries while a confirm is pending.
        return QHttpServerResponse(QJsonObject{{"status", "broker_confirm_pending"},
            {"packet_id", fragment.packetId}, {"index", fragment.index}}, Status::Accepted);
    });

    http.route("/api/rooms/<arg>/fragments/<arg>/cancel", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &db, &broker](
                   const QString& idText, const QString& packetText,
                   const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!broker) return errorResponse("RabbitMQ transport disabled", Status::ServiceUnavailable);
        const QUuid uuid(packetText);
        if (uuid.isNull()) return errorResponse("Invalid packet ID", Status::BadRequest);
        const qint64 recipient = me.id == room.creatorId ? room.peerId : room.creatorId;
        const QString packetId = uuid.toString(QUuid::WithoutBraces);
        QSqlQuery query(db);
        if (!query.prepare(QStringLiteral(
                "INSERT INTO cancelled_fragments(room_id, recipient_id, sender_id, packet_id) "
                "VALUES(:room, :recipient, :sender, :packet) "
                "ON CONFLICT(room_id, recipient_id, packet_id) DO NOTHING")))
            return errorResponse("Cannot prepare cancellation", Status::InternalServerError);
        query.bindValue(QStringLiteral(":room"), room.id);
        query.bindValue(QStringLiteral(":recipient"), recipient);
        query.bindValue(QStringLiteral(":sender"), me.id);
        query.bindValue(QStringLiteral(":packet"), packetId);
        if (!query.exec())
            return errorResponse("Cannot persist cancellation", Status::InternalServerError);
        broker->cancelPacket(room.id, recipient, packetId);
        return QHttpServerResponse(QJsonObject{{"status", "cancelled"},
                                               {"packet_id", packetId}});
    });

    // The recipient may reject one incomplete packet without clearing the
    // shared room inbox. The peer sender is notified on the next HTTP POST.
    http.route("/api/rooms/<arg>/fragments/<arg>/reject", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions, &db, &broker](
                   const QString& idText, const QString& packetText,
                   const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.isJoined(room, me.id, bearerDigest(request)))
            return errorResponse("Join room before rejecting", Status::Conflict);
        if (!broker) return errorResponse("RabbitMQ transport disabled", Status::ServiceUnavailable);
        const QUuid uuid(packetText);
        if (uuid.isNull()) return errorResponse("Invalid packet ID", Status::BadRequest);
        const QString packetId = uuid.toString(QUuid::WithoutBraces);
        QSqlQuery query(db);
        if (!query.prepare(QStringLiteral(
                "INSERT INTO cancelled_fragments(room_id, recipient_id, sender_id, packet_id) "
                "VALUES(:room, :recipient, :sender, :packet) "
                "ON CONFLICT(room_id, recipient_id, packet_id) DO NOTHING")))
            return errorResponse("Cannot prepare cancellation", Status::InternalServerError);
        query.bindValue(QStringLiteral(":room"), room.id);
        query.bindValue(QStringLiteral(":recipient"), me.id);
        query.bindValue(QStringLiteral(":sender"),
                        me.id == room.creatorId ? room.peerId : room.creatorId);
        query.bindValue(QStringLiteral(":packet"), packetId);
        if (!query.exec())
            return errorResponse("Cannot persist cancellation", Status::InternalServerError);
        broker->cancelPacket(room.id, me.id, packetId);
        return QHttpServerResponse(QJsonObject{{"status", "cancelled"},
                                               {"packet_id", packetId}});
    });

    http.route("/api/rooms/<arg>/fragments", QHttpServerRequest::Method::Get,
               [authorizedRoom, roomError, &store, &roomSessions, &broker](
                   const QString& idText, const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.keysReady(room, me.id, bearerDigest(request)))
            return errorResponse("Both participants must complete DH exchange before receiving", Status::Forbidden);
        if (!broker || !broker->ready())
            return errorResponse("RabbitMQ unavailable", Status::ServiceUnavailable);
        const QJsonArray cancelled = broker->cancellations(room.id, me.id);
        if (!broker->ensureInbox(room.id, me.id, true))
            return QHttpServerResponse(QJsonObject{{"status", "queue_initializing"},
                                                 {"fragments", QJsonArray{}},
                                                 {"cancelled_packet_ids", cancelled}}, Status::Accepted);
        return QHttpServerResponse(QJsonObject{{"status", "ok"},
                                             {"fragments", broker->pending(room.id, me.id)},
                                             {"cancelled_packet_ids", cancelled}});
    });

    http.route("/api/rooms/<arg>/fragments/<arg>/ack", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &roomSessions, &broker](
                   const QString& idText, const QString& receiptId,
                   const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        if (!roomSessions.isJoined(room, me.id, bearerDigest(request)))
            return errorResponse("Join room before acknowledging", Status::Conflict);
        if (!broker || !broker->ready())
            return errorResponse("RabbitMQ unavailable", Status::ServiceUnavailable);
        if (QUuid(receiptId).isNull())
            return errorResponse("Invalid receipt id", Status::BadRequest);
        if (!broker->acknowledge(room.id, me.id, receiptId))
            return errorResponse("Receipt not found or no longer valid", Status::NotFound);
        return QHttpServerResponse(QJsonObject{{"status", "acknowledged"}});
    });
#endif

    http.route("/api/rooms/<arg>/close", QHttpServerRequest::Method::Post,
               [authorizedRoom, roomError, &store, &rooms, &roomSessions
#ifdef HYROGRAMM_ENABLE_RABBITMQ
                   , &broker
#endif
               ](const QString& idText,
                                              const QHttpServerRequest& request) -> QHttpServerResponse {
        RoomInfo room;
        const Status check = authorizedRoom(idText, request, &room);
        if (check != Status::Ok) return roomError(check);
        Account me;
        if (!authenticated(request, store, &me)) return roomError(Status::Unauthorized);
        const auto result = rooms.close(room.id, me.id);
        if (result == hyro::server::RoomCloseResult::Failed)
            return errorResponse("Database operation failed", Status::InternalServerError);
        if (result == hyro::server::RoomCloseResult::NotFound)
            return errorResponse("Room not found", Status::NotFound);
        roomSessions.forget(room.id);
#ifdef HYROGRAMM_ENABLE_RABBITMQ
        if (broker) broker->dropRoom(room.id, room.creatorId, room.peerId);
#endif
        return QHttpServerResponse(QJsonObject{{"status", "closed"}});
    });

    // Always retain the localhost listener for development on HONOR.
    // Optional second listener binds to the exact Tailscale IPv4 address only:
    // never expose the unaudited Qt HTTP API on 0.0.0.0 or the public LAN.
    QTcpServer localTcp;
    if (!localTcp.listen(QHostAddress::LocalHost, 8080) || !http.bind(&localTcp)) {
        qCritical() << "Cannot bind to 127.0.0.1:8080:" << localTcp.errorString();
        return 1;
    }
    const QString vpnIp = qEnvironmentVariable("HYRO_API_BIND_IP").trimmed();
    QTcpServer vpnTcp;
    if (!vpnIp.isEmpty()) {
        QHostAddress vpnHost;
        if (!vpnHost.setAddress(vpnIp) ||
            vpnHost.protocol() != QAbstractSocket::IPv4Protocol ||
            !vpnHost.isInSubnet(QHostAddress(QStringLiteral("100.64.0.0")), 10) ||
            !QNetworkInterface::allAddresses().contains(vpnHost)) {
            qCritical() << "HYRO_API_BIND_IP must be a Tailscale IPv4 address"
                        << "currently assigned to this computer (100.64.0.0/10):" << vpnIp;
            return 1;
        }
        if (!vpnTcp.listen(vpnHost, 8080) || !http.bind(&vpnTcp)) {
            qCritical() << "Cannot bind to Tailscale address" << vpnIp
                        << "on port 8080:" << vpnTcp.errorString();
            return 1;
        }
        qInfo().noquote() << QStringLiteral("HyroGrammServer: Tailscale API http://%1:8080").arg(vpnIp);
    }
    qInfo() << "HyroGrammServer: local API http://127.0.0.1:8080"
            << "(PostgreSQL and RabbitMQ remain local)";
    return app.exec();
}
