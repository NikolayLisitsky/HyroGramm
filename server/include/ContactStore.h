#pragma once

#include <QJsonArray>
#include <QSqlDatabase>
#include <QString>

namespace hyro::server {

enum class ContactRequestResult {
    Created,
    RecipientNotFound,
    SelfRequest,
    AlreadyRequested,
    IncomingRequestExists,
    AlreadyContacts,
    Failed
};

enum class ContactActionResult { Done, NotFound, Failed };

// Uses the same single-threaded PostgreSQL connection as AuthStore.
// A canonical pair in the database prevents cross-requests and duplicate contacts.
class ContactStore {
public:
    explicit ContactStore(QSqlDatabase connection);

    bool applySchema(const QString& filename);
    bool searchUsers(qint64 requesterId, const QString& prefix, QJsonArray* users);
    ContactRequestResult sendRequest(qint64 senderId, const QString& recipientLogin, qint64* requestId);
    bool listRequests(qint64 userId, QJsonArray* incoming, QJsonArray* outgoing);
    bool listContacts(qint64 userId, QJsonArray* contacts);
    ContactActionResult accept(qint64 userId, qint64 requestId);
    ContactActionResult reject(qint64 userId, qint64 requestId);
    ContactActionResult cancel(qint64 userId, qint64 requestId);
    ContactActionResult remove(qint64 userId, qint64 otherUserId);
    bool recordEvent(qint64 actorId, qint64 peerId, const QString& action);
    bool listEvents(qint64 userId, qint64 afterId, QJsonArray* events);

private:
    QSqlDatabase db_;
};

} // namespace hyro::server
