#include "ContactStore.h"
#include "ContactRules.h"

#include <QFile>
#include <QDateTime>
#include <QJsonObject>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <utility>

namespace hyro::server {
namespace {

QString idString(const QVariant& value) { return QString::number(value.toLongLong()); }

bool applyStatements(QSqlDatabase& db, const QString& filename) {
    QFile file(filename);
    if (!file.open(QIODevice::ReadOnly)) return false;
    if (!db.transaction()) return false;
    for (const QString& statement : QString::fromUtf8(file.readAll()).split(u';', Qt::SkipEmptyParts)) {
        if (statement.trimmed().isEmpty()) continue;
        QSqlQuery query(db);
        if (!query.exec(statement)) {
            db.rollback();
            return false;
        }
    }
    return db.commit();
}

ContactActionResult changeRequest(QSqlDatabase& db, qint64 userId, qint64 requestId,
                                  const QString& sql) {
    QSqlQuery q(db);
    if (!q.prepare(sql)) return ContactActionResult::Failed;
    q.bindValue(QStringLiteral(":me_requested"), userId);
    if (sql.contains(QStringLiteral(":me_low"))) q.bindValue(QStringLiteral(":me_low"), userId);
    if (sql.contains(QStringLiteral(":me_high"))) q.bindValue(QStringLiteral(":me_high"), userId);
    q.bindValue(QStringLiteral(":id"), requestId);
    if (!q.exec()) return ContactActionResult::Failed;
    return q.next() ? ContactActionResult::Done : ContactActionResult::NotFound;
}

} // namespace

ContactStore::ContactStore(QSqlDatabase connection) : db_(std::move(connection)) {}

bool ContactStore::applySchema(const QString& filename) { return applyStatements(db_, filename); }

bool ContactStore::searchUsers(qint64 requesterId, const QString& prefix, QJsonArray* users) {
    if (!users || !validContactSearchPrefix(prefix)) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT id, login FROM users "
        "WHERE id <> :me AND left(login, :prefix_len) = :prefix "
        "ORDER BY login LIMIT 20"))) return false;
    q.bindValue(QStringLiteral(":me"), requesterId);
    q.bindValue(QStringLiteral(":prefix"), prefix);
    q.bindValue(QStringLiteral(":prefix_len"), int(prefix.size()));
    if (!q.exec()) return false;
    QJsonArray found;
    while (q.next()) found.append(QJsonObject{{"id", idString(q.value(0))},
                                            {"login", q.value(1).toString()}});
    *users = found;
    return true;
}

ContactRequestResult ContactStore::sendRequest(qint64 senderId, const QString& recipientLogin,
                                                qint64* requestId) {
    QSqlQuery recipient(db_);
    if (!recipient.prepare(QStringLiteral("SELECT id FROM users WHERE login = :login")))
        return ContactRequestResult::Failed;
    recipient.bindValue(QStringLiteral(":login"), recipientLogin);
    if (!recipient.exec()) return ContactRequestResult::Failed;
    if (!recipient.next()) return ContactRequestResult::RecipientNotFound;
    const qint64 recipientId = recipient.value(0).toLongLong();
    if (senderId == recipientId) return ContactRequestResult::SelfRequest;
    const auto [low, high] = orderedUserIds(senderId, recipientId);

    QSqlQuery insert(db_);
    if (!insert.prepare(QStringLiteral(
        "INSERT INTO contact_links(user_low_id, user_high_id, requested_by, status) "
        "VALUES (:low, :high, :sender, 'pending') "
        "ON CONFLICT (user_low_id, user_high_id) DO NOTHING RETURNING id")))
        return ContactRequestResult::Failed;
    insert.bindValue(QStringLiteral(":low"), low);
    insert.bindValue(QStringLiteral(":high"), high);
    insert.bindValue(QStringLiteral(":sender"), senderId);
    if (!insert.exec()) return ContactRequestResult::Failed;
    if (insert.next()) {
        if (requestId) *requestId = insert.value(0).toLongLong();
        return ContactRequestResult::Created;
    }

    QSqlQuery existing(db_);
    if (!existing.prepare(QStringLiteral(
        "SELECT status, requested_by FROM contact_links "
        "WHERE user_low_id = :low AND user_high_id = :high")))
        return ContactRequestResult::Failed;
    existing.bindValue(QStringLiteral(":low"), low);
    existing.bindValue(QStringLiteral(":high"), high);
    if (!existing.exec() || !existing.next()) return ContactRequestResult::Failed;
    if (existing.value(0).toString() == QStringLiteral("accepted"))
        return ContactRequestResult::AlreadyContacts;
    return existing.value(1).toLongLong() == senderId
        ? ContactRequestResult::AlreadyRequested : ContactRequestResult::IncomingRequestExists;
}

bool ContactStore::listRequests(qint64 userId, QJsonArray* incoming, QJsonArray* outgoing) {
    if (!incoming || !outgoing) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT l.id, l.requested_by, l.created_at, "
        "u.id, u.login "
        "FROM contact_links l "
        "JOIN users u ON u.id = CASE WHEN l.user_low_id = :me_case "
        "THEN l.user_high_id ELSE l.user_low_id END "
        "WHERE l.status = 'pending' AND (l.user_low_id = :me_low OR l.user_high_id = :me_high) "
        "ORDER BY l.created_at DESC, l.id DESC"))) return false;
    q.bindValue(QStringLiteral(":me_case"), userId);
    q.bindValue(QStringLiteral(":me_low"), userId);
    q.bindValue(QStringLiteral(":me_high"), userId);
    if (!q.exec()) return false;
    QJsonArray in, out;
    while (q.next()) {
        QJsonObject entry{{"request_id", idString(q.value(0))},
                          {"user_id", idString(q.value(3))},
                          {"login", q.value(4).toString()},
                          {"created_at", q.value(2).toDateTime().toUTC().toString(Qt::ISODateWithMs)}};
        if (q.value(1).toLongLong() == userId) out.append(entry);
        else in.append(entry);
    }
    *incoming = in;
    *outgoing = out;
    return true;
}

bool ContactStore::listContacts(qint64 userId, QJsonArray* contacts) {
    if (!contacts) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT u.id, u.login, l.accepted_at FROM contact_links l "
        "JOIN users u ON u.id = CASE WHEN l.user_low_id = :me_case "
        "THEN l.user_high_id ELSE l.user_low_id END "
        "WHERE l.status = 'accepted' AND (l.user_low_id = :me_low OR l.user_high_id = :me_high) "
        "ORDER BY u.login"))) return false;
    q.bindValue(QStringLiteral(":me_case"), userId);
    q.bindValue(QStringLiteral(":me_low"), userId);
    q.bindValue(QStringLiteral(":me_high"), userId);
    if (!q.exec()) return false;
    QJsonArray found;
    while (q.next()) found.append(QJsonObject{{"user_id", idString(q.value(0))},
                                            {"login", q.value(1).toString()},
                                            {"accepted_at", q.value(2).toDateTime().toUTC().toString(Qt::ISODateWithMs)}});
    *contacts = found;
    return true;
}

ContactActionResult ContactStore::accept(qint64 userId, qint64 requestId) {
    if (!db_.transaction()) return ContactActionResult::Failed;
    QSqlQuery requester(db_);
    if (!requester.prepare(QStringLiteral(
            "SELECT requested_by FROM contact_links WHERE id = :id AND status = 'pending' "
            "AND requested_by <> :recipient AND "
            "(user_low_id = :low OR user_high_id = :high)"))) {
        db_.rollback();
        return ContactActionResult::Failed;
    }
    requester.bindValue(QStringLiteral(":id"), requestId);
    requester.bindValue(QStringLiteral(":recipient"), userId);
    requester.bindValue(QStringLiteral(":low"), userId);
    requester.bindValue(QStringLiteral(":high"), userId);
    if (!requester.exec()) {
        db_.rollback();
        return ContactActionResult::Failed;
    }
    if (!requester.next()) {
        db_.rollback();
        return ContactActionResult::NotFound;
    }
    const qint64 otherId = requester.value(0).toLongLong();
    const auto result = changeRequest(db_, userId, requestId, QStringLiteral(
        "UPDATE contact_links SET status = 'accepted', accepted_at = now() "
        "WHERE id = :id AND status = 'pending' AND requested_by <> :me_requested "
        "AND (user_low_id = :me_low OR user_high_id = :me_high) RETURNING id"));
    if (result != ContactActionResult::Done ||
        !recordEvent(userId, otherId, QStringLiteral("accepted"))) {
        db_.rollback();
        return result == ContactActionResult::NotFound ? result : ContactActionResult::Failed;
    }
    if (!db_.commit()) { db_.rollback(); return ContactActionResult::Failed; }
    return ContactActionResult::Done;
}

ContactActionResult ContactStore::reject(qint64 userId, qint64 requestId) {
    return changeRequest(db_, userId, requestId, QStringLiteral(
        "DELETE FROM contact_links WHERE id = :id AND status = 'pending' "
        "AND requested_by <> :me_requested AND (user_low_id = :me_low OR user_high_id = :me_high) "
        "RETURNING id"));
}

ContactActionResult ContactStore::cancel(qint64 userId, qint64 requestId) {
    return changeRequest(db_, userId, requestId, QStringLiteral(
        "DELETE FROM contact_links WHERE id = :id AND status = 'pending' "
        "AND requested_by = :me_requested RETURNING id"));
}

ContactActionResult ContactStore::remove(qint64 userId, qint64 otherUserId) {
    if (userId == otherUserId || otherUserId <= 0) return ContactActionResult::NotFound;
    const auto [low, high] = orderedUserIds(userId, otherUserId);
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "DELETE FROM contact_links WHERE user_low_id = :low AND user_high_id = :high "
        "AND status = 'accepted' RETURNING id"))) return ContactActionResult::Failed;
    q.bindValue(QStringLiteral(":low"), low);
    q.bindValue(QStringLiteral(":high"), high);
    if (!q.exec()) return ContactActionResult::Failed;
    return q.next() ? ContactActionResult::Done : ContactActionResult::NotFound;
}

bool ContactStore::recordEvent(qint64 actorId, qint64 peerId, const QString& action) {
    if (actorId <= 0 || peerId <= 0 || actorId == peerId ||
        (action != QStringLiteral("accepted") && action != QStringLiteral("removed")))
        return false;
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "INSERT INTO contact_events(actor_id, peer_id, action) "
            "VALUES(:actor, :peer, :action)"))) return false;
    query.bindValue(QStringLiteral(":actor"), actorId);
    query.bindValue(QStringLiteral(":peer"), peerId);
    query.bindValue(QStringLiteral(":action"), action);
    return query.exec();
}

bool ContactStore::listEvents(qint64 userId, qint64 afterId, QJsonArray* events) {
    if (!events || userId <= 0 || afterId < 0) return false;
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "SELECT e.id, e.actor_id, a.login, e.peer_id, p.login, e.action, e.created_at, "
            "EXISTS (SELECT 1 FROM contact_links c WHERE "
            "c.user_low_id = LEAST(e.actor_id, e.peer_id) AND "
            "c.user_high_id = GREATEST(e.actor_id, e.peer_id) AND "
            "c.status = 'accepted') AS contact_active_now "
            "FROM contact_events e "
            "JOIN users a ON a.id = e.actor_id "
            "JOIN users p ON p.id = e.peer_id "
            "WHERE (e.actor_id = :me_actor OR e.peer_id = :me_peer) AND e.id > :after "
            "ORDER BY e.id ASC LIMIT 100"))) return false;
    query.bindValue(QStringLiteral(":me_actor"), userId);
    query.bindValue(QStringLiteral(":me_peer"), userId);
    query.bindValue(QStringLiteral(":after"), afterId);
    if (!query.exec()) return false;
    QJsonArray result;
    while (query.next()) {
        const qint64 actor = query.value(1).toLongLong();
        const qint64 peer = query.value(3).toLongLong();
        QSqlQuery rooms(db_);
        if (!rooms.prepare(QStringLiteral(
                "SELECT id FROM secret_rooms WHERE "
                "LEAST(creator_id, peer_id) = :low AND "
                "GREATEST(creator_id, peer_id) = :high AND "
                "created_at <= :event_time ORDER BY id"))) return false;
        rooms.bindValue(QStringLiteral(":low"), std::min(actor, peer));
        rooms.bindValue(QStringLiteral(":high"), std::max(actor, peer));
        rooms.bindValue(QStringLiteral(":event_time"), query.value(6).toDateTime());
        if (!rooms.exec()) return false;
        QJsonArray roomIds;
        while (rooms.next()) roomIds.append(QString::number(rooms.value(0).toLongLong()));
        result.append(QJsonObject{
            {"id", QString::number(query.value(0).toLongLong())},
            {"actor_id", QString::number(actor)},
            {"actor_login", query.value(2).toString()},
            {"peer_id", QString::number(peer)},
            {"peer_login", query.value(4).toString()},
            {"action", query.value(5).toString()},
            {"created_at", query.value(6).toDateTime().toUTC().toString(Qt::ISODateWithMs)},
            {"contact_active_now", query.value(7).toBool()},
            {"room_ids", roomIds}
        });
    }
    *events = result;
    return true;
}

} // namespace hyro::server
