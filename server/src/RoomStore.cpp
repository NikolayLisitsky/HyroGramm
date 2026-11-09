#include "RoomStore.h"

#include <QFile>
#include <QDebug>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QVariant>

#include <algorithm>
#include <utility>

namespace hyro::server {
namespace {
RoomInfo readRoom(const QSqlQuery& q) {
    RoomInfo r;
    r.id = q.value(0).toLongLong();
    r.creatorId = q.value(1).toLongLong();
    r.peerId = q.value(2).toLongLong();
    r.options = {q.value(3).toString(), q.value(4).toString(), q.value(5).toString()};
    if (q.record().count() > 6) r.contactActive = q.value(6).toBool();
    return r;
}
}

QJsonObject roomInfoJson(const RoomInfo& r) {
    return {{"room_id", QString::number(r.id)},
            {"creator_id", QString::number(r.creatorId)},
            {"peer_id", QString::number(r.peerId)},
            {"cipher", r.options.cipher}, {"mode", r.options.mode},
            {"padding", r.options.padding}, {"status", "open"},
            {"contact_active", r.contactActive}};
}

RoomStore::RoomStore(QSqlDatabase db) : db_(std::move(db)) {}

bool RoomStore::applySchema(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || !db_.transaction()) return false;
    for (const QString& part : QString::fromUtf8(file.readAll()).split(u';', Qt::SkipEmptyParts)) {
        if (part.trimmed().isEmpty()) continue;
        QSqlQuery q(db_);
        if (!q.exec(part)) { db_.rollback(); return false; }
    }
    return db_.commit();
}

RoomCreateResult RoomStore::create(qint64 creatorId, const QString& peerLogin,
                                   const RoomOptions& options, RoomInfo* created) {
    if (!validRoomOptions(options) || creatorId <= 0) return RoomCreateResult::Failed;
    QSqlQuery peer(db_);
    if (!peer.prepare(QStringLiteral("SELECT id FROM users WHERE login = :login")))
        return RoomCreateResult::Failed;
    peer.bindValue(QStringLiteral(":login"), peerLogin);
    if (!peer.exec()) return RoomCreateResult::Failed;
    if (!peer.next()) return RoomCreateResult::NotContact;
    const qint64 other = peer.value(0).toLongLong();
    if (creatorId == other) return RoomCreateResult::NotContact;
    const qint64 low = std::min(creatorId, other);
    const qint64 high = std::max(creatorId, other);

    // Each room has a distinct room_id and independent volatile DH state and AMQP inbox.
    // The INSERT checks accepted contacts atomically in the same SQL statement.
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "INSERT INTO secret_rooms(creator_id, peer_id, cipher, mode, padding) "
        "SELECT :creator, :peer, :cipher, :mode, :padding "
        "FROM contact_links "
        "WHERE user_low_id = :low AND user_high_id = :high AND status = 'accepted' "
        "RETURNING id, creator_id, peer_id, cipher, mode, padding"))) {
        qWarning().noquote() << "RoomStore::create INSERT prepare:" << q.lastError().text();
        return RoomCreateResult::Failed;
    }
    q.bindValue(QStringLiteral(":creator"), creatorId);
    q.bindValue(QStringLiteral(":peer"), other);
    q.bindValue(QStringLiteral(":cipher"), options.cipher);
    q.bindValue(QStringLiteral(":mode"), options.mode);
    q.bindValue(QStringLiteral(":padding"), options.padding);
    q.bindValue(QStringLiteral(":low"), low);
    q.bindValue(QStringLiteral(":high"), high);
    if (!q.exec()) {
        qWarning().noquote() << "RoomStore::create INSERT exec:" << q.lastError().text();
        return RoomCreateResult::Failed;
    }
    if (q.next()) { if (created) *created = readRoom(q); return RoomCreateResult::Created; }
    // No INSERT row means the users are not currently accepted contacts.
    return RoomCreateResult::NotContact;
}

RoomLookupResult RoomStore::findOpen(qint64 roomId, qint64 userId, RoomInfo* room) {
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT r.id, r.creator_id, r.peer_id, r.cipher, r.mode, r.padding "
        "FROM secret_rooms r JOIN contact_links c "
        "ON c.user_low_id = LEAST(r.creator_id, r.peer_id) "
        "AND c.user_high_id = GREATEST(r.creator_id, r.peer_id) "
        "WHERE r.id = :room AND r.status = 'open' AND c.status = 'accepted' "
        "AND (:me_creator = r.creator_id OR :me_peer = r.peer_id)")))
        return RoomLookupResult::Failed;
    q.bindValue(QStringLiteral(":room"), roomId);
    q.bindValue(QStringLiteral(":me_creator"), userId);
    q.bindValue(QStringLiteral(":me_peer"), userId);
    if (!q.exec()) return RoomLookupResult::Failed;
    if (!q.next()) return RoomLookupResult::NotFound;
    if (room) *room = readRoom(q);
    return RoomLookupResult::Found;
}

bool RoomStore::listOpen(qint64 userId, QJsonArray* rooms) {
    if (!rooms) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "SELECT r.id, r.creator_id, r.peer_id, r.cipher, r.mode, r.padding, "
        "EXISTS(SELECT 1 FROM contact_links c WHERE "
        "c.user_low_id = LEAST(r.creator_id, r.peer_id) AND "
        "c.user_high_id = GREATEST(r.creator_id, r.peer_id) AND "
        "c.status = 'accepted') AS contact_active "
        "FROM secret_rooms r WHERE r.status = 'open' "
        "AND (r.creator_id = :creator OR r.peer_id = :peer) ORDER BY r.id DESC")))
        return false;
    q.bindValue(QStringLiteral(":creator"), userId);
    q.bindValue(QStringLiteral(":peer"), userId);
    if (!q.exec()) return false;
    QJsonArray result;
    while (q.next()) result.append(roomInfoJson(readRoom(q)));
    *rooms = result;
    return true;
}

RoomCloseResult RoomStore::close(qint64 roomId, qint64 userId) {
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "UPDATE secret_rooms SET status = 'closed', closed_at = now() "
        "WHERE id = :room AND status = 'open' "
        "AND (creator_id = :creator OR peer_id = :peer) RETURNING id")))
        return RoomCloseResult::Failed;
    q.bindValue(QStringLiteral(":room"), roomId);
    q.bindValue(QStringLiteral(":creator"), userId);
    q.bindValue(QStringLiteral(":peer"), userId);
    if (!q.exec()) return RoomCloseResult::Failed;
    return q.next() ? RoomCloseResult::Closed : RoomCloseResult::NotFound;
}

bool RoomStore::closeForPair(qint64 userId, qint64 otherUserId, QList<qint64>* ids) {
    if (!ids) return false;
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral(
        "UPDATE secret_rooms SET status = 'closed', closed_at = now() "
        "WHERE status = 'open' AND LEAST(creator_id, peer_id) = :low "
        "AND GREATEST(creator_id, peer_id) = :high RETURNING id"))) return false;
    q.bindValue(QStringLiteral(":low"), std::min(userId, otherUserId));
    q.bindValue(QStringLiteral(":high"), std::max(userId, otherUserId));
    if (!q.exec()) {
        qWarning().noquote() << "RoomStore::closeForPair exec:" << q.lastError().text();
        return false;
    }
    QList<qint64> closed;
    while (q.next()) closed.append(q.value(0).toLongLong());
    *ids = closed;
    return true;
}

bool RoomStore::openForPair(qint64 userId, qint64 otherUserId, QList<qint64>* ids) {
    if (!ids) return false;
    QSqlQuery query(db_);
    if (!query.prepare(QStringLiteral(
            "SELECT id FROM secret_rooms WHERE status = 'open' "
            "AND LEAST(creator_id, peer_id) = :low "
            "AND GREATEST(creator_id, peer_id) = :high"))) return false;
    query.bindValue(QStringLiteral(":low"), std::min(userId, otherUserId));
    query.bindValue(QStringLiteral(":high"), std::max(userId, otherUserId));
    if (!query.exec()) return false;
    QList<qint64> result;
    while (query.next()) result.append(query.value(0).toLongLong());
    *ids = result;
    return true;
}

} // namespace hyro::server
