#pragma once

#include "RoomProtocol.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QSqlDatabase>

namespace hyro::server {

struct RoomInfo {
    qint64 id = 0;
    qint64 creatorId = 0;
    qint64 peerId = 0;
    RoomOptions options;
    bool contactActive = true;
};

enum class RoomCreateResult { Created, NotContact, Failed };
enum class RoomLookupResult { Found, NotFound, Failed };
enum class RoomCloseResult { Closed, NotFound, Failed };

class RoomStore {
public:
    explicit RoomStore(QSqlDatabase db);
    bool applySchema(const QString& path);
    RoomCreateResult create(qint64 creatorId, const QString& peerLogin,
                            const RoomOptions& options, RoomInfo* created);
    RoomLookupResult findOpen(qint64 roomId, qint64 userId, RoomInfo* room);
    bool listOpen(qint64 userId, QJsonArray* rooms);
    RoomCloseResult close(qint64 roomId, qint64 userId);
    bool closeForPair(qint64 userId, qint64 otherUserId, QList<qint64>* ids);
    bool openForPair(qint64 userId, qint64 otherUserId, QList<qint64>* ids);
private:
    QSqlDatabase db_;
};

QJsonObject roomInfoJson(const RoomInfo& room);

} // namespace hyro::server
