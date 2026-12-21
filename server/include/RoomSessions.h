#pragma once

#include "RoomStore.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QUuid>

namespace hyro::server {

enum class RoomSessionResult { Done, NotJoined, AlreadyPublished, InvalidParticipant };

class RoomSessions {
public:
    RoomSessionResult join(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest);
    RoomSessionResult leave(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest);
    RoomSessionResult publish(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest, const QByteArray& key);
    bool keysReady(const RoomInfo& room, qint64 userId,
                   const QByteArray& tokenDigest) const;
    bool isCurrentEpoch(const RoomInfo& room, qint64 userId,
                        const QByteArray& tokenDigest, const QString& epoch) const;
    bool isJoined(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest) const;
    bool peerKey(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest, QByteArray* key) const;
    QJsonObject status(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest) const;
    void forget(qint64 roomId);
    void forgetToken(const QByteArray& tokenDigest);
private:
    struct State {
        QByteArray creatorDigest;
        QByteArray peerDigest;
        QByteArray creatorKey;
        QByteArray peerKey;
        QString epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
    };
    QHash<qint64, State> states_;
};

}