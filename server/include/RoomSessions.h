#pragma once

#include "RoomStore.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QUuid>

namespace hyro::server {

enum class RoomSessionResult { Done, NotJoined, AlreadyPublished, InvalidParticipant };

// Volatile DH public-key relay. NEVER receives a DH private key or session key.
// The server is single-threaded; this object must stay on its event-loop thread.
// On a server restart participants must rejoin and perform a new DH exchange.
class RoomSessions {
public:
    RoomSessionResult join(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest);
    RoomSessionResult leave(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest);
    RoomSessionResult publish(const RoomInfo& room, qint64 userId, const QByteArray& tokenDigest, const QByteArray& key);
    // Keys are ready when BOTH currently joined clients publish DH keys.
    // This is NOT peer identity authentication.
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
        QString epoch = QUuid::createUuid().toString(QUuid::WithoutBraces); // unique across resets and restarts
    };
    QHash<qint64, State> states_;
};

} // namespace hyro::server
