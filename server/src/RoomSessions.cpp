#include "RoomSessions.h"

namespace hyro::server {
namespace {
bool participant(const RoomInfo& room, qint64 userId) {
    return userId == room.creatorId || userId == room.peerId;
}
void wipe(QByteArray& key) {
    key.fill(char(0));
    key.clear();
}
void resetKeys(QByteArray& a, QByteArray& b) {
    wipe(a);
    wipe(b);
}
}

RoomSessionResult RoomSessions::join(const RoomInfo& room, qint64 userId,
                                     const QByteArray& tokenDigest) {
    if (!participant(room, userId) || tokenDigest.size() != 32)
        return RoomSessionResult::InvalidParticipant;
    State& state = states_[room.id];
    QByteArray& joined = userId == room.creatorId ? state.creatorDigest : state.peerDigest;
    if (joined != tokenDigest) {
        // Reset only when an existing participant switches device/session.
        // A participant joining for the first time must not erase the
        // other participant's already published DH public key.
        if (!joined.isEmpty()) {
            resetKeys(state.creatorKey, state.peerKey);
            state.epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
        }
        joined = tokenDigest;
    }
    return RoomSessionResult::Done;
}

RoomSessionResult RoomSessions::leave(const RoomInfo& room, qint64 userId,
                                      const QByteArray& tokenDigest) {
    if (!participant(room, userId)) return RoomSessionResult::InvalidParticipant;
    auto it = states_.find(room.id);
    if (it == states_.end()) return RoomSessionResult::NotJoined;
    State& s = it.value();
    QByteArray& joined = userId == room.creatorId ? s.creatorDigest : s.peerDigest;
    if (tokenDigest.size() != 32 || joined != tokenDigest)
        return RoomSessionResult::NotJoined;
    wipe(joined);
    resetKeys(s.creatorKey, s.peerKey);
    s.epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (s.creatorDigest.isEmpty() && s.peerDigest.isEmpty()) states_.erase(it);
    return RoomSessionResult::Done;
}

RoomSessionResult RoomSessions::publish(const RoomInfo& room, qint64 userId,
                                        const QByteArray& tokenDigest, const QByteArray& key) {
    if (!participant(room, userId) || key.size() != 384)
        return RoomSessionResult::InvalidParticipant;
    auto it = states_.find(room.id);
    if (it == states_.end() || !isJoined(room, userId, tokenDigest))
        return RoomSessionResult::NotJoined;
    State& s = it.value();
    QByteArray& destination = userId == room.creatorId ? s.creatorKey : s.peerKey;
    if (!destination.isEmpty()) return RoomSessionResult::AlreadyPublished;
    destination = key;
    return RoomSessionResult::Done;
}

bool RoomSessions::keysReady(const RoomInfo& room, qint64 userId,
                             const QByteArray& tokenDigest) const {
    const auto it = states_.constFind(room.id);
    return isJoined(room, userId, tokenDigest) && it != states_.cend() &&
           !it->creatorDigest.isEmpty() && !it->peerDigest.isEmpty() &&
           !it->creatorKey.isEmpty() && !it->peerKey.isEmpty();
}

bool RoomSessions::isCurrentEpoch(const RoomInfo& room, qint64 userId,
                                  const QByteArray& tokenDigest,
                                  const QString& epoch) const {
    const auto it = states_.constFind(room.id);
    return isJoined(room, userId, tokenDigest) && it != states_.cend() &&
           !epoch.isEmpty() && it->epoch == epoch;
}

bool RoomSessions::isJoined(const RoomInfo& room, qint64 userId,
                            const QByteArray& tokenDigest) const {
    const auto it = states_.constFind(room.id);
    if (!participant(room, userId) || it == states_.cend() || tokenDigest.size() != 32) return false;
    return userId == room.creatorId ? it->creatorDigest == tokenDigest
                                    : it->peerDigest == tokenDigest;
}

bool RoomSessions::peerKey(const RoomInfo& room, qint64 userId,
                           const QByteArray& tokenDigest, QByteArray* key) const {
    if (!key || !isJoined(room, userId, tokenDigest)) return false;
    const auto it = states_.constFind(room.id);
    if (it == states_.cend() || it->creatorDigest.isEmpty() || it->peerDigest.isEmpty() ||
        it->creatorKey.isEmpty() || it->peerKey.isEmpty()) return false;
    *key = userId == room.creatorId ? it->peerKey : it->creatorKey;
    return true;
}

QJsonObject RoomSessions::status(const RoomInfo& room, qint64 userId,
                                 const QByteArray& tokenDigest) const {
    const auto it = states_.constFind(room.id);
    const bool valid = it != states_.cend();
    const bool creator = valid && !it->creatorDigest.isEmpty();
    const bool peer = valid && !it->peerDigest.isEmpty();
    const bool ready = creator && peer && !it->creatorKey.isEmpty() && !it->peerKey.isEmpty();
    return {{"joined", isJoined(room, userId, tokenDigest)},
            {"both_joined", creator && peer},
            {"both_keys_published", ready},
            {"epoch", valid ? it->epoch : QStringLiteral("0")}};
}

void RoomSessions::forget(qint64 roomId) {
    auto it = states_.find(roomId);
    if (it == states_.end()) return;
    resetKeys(it->creatorKey, it->peerKey);
    wipe(it->creatorDigest);
    wipe(it->peerDigest);
    states_.erase(it);
}

void RoomSessions::forgetToken(const QByteArray& tokenDigest) {
    if (tokenDigest.size() != 32) return;
    for (auto it = states_.begin(); it != states_.end();) {
        auto& s = it.value();
        bool changed = false;
        if (s.creatorDigest == tokenDigest) { wipe(s.creatorDigest); changed = true; }
        if (s.peerDigest == tokenDigest) { wipe(s.peerDigest); changed = true; }
        if (changed) {
            resetKeys(s.creatorKey, s.peerKey);
            s.epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
        }
        if (s.creatorDigest.isEmpty() && s.peerDigest.isEmpty()) it = states_.erase(it);
        else ++it;
    }
}

} // namespace hyro::server
