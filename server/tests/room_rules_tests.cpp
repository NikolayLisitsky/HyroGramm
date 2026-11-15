#include "RoomProtocol.h"
#include "RoomSessions.h"

#include <QCoreApplication>

#include <cassert>
#include <iostream>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    using namespace hyro::server;
    const RoomOptions options{"Camellia", "CBC", "PKCS7"};
    assert(validRoomOptions(options));
    assert(!validRoomOptions({"DES", "CBC", "PKCS7"}));
    assert(!validRoomOptions({"RC6", "GCM", "PKCS7"}));
    assert(!validRoomOptions({"RC6", "CTR", "Custom"}));
    const auto a = roomKeyContext(7, 13, 5, options);
    assert(a == roomKeyContext(7, 5, 13, options));
    assert(a != roomKeyContext(8, 5, 13, options));
    assert(a != roomKeyContext(7, 5, 13, {"RC6", "CBC", "PKCS7"}));
    assert(roomKeyContext(0, 5, 13, options).isEmpty());
    QByteArray bytes;
    assert(decodeDhPublicKeyHex(QByteArray(768, 'a'), &bytes) && bytes.size() == 384);
    assert(!decodeDhPublicKeyHex(QByteArray(768, 'z'), &bytes));
    assert(!decodeDhPublicKeyHex(QByteArray(766, 'a'), &bytes));
    QString login;
    RoomOptions parsed;
    assert(parseRoomCreateBody(R"({"contact_login":"bob","cipher":"Camellia","mode":"CBC","padding":"PKCS7"})",
                               &parsed, &login));
    assert(login == "bob" && parsed.cipher == "Camellia");
    assert(!parseRoomCreateBody(R"({"contact_login":"bob","cipher":"DES","mode":"CBC","padding":"PKCS7"})",
                                &parsed, &login));

    RoomInfo r;
    r.id = 7;
    r.creatorId = 5;
    r.peerId = 13;
    r.options = options;
    RoomSessions sessions;
    const QByteArray first(384, 'a'), second(384, 'b');
    const QByteArray tokenA(32, 'a'), tokenB(32, 'b'), tokenOther(32, 'c');
    QByteArray key;
    assert(sessions.join(r, 22, tokenA) == RoomSessionResult::InvalidParticipant);
    assert(sessions.publish(r, 5, tokenA, first) == RoomSessionResult::NotJoined);
    assert(sessions.join(r, 5, tokenA) == RoomSessionResult::Done);
    assert(sessions.publish(r, 5, tokenA, first) == RoomSessionResult::Done);
    assert(sessions.publish(r, 5, tokenA, first) == RoomSessionResult::AlreadyPublished);
    assert(!sessions.peerKey(r, 5, tokenA, &key));
    assert(sessions.join(r, 13, tokenB) == RoomSessionResult::Done);
    // First join of the peer must preserve the creator's published key.
    assert(sessions.publish(r, 5, tokenA, first) == RoomSessionResult::AlreadyPublished);
    assert(sessions.publish(r, 13, tokenB, second) == RoomSessionResult::Done);
    assert(sessions.peerKey(r, 5, tokenA, &key) && key == second);
    assert(sessions.peerKey(r, 13, tokenB, &key) && key == first);
    assert(sessions.status(r, 5, tokenA).value("both_keys_published").toBool());
    const QString epochBefore = sessions.status(r, 5, tokenA).value("epoch").toString();
    assert(!epochBefore.isEmpty());
    assert(sessions.keysReady(r, 5, tokenA));
    assert(sessions.keysReady(r, 13, tokenB));
    assert(!sessions.keysReady(r, 5, tokenOther));
    assert(sessions.isCurrentEpoch(r, 5, tokenA, epochBefore));

    RoomInfo anotherRoom = r;
    anotherRoom.id = 8;
    anotherRoom.options = {"RC6", "PCBC", "Zeros"};
    assert(sessions.join(anotherRoom, 5, tokenA) == RoomSessionResult::Done);
    assert(sessions.publish(anotherRoom, 5, tokenA, first) == RoomSessionResult::Done);
    assert(sessions.join(anotherRoom, 13, tokenB) == RoomSessionResult::Done);
    assert(sessions.publish(anotherRoom, 13, tokenB, second) == RoomSessionResult::Done);
    assert(sessions.peerKey(anotherRoom, 5, tokenA, &key) && key == second);

    assert(sessions.leave(r, 13, tokenB) == RoomSessionResult::Done);
    assert(!sessions.peerKey(r, 5, tokenA, &key));
    const QString epochAfter = sessions.status(r, 5, tokenA).value("epoch").toString();
    assert(epochAfter != epochBefore);
    assert(!sessions.keysReady(r, 5, tokenA));
    assert(!sessions.isCurrentEpoch(r, 5, tokenA, epochBefore));
    // Leaving one room must not invalidate another room for the same contact pair.
    assert(sessions.peerKey(anotherRoom, 5, tokenA, &key) && key == second);
    assert(sessions.join(r, 13, tokenB) == RoomSessionResult::Done);
    assert(sessions.status(r, 5, tokenA).value("epoch").toString() == epochAfter);
    assert(sessions.publish(r, 5, tokenA, first) == RoomSessionResult::Done);
    assert(sessions.publish(r, 13, tokenB, second) == RoomSessionResult::Done);
    // A different device does not inherit the previous device's joined session.
    assert(!sessions.peerKey(r, 5, tokenOther, &key));
    assert(sessions.join(r, 5, tokenOther) == RoomSessionResult::Done);
    assert(!sessions.peerKey(r, 13, tokenB, &key));
    sessions.forgetToken(tokenOther);
    assert(!sessions.isJoined(r, 5, tokenOther));
    sessions.forget(r.id);
    assert(!sessions.peerKey(r, 5, tokenA, &key));
    // A fresh in-memory room must never reuse an old epoch (including after
    // a process restart). A numeric epoch starting at 1 caused stale keys.
    RoomSessions freshSessions;
    assert(freshSessions.join(r, 5, tokenA) == RoomSessionResult::Done);
    assert(freshSessions.status(r, 5, tokenA).value("epoch").toString() != epochAfter);
    std::cout << "Room rules and volatile key relay: PASS\n";
    return 0;
}
