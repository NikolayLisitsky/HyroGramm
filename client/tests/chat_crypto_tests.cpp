#include "ChatCrypto.h"

#include <QCoreApplication>
#include <QJsonObject>
#include <QUuid>

#include <iostream>
#include <stdexcept>

using hyro::client::ChatCrypto;
using hyro::client::RoomOptions;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void roundTrip(const RoomOptions& opts, const QString& text) {
    ChatCrypto alice, bob;
    const QString pubA = alice.startExchange();
    const QString pubB = bob.startExchange();
    const auto context = ChatCrypto::expectedContext(QStringLiteral("42"),
        QStringLiteral("100"), QStringLiteral("99"), opts);
    check(context.startsWith("HyroGramm-room-v1|42|99|100|"), "noncanonical context");
    alice.finishExchange(pubB, context, context);
    bob.finishExchange(pubA, context, context);
    check(alice.ready() && bob.ready(), "DH not ready");
    check(!alice.peerFingerprint().isEmpty(), "missing fingerprint");
    check(alice.verificationCode() == bob.verificationCode(), "peer verification code differs");
    check(alice.verificationCode().size() == 19, "unexpected verification code format");
    const QByteArray packet = alice.sealText(text, opts);
    check(bob.openText(packet, opts) == text, "encrypted text mismatch");

    const auto fragments = ChatCrypto::fragmentPacket(packet,
                       QUuid::createUuid().toString(QUuid::WithoutBraces));
    check(!fragments.isEmpty(), "packet not fragmented");
    QByteArray rebuilt;
    for (int i=0;i<fragments.size();++i) {
        const auto o = fragments[i];
        check(o.value("index").toInt() == i, "wrong fragment index");
        check(o.value("total").toInt() == fragments.size(), "wrong total");
        const QByteArray decoded = ChatCrypto::decodeBase64Canonical(
            o.value("ciphertext_base64").toString(), 64*1024);
        check(!decoded.isEmpty(), "noncanonical fragment");
        rebuilt += decoded;
    }
    check(rebuilt == packet, "fragment reassembly mismatch");
    check(bob.openText(rebuilt, opts) == text, "reassembled packet mismatch");

    QByteArray forged = rebuilt;
    forged[forged.size()/2] = char(forged.at(forged.size()/2) ^ 0x40);
    bool tamperRejected = false;
    try { (void)bob.openText(forged, opts); }
    catch (const std::exception&) { tamperRejected = true; }
    check(tamperRejected, "tampering not rejected");

    bool contextRejected = false;
    try { ChatCrypto rogue; (void)rogue.startExchange();
          rogue.finishExchange(pubB, QByteArray("wrong"), context); }
    catch (const std::exception&) { contextRejected = true; }
    check(contextRejected, "wrong key context not rejected");
    alice.reset();
    bob.reset();
    check(!alice.ready() && !bob.ready(), "key reset failed");
}

void authenticatedTranscriptAndEpoch() {
    const RoomOptions opts{"Camellia", "CTR", "PKCS7"};
    const auto context = ChatCrypto::expectedContext("72", "11", "15", opts);
    ChatCrypto a, b, c;
    const QString pa = a.startExchange();
    const QString pb = b.startExchange();
    (void)c.startExchange();
    a.finishExchange(pb, context, context, "epoch-1");
    b.finishExchange(pa, context, context, "epoch-1");
    check(a.verificationCode() == b.verificationCode(), "SAS differs in same epoch");
    c.finishExchange(pb, context, context, "epoch-2");
    check(c.verificationCode() != a.verificationCode(), "SAS must bind DH keys and epoch");
    check(a.openText(b.sealText("same epoch", opts), opts) == "same epoch",
          "cannot exchange messages after epoch binding");
    bool mismatch = false;
    try { (void)c.openText(a.sealText("secret", opts), opts); }
    catch (...) { mismatch = true; }
    check(mismatch, "different DH/epoch accepted a packet");
}

// A packet queued before a DH rotation cannot be opened with the newer key,
// but remains valid under the original generation if it is still in memory.
void delayedPacketFromPriorDhGeneration() {
    const RoomOptions options{"Camellia", "CBC", "PKCS7"};
    const QByteArray context = ChatCrypto::expectedContext(
        QStringLiteral("67"), QStringLiteral("100"), QStringLiteral("99"), options);

    ChatCrypto aliceOld, bobOld, aliceNew, bobNew;
    const QString oldAliceKey = aliceOld.startExchange();
    const QString oldBobKey = bobOld.startExchange();
    aliceOld.finishExchange(oldBobKey, context, context);
    bobOld.finishExchange(oldAliceKey, context, context);
    const QByteArray delayed = aliceOld.sealText(QStringLiteral("Отложенное сообщение"), options);

    const QString newAliceKey = aliceNew.startExchange();
    const QString newBobKey = bobNew.startExchange();
    aliceNew.finishExchange(newBobKey, context, context);
    bobNew.finishExchange(newAliceKey, context, context);

    bool newGenerationRejected = false;
    try { (void)bobNew.openText(delayed, options); }
    catch (const std::exception&) { newGenerationRejected = true; }
    check(newGenerationRejected, "new generation accepted an old ciphertext packet");
    check(bobOld.openText(delayed, options) == QStringLiteral("Отложенное сообщение"),
          "the archived generation could not authenticate queued ciphertext");
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    try {
        roundTrip({"Camellia","CBC","PKCS7"}, QStringLiteral("Привет, HyroGramm!"));
        roundTrip({"RC6","CTR","Zeros"}, QString(45000, QChar(u'Я')));
        roundTrip({"Camellia","OFB","ANSI_X923"}, QStringLiteral("Hello!"));
        delayedPacketFromPriorDhGeneration();
        authenticatedTranscriptAndEpoch();
        std::cout << "Chat client DH, context, authenticated message, fragmentation and tamper: PASS\n";
        std::cout << "Identity requires independent comparison of BOTH peers' verification codes.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Chat crypto test FAILED: " << e.what() << '\n';
        return 1;
    }
}
