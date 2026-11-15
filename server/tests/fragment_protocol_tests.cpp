#include "FragmentProtocol.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>
#include <cassert>

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    using namespace hyro::server;
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QByteArray raw = QByteArray::fromHex("0041ff00808000");
    const QString epoch = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QJsonObject good{{"packet_id", id}, {"epoch", epoch}, {"index", 0}, {"total", 2},
                           {"ciphertext_base64", QString::fromLatin1(raw.toBase64())}};
    auto encoded = [](QJsonObject o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); };
    FragmentInput f;
    assert(decodeFragmentInput(encoded(good), &f));
    assert(f.ciphertext == raw && f.index == 0 && f.total == 2 && f.epoch == epoch);
    const auto env = QJsonDocument::fromJson(makeFragmentEnvelope(f, 123)).object();
    assert(env.value("sender_id").toString() == "123");
    assert(env.value("epoch").toString() == epoch);
    assert(env.value("ciphertext_base64").toString().toLatin1() == raw.toBase64());

    auto wrong = good;
    wrong.remove("epoch");
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good;
    wrong["index"] = 2;
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["total"] = 1280;
    assert(decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["total"] = 1281;
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["packet_id"] = "not-a-uuid";
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["ciphertext_base64"] = "//// invalid base64";
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["index"] = 0.5;
    assert(!decodeFragmentInput(encoded(wrong), &f));
    wrong = good; wrong["ciphertext_base64"] = QString::fromLatin1(QByteArray(65 * 1024, '\1').toBase64());
    assert(!decodeFragmentInput(encoded(wrong), &f));
    return 0;
}
