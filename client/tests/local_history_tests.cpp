#include "LocalHistoryStore.h"

#include <QCoreApplication>
#include <QFile>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QUuid>

#include <iostream>

using hyro::client::LocalHistoryStore;
using hyro::client::StoredMessage;
using hyro::client::StagedFragment;

namespace {
bool must(bool condition, const char* message) {
    if (!condition) std::cerr << "FAILED: " << message << '\n';
    return condition;
}
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    if (!must(dir.isValid(), "temp dir")) return 1;
    QString error;
    const StoredMessage outgoing{QStringLiteral("17"), QStringLiteral("packet-001"),
        QStringLiteral("Вы"), QStringLiteral("Привет, Боб!\nСекретная строка 12345"),
        QStringLiteral("11:30:00"), true};
    const StoredMessage incoming{QStringLiteral("17"), QStringLiteral("packet-002"),
        QStringLiteral("Собеседник"), QStringLiteral("Ответ ✨"),
        QStringLiteral("11:30:01"), false};

    QString path;
    {
        LocalHistoryStore store;
        if (!must(store.openAccount(QStringLiteral("26"), QStringLiteral("Correct Password 123!"),
                                    &error, dir.path()), "open account: ")) {
            std::cerr << error.toStdString() << '\n'; return 1;
        }
        path = store.databasePath();
        bool inserted = false;
        if (!must(store.save(outgoing, &inserted, &error) && inserted, "save outgoing")) return 1;
        if (!must(store.save(incoming, &inserted, &error) && inserted, "save incoming")) return 1;
        if (!must(store.save(incoming, &inserted, &error) && !inserted, "deduplicate")) return 1;
        StoredMessage conflicting = incoming;
        conflicting.body = QStringLiteral("Modified packet");
        if (!must(!store.save(conflicting, &inserted, &error), "reject duplicate conflict")) return 1;
        QVector<StoredMessage> result;
        if (!must(store.loadRoom(QStringLiteral("17"), &result, &error), "load room")) return 1;
        if (!must(result.size() == 2 && result[0].body == outgoing.body &&
                  result[1].body == incoming.body && result[0].outgoing &&
                  !result[1].outgoing, "roundtrip and order")) return 1;
        result.clear();
        if (!must(store.loadRoom(QStringLiteral("18"), &result, &error) && result.isEmpty(),
                  "separate rooms")) return 1;

        // Durable encrypted staging before RabbitMQ ACK. Different packets
        // must not block one another, even after a client restart.
        const QString p1 = QStringLiteral("c6baec62-f4b6-43e6-8862-49c714ac9f01");
        const QString p2 = QStringLiteral("9b5d6902-26a2-430d-8182-260d9cd35ad4");
        StagedFragment one{p1, QStringLiteral("27"), 0, 3,
                           QByteArray("PRIVATE-TEST-CIPHERTEXT-CHUNK-00")};
        StagedFragment two = one;
        two.index = 1;
        two.ciphertext = QByteArray("PRIVATE-TEST-CIPHERTEXT-CHUNK-01");
        StagedFragment another{p2, QStringLiteral("27"), 0, 1, QByteArray("OTHER-PACKET")};
        if (!must(store.stageFragment(QStringLiteral("17"), one, &error), "stage chunk 0") ||
            !must(store.stageFragment(QStringLiteral("17"), two, &error), "stage chunk 1") ||
            !must(store.stageFragment(QStringLiteral("17"), another, &error), "stage another packet") ||
            !must(store.stageFragment(QStringLiteral("17"), one, &error), "idempotent duplicate")) return 1;
        StagedFragment conflict = one;
        conflict.ciphertext = QByteArray("TAMPERED");
        if (!must(!store.stageFragment(QStringLiteral("17"), conflict, &error),
                  "reject conflicting duplicate")) return 1;
        QList<StagedFragment> staged;
        const bool loaded = store.loadStagedRoom(QStringLiteral("17"), &staged, &error);
        const auto hasFragment = [&staged](const StagedFragment& expected) {
            for (const StagedFragment& item : staged) {
                if (item.packetId == expected.packetId &&
                    item.senderId == expected.senderId &&
                    item.index == expected.index &&
                    item.total == expected.total &&
                    item.ciphertext == expected.ciphertext)
                    return true;
            }
            return false;
        };
        if (!must(loaded && staged.size() == 3 && hasFragment(one) &&
                  hasFragment(two) && hasFragment(another),
                  "load staged chunks")) {
            if (!loaded) std::cerr << error.toStdString() << '\n';
            return 1;
        }
        if (!must(store.loadStagedRoom(QStringLiteral("18"), &staged, &error) && staged.isEmpty(),
                  "staged room isolation")) return 1;
        StagedFragment incomplete{QStringLiteral("18b4b9f9-72a0-49fa-8613-842dc03fc8df"),
                                  QStringLiteral("27"), 0, 1, QByteArray("UNFINISHED")};
        if (!must(store.stageFragment(QStringLiteral("18"), incomplete, &error),
                  "stage incomplete contact transfer")) return 1;
        const StoredMessage removal{QStringLiteral("18"), QStringLiteral("contact-event-42"),
                                    QStringLiteral("Система"), QStringLiteral("Контакт удалён"),
                                    QStringLiteral("12:00:00"), false};
        inserted = false;
        if (!must(store.saveContactEvent(removal, true, &inserted, &error) && inserted,
                  "save removal event atomically")) return 1;
        if (!must(store.loadStagedRoom(QStringLiteral("18"), &staged, &error) && staged.empty(),
                  "removal clears only pending data")) return 1;
        if (!must(store.stageFragment(QStringLiteral("18"), incomplete, &error),
                  "stage new transfer after reacceptance")) return 1;
        if (!must(store.saveContactEvent(removal, true, &inserted, &error) && !inserted,
                  "duplicate event is idempotent")) return 1;
        if (!must(store.loadStagedRoom(QStringLiteral("18"), &staged, &error) && staged.size() == 1,
                  "old event replay must not delete new transfer")) return 1;
    }

    // All message texts in the SQLite file are stored as authenticated
    // ciphertext. No plaintext copied into the database.
    QFile raw(path);
    if (!must(raw.open(QIODevice::ReadOnly), "open sqlite file")) return 1;
    const QByteArray bytes = raw.readAll();
    if (!must(!bytes.contains("12345") && !bytes.contains("Correct Password") &&
              !bytes.contains("PRIVATE-TEST-CIPHERTEXT-CHUNK-00"),
              "plaintext must not occur in sqlite")) return 1;

    {
        LocalHistoryStore store;
        if (!must(!store.openAccount(QStringLiteral("26"), QStringLiteral("Wrong Password 123!"),
                                     &error, dir.path()), "wrong password rejected")) return 1;
        if (!must(store.openAccount(QStringLiteral("26"), QStringLiteral("Correct Password 123!"),
                                    &error, dir.path()), "reopen: ")) {
            std::cerr << error.toStdString() << '\n'; return 1;
        }
        QVector<StoredMessage> entries;
        if (!must(store.loadRoom(QStringLiteral("17"), &entries, &error) && entries.size() == 2,
                  "persistence after restart")) return 1;

        QList<StagedFragment> recovered;
        if (!must(store.loadStagedRoom(QStringLiteral("17"), &recovered, &error) &&
                  recovered.size() == 3, "staged fragments survive restart")) return 1;
        if (!must(store.discardStagedPacket(QStringLiteral("17"),
                 QStringLiteral("c6baec62-f4b6-43e6-8862-49c714ac9f01"), &error),
                  "discard one cancelled packet")) return 1;
        recovered.clear();
        if (!must(store.loadStagedRoom(QStringLiteral("17"), &recovered, &error) &&
                  recovered.size() == 1 && recovered[0].packetId ==
                  QStringLiteral("9b5d6902-26a2-430d-8182-260d9cd35ad4"),
                  "cancel does not discard other packets")) return 1;
        if (!must(store.discardStagedRoom(QStringLiteral("17"), &error),
                  "remove staged fragments for deleted contact")) return 1;
        if (!must(store.loadStagedRoom(QStringLiteral("17"), &recovered, &error) &&
                  recovered.empty(), "staged chunks removed")) return 1;
        entries.clear();
        if (!must(store.loadRoom(QStringLiteral("17"), &entries, &error) &&
                  entries.size() == 2, "history survives deletion of staged chunks")) return 1;
        store.close();
        if (!must(store.openAccount(QStringLiteral("27"), QStringLiteral("Another Password 123!"),
                                    &error, dir.path()), "second account")) return 1;
        entries.clear();
        if (!must(store.loadRoom(QStringLiteral("17"), &entries, &error) && entries.empty(),
                  "account isolation")) return 1;
        QList<StagedFragment> isolated;
        if (!must(store.loadStagedRoom(QStringLiteral("17"), &isolated, &error) &&
                  isolated.isEmpty(), "staged account isolation")) return 1;
    }

    std::cout << "HyroLocalHistoryTest: PASS\n";
    return 0;
}
