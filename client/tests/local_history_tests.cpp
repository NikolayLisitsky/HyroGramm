#include "LocalHistoryStore.h"

#include <QCoreApplication>
#include <QFile>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <iostream>

using hyro::client::LocalHistoryStore;
using hyro::client::StoredMessage;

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
    }

    // All message texts in the SQLite file are stored as authenticated
    // ciphertext. No plaintext copied into the database.
    QFile raw(path);
    if (!must(raw.open(QIODevice::ReadOnly), "open sqlite file")) return 1;
    const QByteArray bytes = raw.readAll();
    if (!must(!bytes.contains("12345") && !bytes.contains("Correct Password"),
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
        store.close();
        if (!must(store.openAccount(QStringLiteral("27"), QStringLiteral("Another Password 123!"),
                                    &error, dir.path()), "second account")) return 1;
        entries.clear();
        if (!must(store.loadRoom(QStringLiteral("17"), &entries, &error) && entries.empty(),
                  "account isolation")) return 1;
    }

    std::cout << "HyroLocalHistoryTest: PASS\n";
    return 0;
}
