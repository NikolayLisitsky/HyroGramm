#include "AuthSecurity.h"

#include <QCoreApplication>

#include <cstdlib>
#include <iostream>

#define CHECK(condition) do { \
    if (!(condition)) { std::cerr << "FAILED: " #condition << "\n"; std::abort(); } \
} while (false)

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    using namespace hyro::server;

    CHECK(isValidLogin("alice_123"));
    CHECK(!isValidLogin("AlicE"));
    CHECK(!isValidLogin("a"));
    CHECK(!isValidLogin("bob; DROP TABLE users"));
    CHECK(isValidPassword("strong-password-123"));
    CHECK(!isValidPassword("1234567"));

    const QByteArray hash = makePasswordHash("strong-password-123");
    CHECK(hash.startsWith("$hyro-pbkdf2-sha256$v1$150000$"));
    CHECK(!hash.contains("strong-password-123"));
    CHECK(verifyPassword("strong-password-123", hash));
    CHECK(!verifyPassword("incorrect-password", hash));
    CHECK(!verifyPassword("strong-password-123", QByteArray("$argon2id$old$hash")));
    CHECK(!verifyPassword("strong-password-123", hash + "!"));

    const QByteArray tokenA = newSessionToken();
    const QByteArray tokenB = newSessionToken();
    CHECK(tokenA.size() == 64);
    CHECK(tokenA != tokenB);
    CHECK(sessionTokenDigest(tokenA).size() == 32);
    CHECK(sessionTokenDigest(tokenA) != sessionTokenDigest(tokenB));
    CHECK(sessionTokenDigest("invalid").isEmpty());
    CHECK(sessionTokenDigest(QByteArray(64, 'z')).isEmpty());

    std::cout << "Login validation, project PBKDF2, verification and session tokens: PASS\n";
}
