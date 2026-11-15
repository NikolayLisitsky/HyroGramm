#include "RequestLimiter.h"
#include <QCoreApplication>
#include <cassert>
#include <iostream>

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    hyro::server::RequestLimiter limit;
    assert(!limit.admit("login", "", 100, 2, 1000));
    assert(limit.admit("login", "127.0.0.1", 100, 2, 1000));
    assert(limit.admit("login", "127.0.0.1", 101, 2, 1000));
    assert(!limit.admit("login", "127.0.0.1", 200, 2, 1000));
    assert(limit.admit("register", "127.0.0.1", 200, 2, 1000));
    assert(limit.admit("login", "127.0.0.2", 200, 2, 1000));
    assert(limit.admit("login", "127.0.0.1", 1101, 2, 1000));
    std::cout << "Per-IP auth request throttling: PASS\n";
}
