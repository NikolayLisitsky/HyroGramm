#include "ContactRules.h"

#include <QCoreApplication>

#include <cassert>
#include <iostream>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    using namespace hyro::server;
    assert((orderedUserIds(2, 5) == std::pair<qint64, qint64>{2, 5}));
    assert((orderedUserIds(5, 2) == std::pair<qint64, qint64>{2, 5}));
    assert(validContactSearchPrefix("al"));
    assert(validContactSearchPrefix("ab_c123"));
    assert(!validContactSearchPrefix("a"));
    assert(!validContactSearchPrefix("Alica"));
    assert(!validContactSearchPrefix("aa%"));
    assert(!validContactSearchPrefix("aa/") );
    assert(!validContactSearchPrefix(QString(33, QChar(u'a'))));
    qint64 id = 0;
    assert(parsePositiveId("42", &id) && id == 42);
    assert(!parsePositiveId("0", &id));
    assert(!parsePositiveId("-3", &id));
    assert(!parsePositiveId("18446744073709551616", &id));
    std::cout << "Contact rules: PASS\n";
    return 0;
}
