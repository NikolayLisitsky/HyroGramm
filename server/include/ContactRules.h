#pragma once

#include <QString>

#include <algorithm>
#include <utility>

namespace hyro::server {

inline std::pair<qint64, qint64> orderedUserIds(qint64 first, qint64 second) {
    return {std::min(first, second), std::max(first, second)};
}

inline bool validContactSearchPrefix(const QString& prefix) {
    if (prefix.size() < 2 || prefix.size() > 32) return false;
    if (prefix.front() < QChar(u'a') || prefix.front() > QChar(u'z')) return false;
    for (const QChar ch : prefix) {
        if ((ch < QChar(u'a') || ch > QChar(u'z')) &&
            (ch < QChar(u'0') || ch > QChar(u'9')) && ch != QChar(u'_')) return false;
    }
    return true;
}

inline bool parsePositiveId(const QString& text, qint64* result) {
    if (text.isEmpty() || text.size() > 19) return false;
    for (const QChar ch : text) if (ch < QChar(u'0') || ch > QChar(u'9')) return false;
    bool ok = false;
    const qint64 id = text.toLongLong(&ok);
    if (!ok || id <= 0) return false;
    if (result) *result = id;
    return true;
}

} // namespace hyro::server
