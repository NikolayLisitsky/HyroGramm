#pragma once

#include <QHash>
#include <QString>
#include <QtGlobal>

namespace hyro::server {

// In-memory, per-source fixed-window throttle for sensitive authentication
// routes. Restart clears counters. For production use a reverse proxy and
// distributed/edge rate limiting too; no trusted X-Forwarded-For is used.
class RequestLimiter final {
public:
    bool admit(const QString& scope, const QString& source, qint64 nowMs,
               int maxRequests, qint64 windowMs) {
        if (scope.isEmpty() || source.isEmpty() || maxRequests <= 0 || windowMs <= 0)
            return false;
        if (windows_.size() > 8192) {
            for (auto it = windows_.begin(); it != windows_.end();) {
                if (nowMs - it.value().started >= windowMs) it = windows_.erase(it);
                else ++it;
            }
            if (windows_.size() > 8192) windows_.clear();
        }
        Window& window = windows_[scope + QChar(u'|') + source];
        if (nowMs < window.started || nowMs - window.started >= windowMs) {
            window.started = nowMs;
            window.count = 0;
        }
        if (window.count >= maxRequests) return false;
        ++window.count;
        return true;
    }
private:
    struct Window {
        qint64 started = -1;
        int count = 0;
    };
    QHash<QString, Window> windows_;
};

} // namespace hyro::server
