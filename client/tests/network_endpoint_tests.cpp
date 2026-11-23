#include "ApiClient.h"

#include <QCoreApplication>
#include <QDebug>
#include <QString>

static bool checkEndpoint(const QByteArray& url, bool expectedValid,
                          const QString& expectedBase = QString()) {
    if (url.isEmpty()) qunsetenv("HYRO_SERVER_URL");
    else qputenv("HYRO_SERVER_URL", url);
    hyro::client::ApiClient api;
    const bool valid = api.configurationError().isEmpty();
    if (valid != expectedValid || (valid && !expectedBase.isEmpty() && api.baseUrl() != expectedBase)) {
        qCritical() << "Endpoint test failed:" << url << "base:" << api.baseUrl()
                    << "error:" << api.configurationError();
        return false;
    }
    return true;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    bool ok = true;
    ok &= checkEndpoint({}, true, QStringLiteral("http://127.0.0.1:8080"));
    ok &= checkEndpoint("http://127.0.0.1:8080", true,
                        QStringLiteral("http://127.0.0.1:8080"));
    ok &= checkEndpoint("http://100.64.0.1:8080", true,
                        QStringLiteral("http://100.64.0.1:8080"));
    ok &= checkEndpoint("http://100.127.255.254:8080/", true,
                        QStringLiteral("http://100.127.255.254:8080"));
    ok &= checkEndpoint("http://100.128.0.1:8080", false);
    ok &= checkEndpoint("http://192.168.1.5:8080", false);
    ok &= checkEndpoint("http://0.0.0.0:8080", false);
    ok &= checkEndpoint("http://100.64.0.1:80", false);
    ok &= checkEndpoint("https://100.64.0.1:8080", false);
    ok &= checkEndpoint("http://100.64.0.1:8080/api", false);
    ok &= checkEndpoint("http://user:password@100.64.0.1:8080", false);
    ok &= checkEndpoint("http://100.64.0.1:8080/?token=abc", false);
    qunsetenv("HYRO_SERVER_URL");
    return ok ? 0 : 1;
}
