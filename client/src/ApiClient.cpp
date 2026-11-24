#include "ApiClient.h"

#include <QHostAddress>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

#include <utility>

namespace hyro::client {

ApiClient::ApiClient(QObject* parent) : QObject(parent), manager_(this) {
    // Never send credentials over cleartext HTTP to arbitrary remote addresses.
    // The only remote endpoint supported by this training client is a numeric
    // Tailscale IPv4 address. The VPN must be connected before use.
    const QString configured = qEnvironmentVariable("HYRO_SERVER_URL").trimmed();
    if (configured.isEmpty()) return;

    const QUrl parsed(configured, QUrl::StrictMode);
    QHostAddress host;
    const bool validHost = host.setAddress(parsed.host()) &&
        host.protocol() == QAbstractSocket::IPv4Protocol &&
        (host == QHostAddress::LocalHost ||
         host.isInSubnet(QHostAddress(QStringLiteral("100.64.0.0")), 10));
    const bool validUrl = parsed.isValid() &&
        parsed.scheme() == QStringLiteral("http") &&
        parsed.port() == 8080 &&
        parsed.userInfo().isEmpty() &&
        (parsed.path().isEmpty() || parsed.path() == QStringLiteral("/")) &&
        !parsed.hasQuery() && !parsed.hasFragment() && validHost;

    if (!validUrl) {
        configurationError_ = QStringLiteral(
            "HYRO_SERVER_URL должен иметь вид http://127.0.0.1:8080 "
            "или http://100.x.y.z:8080 (Tailscale IPv4). Другие адреса "
            "запрещены, чтобы не раскрывать токен через HTTP.");
        return;
    }
    baseUrl_ = QStringLiteral("http://%1:8080").arg(host.toString());
}

void ApiClient::get(const QString& path, Callback callback) {
    request("GET", path, nullptr, std::move(callback));
}
void ApiClient::post(const QString& path, const QJsonObject& body, Callback callback) {
    request("POST", path, &body, std::move(callback));
}
void ApiClient::remove(const QString& path, Callback callback) {
    request("DELETE", path, nullptr, std::move(callback));
}

void ApiClient::request(const QByteArray& method, const QString& path,
                        const QJsonObject* body, Callback callback) {
    if (!configurationError_.isEmpty()) {
        callback(ApiResponse{0, {}, configurationError_});
        return;
    }
    if (!path.startsWith(u'/') || path.startsWith(QStringLiteral("//"))) {
        callback(ApiResponse{0, {}, QStringLiteral("Invalid API path")});
        return;
    }
    QNetworkRequest request(QUrl(baseUrl_ + path));
    // No redirects: never forward the bearer token to another origin.
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         static_cast<int>(QNetworkRequest::ManualRedirectPolicy));
    // A full ciphertext fragment can be slow over a relayed VPN connection.
    // Qt transfer timeout measures inactivity, not total request duration.
    const bool fragmentTransfer = path.endsWith(QStringLiteral("/fragments"));
    request.setTransferTimeout(fragmentTransfer ? 60000 : 12000);
    request.setRawHeader("Accept", "application/json");
    if (!token_.isEmpty()) request.setRawHeader("Authorization", "Bearer " + token_);
    QByteArray payload;
    if (body) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        payload = QJsonDocument(*body).toJson(QJsonDocument::Compact);
    }

    QNetworkReply* reply = nullptr;
    if (method == "GET") reply = manager_.get(request);
    else if (method == "POST") reply = manager_.post(request, payload);
    else reply = manager_.sendCustomRequest(request, method);
    QObject::connect(reply, &QNetworkReply::finished, this,
                     [reply, callback = std::move(callback)]() mutable {
        ApiResponse result;
        result.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        // A reply may have received HTTP headers but then lost its body.
        // Never treat a failed transport with a 2xx header as a successful ACK.
        if (result.ok() && reply->error() != QNetworkReply::NoError)
            result.status = 0;
        const QByteArray raw = reply->readAll();
        const QJsonDocument document = QJsonDocument::fromJson(raw);
        if (document.isObject()) result.data = document.object();
        if (!result.ok()) {
            result.error = result.data.value(QStringLiteral("error")).toString();
            if (result.error.isEmpty()) result.error = reply->errorString();
            if (result.status) result.error.prepend(QStringLiteral("HTTP %1: ").arg(result.status));
        }
        reply->deleteLater();
        callback(result);
    });
}

} // namespace hyro::client
