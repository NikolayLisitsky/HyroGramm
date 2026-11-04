#include "ApiClient.h"

#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

#include <utility>

namespace hyro::client {

ApiClient::ApiClient(QObject* parent) : QObject(parent), manager_(this) {}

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
    // The current server binds only to localhost, without TLS.
    // Do not transmit bearer tokens to a remote HTTP host.
    if (!path.startsWith(u'/') || path.startsWith(QStringLiteral("//"))) {
        callback(ApiResponse{0, {}, QStringLiteral("Invalid API path")});
        return;
    }
    QNetworkRequest request(QUrl(QStringLiteral("http://127.0.0.1:8080") + path));
    request.setTransferTimeout(12000);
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
