#pragma once

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QString>

#include <functional>

namespace hyro::client {

struct ApiResponse {
    int status = 0;
    QJsonObject data;
    QString error;
    [[nodiscard]] bool ok() const noexcept { return status >= 200 && status < 300; }
};

class ApiClient final : public QObject {
public:
    using Callback = std::function<void(const ApiResponse&)>;

    explicit ApiClient(QObject* parent = nullptr);
    void setToken(const QString& token) { token_ = token.toUtf8(); }
    void clearToken() { token_.fill('\0'); token_.clear(); }
    [[nodiscard]] bool authenticated() const { return !token_.isEmpty(); }

    void get(const QString& path, Callback callback);
    void post(const QString& path, const QJsonObject& body, Callback callback);
    void remove(const QString& path, Callback callback);

private:
    void request(const QByteArray& method, const QString& path,
                 const QJsonObject* body, Callback callback);
    QNetworkAccessManager manager_;
    QByteArray token_;
};

} // namespace hyro::client
