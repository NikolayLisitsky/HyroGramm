#include "RabbitRelay.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QTimer>
#include <QUuid>
#include <QDebug>
#include <algorithm>
#include <utility>
#include <exception>

namespace hyro::server {
namespace {
constexpr int kMaxAmqpInputBytes = 2 * 1024 * 1024;
constexpr int kMaxQueuedFragmentBytes = 70 * 1024;
}

QString RabbitRelay::queueName(qint64 roomId, qint64 recipientId) {
    return QStringLiteral("hyrogramm.room.%1.to.%2").arg(roomId).arg(recipientId);
}

RabbitRelay::RabbitRelay(Config config, QObject* parent)
    : QObject(parent), config_(std::move(config)) {
    connect(&socket_, &QTcpSocket::connected, this, [this] {
        try {
            connection_ = std::make_unique<AMQP::Connection>(
            static_cast<AMQP::ConnectionHandler*>(this),
            AMQP::Login(
                config_.username.toStdString(),
                config_.password.toStdString()
            ),
            config_.vhost.toStdString()
        );
        } catch (const std::exception& e) {
            lastError_ = QString::fromUtf8(e.what());
            scheduleReconnect();
        }
    });
    connect(&socket_, &QTcpSocket::readyRead, this, [this] { drainSocket(); });
    connect(&socket_, &QTcpSocket::disconnected, this, [this] {
        lastError_ = QStringLiteral("Broker connection closed");
        scheduleReconnect();
    });
    connect(&socket_, &QTcpSocket::errorOccurred, this,
            [this](QAbstractSocket::SocketError) {
                lastError_ = socket_.errorString();
                scheduleReconnect();
            });
}

RabbitRelay::~RabbitRelay() {
    // The channel must be destroyed before its connection.
    channel_.reset();
    connection_.reset();
    socket_.abort();
}

void RabbitRelay::start() {
    if (socket_.state() == QAbstractSocket::UnconnectedState)
        socket_.connectToHost(config_.host, config_.port);
}

bool RabbitRelay::ready() const { return ready_ && channel_ && channel_->usable(); }
QString RabbitRelay::statusText() const { return ready() ? QStringLiteral("connected") : lastError_; }

void RabbitRelay::onData(AMQP::Connection*, const char* data, size_t size) {
    if (socket_.state() != QAbstractSocket::ConnectedState ||
        size > static_cast<size_t>(kMaxAmqpInputBytes)) {
        scheduleReconnect();
        return;
    }
    socket_.write(data, static_cast<qint64>(size));
}

void RabbitRelay::onReady(AMQP::Connection*) {
    channel_ = std::make_unique<AMQP::Channel>(connection_.get());
    channel_->onError([this](const char* message) {
        lastError_ = QString::fromUtf8(message);
        scheduleReconnect();
    });
    channel_->setQos(32);
    channel_->onReady([this] {
        ready_ = true;
        qInfo() << "RabbitMQ AMQP channel ready";
    });
}

void RabbitRelay::onError(AMQP::Connection*, const char* message) {
    lastError_ = QString::fromUtf8(message);
    scheduleReconnect();
}
void RabbitRelay::onClosed(AMQP::Connection*) { scheduleReconnect(); }

void RabbitRelay::drainSocket() {
    incoming_.append(socket_.readAll());
    if (incoming_.size() > kMaxAmqpInputBytes) {
        lastError_ = QStringLiteral("AMQP receive buffer overflow");
        scheduleReconnect();
        return;
    }
    if (!connection_) return;
    while (!incoming_.isEmpty()) {
        const size_t consumed = connection_->parse(incoming_.data(), static_cast<size_t>(incoming_.size()));
        if (consumed == 0) break; // incomplete AMQP frame
        if (consumed > static_cast<size_t>(incoming_.size())) {
            scheduleReconnect();
            return;
        }
        incoming_.remove(0, static_cast<qsizetype>(consumed));
    }
}

void RabbitRelay::scheduleReconnect() {
    ready_ = false;
    if (reconnectScheduled_) return;
    reconnectScheduled_ = true;
    QTimer::singleShot(1200, this, [this] {
        // Never destroy an AMQP object from within one of its callbacks.
        channel_.reset();
        connection_.reset();
        incoming_.clear();
        deliveries_.clear(); // unacked messages will be redelivered by RabbitMQ
        creating_.clear();
        subscribed_.clear();
        socket_.abort();
        reconnectScheduled_ = false;
        start();
    });
}

bool RabbitRelay::ensureInbox(qint64 roomId, qint64 recipientId) {
    if (!ready() || roomId <= 0 || recipientId <= 0) return false;
    const QString name = queueName(roomId, recipientId);
    if (subscribed_.contains(name)) return true;
    if (creating_.contains(name)) return false;
    creating_.insert(name);
    const std::string wire = name.toStdString();
    channel_->declareQueue(wire, AMQP::durable)
        .onSuccess([this, name, wire](const std::string&, uint32_t, uint32_t) {
            if (!channel_) return;
            channel_->consume(wire)
                .onReceived([this, name](const AMQP::Message& m, uint64_t tag, bool) {
                    receive(name, m, tag);
                })
                .onSuccess([this, name](const std::string_view&) {
                    creating_.remove(name);
                    subscribed_.insert(name);
                })
                .onError([this, name](const char* err) {
                    creating_.remove(name);
                    lastError_ = QString::fromUtf8(err);
                });
        })
        .onError([this, name](const char* err) {
            creating_.remove(name);
            lastError_ = QString::fromUtf8(err);
        });
    return false;
}

bool RabbitRelay::publish(qint64 roomId, qint64 recipientId, const QByteArray& payload) {
    if (!ready() || !subscribed_.contains(queueName(roomId, recipientId)) ||
        payload.isEmpty() || payload.size() > kMaxQueuedFragmentBytes) return false;
    AMQP::Envelope envelope(payload.constData(), static_cast<size_t>(payload.size()));
    envelope.setPersistent();
    envelope.setContentType("application/vnd.hyrogramm.fragment+json");
    // A successful call queues frames in the client; it is NOT publisher confirmation.
    return channel_->publish("", queueName(roomId, recipientId).toStdString(), envelope,
                             AMQP::mandatory);
}

void RabbitRelay::receive(const QString& queue, const AMQP::Message& message,
                          uint64_t deliveryTag) {
    if (!channel_) return;
    if (message.bodySize() > static_cast<size_t>(kMaxQueuedFragmentBytes)) {
        channel_->reject(deliveryTag); // malformed or oversized broker entry
        return;
    }
    const QByteArray bytes(message.body(), static_cast<qsizetype>(message.bodySize()));
    const QJsonDocument doc = QJsonDocument::fromJson(bytes);
    if (!doc.isObject()) {
        channel_->reject(deliveryTag);
        return;
    }
    const auto values = queue.split('.');
    if (values.size() != 5) { channel_->reject(deliveryTag); return; }
    bool okRoom = false, okUser = false;
    const qint64 room = values.at(2).toLongLong(&okRoom);
    const qint64 recipient = values.at(4).toLongLong(&okUser);
    if (!okRoom || !okUser || room <= 0 || recipient <= 0) {
        channel_->reject(deliveryTag);
        return;
    }
    Receipt r;
    r.receiptId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    r.roomId = room;
    r.recipientId = recipient;
    r.fragment = doc.object();
    r.deliveryTag = deliveryTag;
    deliveries_[queue].append(r);
}

QJsonArray RabbitRelay::pending(qint64 roomId, qint64 recipientId, int limit) const {
    QJsonArray result;
    if (!ready()) return result;
    const auto list = deliveries_.value(queueName(roomId, recipientId));
    for (const auto& item : list) {
        if (result.size() >= std::clamp(limit, 1, 32)) break;
        QJsonObject object = item.fragment;
        object.insert(QStringLiteral("receipt_id"), item.receiptId);
        result.append(object);
    }
    return result;
}

bool RabbitRelay::acknowledge(qint64 roomId, qint64 recipientId,
                              const QString& receiptId) {
    if (!ready()) return false;
    auto it = deliveries_.find(queueName(roomId, recipientId));
    if (it == deliveries_.end()) return false;
    for (auto& item : it.value()) {
        if (item.receiptId != receiptId) continue;
        if (!channel_->ack(item.deliveryTag)) return false;
        // Remove our controlled ciphertext copy immediately after AMQP acknowledgement.
        it.value().removeIf([&](const Receipt& r) { return r.receiptId == receiptId; });
        if (it.value().isEmpty()) deliveries_.erase(it);
        return true;
    }
    return false;
}

void RabbitRelay::purgeLocal(const QString& queue) {
    deliveries_.remove(queue);
    creating_.remove(queue);
    subscribed_.remove(queue);
    if (ready()) channel_->removeQueue(queue.toStdString());
}

void RabbitRelay::dropRoom(qint64 roomId, qint64 creatorId, qint64 peerId) {
    purgeLocal(queueName(roomId, creatorId));
    purgeLocal(queueName(roomId, peerId));
}

} // namespace hyro::server
