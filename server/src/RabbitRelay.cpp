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
                AMQP::Login(config_.username.toStdString(), config_.password.toStdString()),
                config_.vhost.toStdString());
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
    channel_->setQos(1536); // safety bound: encrypted chunks are now ACKed once persisted to SQLite
    channel_->onReady([this] {
        // A successful publish() call only writes AMQP frames locally.
        // Do not report success to the HTTP sender until the broker confirms
        // persistence/routing of this individual fragment.
        channel_->confirmSelect()
            .onSuccess([this] {
                ready_ = true;
                nextPublicationTag_ = 1;
                qInfo() << "RabbitMQ AMQP channel ready (publisher confirms enabled)";
            })
            .onAck([this](uint64_t tag, bool multiple) {
                confirmPublication(tag, multiple, true);
            })
            .onNack([this](uint64_t tag, bool multiple, bool) {
                confirmPublication(tag, multiple, false);
            })
            .onError([this](const char* error) {
                lastError_ = QString::fromUtf8(error);
                scheduleReconnect();
            });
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
        // Confirm sequence numbers belong to a channel instance, not a socket.
        // Unconfirmed sends may or may not have reached RabbitMQ; retries are
        // safe at the packet/index level and receiver deduplicates chunks.
        for (auto it = unconfirmedPublications_.cbegin();
             it != unconfirmedPublications_.cend(); ++it)
            publicationStates_.remove(it.value());
        unconfirmedPublications_.clear();
        recentConfirmations_.clear();
        publicationStates_.clear();
        nextPublicationTag_ = 1;
        pendingOffsets_.clear();
        declaring_.clear();
        declared_.clear();
        subscribing_.clear();
        subscribed_.clear();
        socket_.abort();
        reconnectScheduled_ = false;
        start();
    });
}

bool RabbitRelay::ensureInbox(qint64 roomId, qint64 recipientId, bool subscribe) {
    if (!ready() || roomId <= 0 || recipientId <= 0) return false;
    const QString name = queueName(roomId, recipientId);
    const std::string wire = name.toStdString();

    if (!declared_.contains(name)) {
        if (declaring_.contains(name)) return false;
        declaring_.insert(name);
        channel_->declareQueue(wire, AMQP::durable)
            .onSuccess([this, name](const std::string&, uint32_t, uint32_t) {
                declaring_.remove(name);
                declared_.insert(name);
                qInfo() << "RabbitMQ inbox declared" << name;
            })
            .onError([this, name](const char* err) {
                declaring_.remove(name);
                lastError_ = QString::fromUtf8(err);
                qWarning() << "RabbitMQ could not declare inbox" << name << lastError_;
            });
        return false;
    }

    // A producer is never allowed to consume from the recipient's queue.
    // The durable queue retains messages at the broker until the recipient
    // actually fetches them. An offline recipient need not join the DH session.
    if (!subscribe) return true;
    if (subscribed_.contains(name)) return true;
    if (subscribing_.contains(name)) return false;
    subscribing_.insert(name);
    channel_->consume(wire)
        .onReceived([this, name](const AMQP::Message& m, uint64_t tag, bool) {
            receive(name, m, tag);
        })
        .onSuccess([this, name](const std::string_view&) {
            subscribing_.remove(name);
            subscribed_.insert(name);
            qInfo() << "RabbitMQ inbox consumer active" << name;
        })
        .onError([this, name](const char* err) {
            subscribing_.remove(name);
            lastError_ = QString::fromUtf8(err);
            qWarning() << "RabbitMQ could not subscribe to inbox" << name << lastError_;
        });
    return false;
}

QString RabbitRelay::publishKey(qint64 roomId, qint64 recipientId,
                                const QString& packetId, int index) {
    return QString::number(roomId) + QLatin1Char(':')
        + QString::number(recipientId) + QLatin1Char(':')
        + packetId + QLatin1Char(':') + QString::number(index);
}

RabbitRelay::PublishState RabbitRelay::publicationState(
    qint64 roomId, qint64 recipientId, const QString& packetId, int index) const {
    if (isCancelled(roomId, recipientId, packetId)) return PublishState::Cancelled;
    return publicationStates_.value(publishKey(roomId, recipientId, packetId, index),
                                     PublishState::Unknown);
}

void RabbitRelay::confirmPublication(uint64_t tag, bool multiple, bool accepted) {
    for (auto it = unconfirmedPublications_.begin();
         it != unconfirmedPublications_.end();) {
        if (it.key() != tag && !(multiple && it.key() <= tag)) {
            ++it;
            continue;
        }
        const QString key = it.value();
        it = unconfirmedPublications_.erase(it);
        if (accepted) {
            publicationStates_.insert(key, PublishState::Confirmed);
            recentConfirmations_.enqueue(key);
            // Keep a bounded idempotency window for HTTP retries.
            while (recentConfirmations_.size() > 8192) {
                const QString old = recentConfirmations_.dequeue();
                if (publicationStates_.value(old) == PublishState::Confirmed)
                    publicationStates_.remove(old);
            }
        } else {
            publicationStates_.remove(key);
            qWarning() << "RabbitMQ rejected publication" << key;
        }
    }
}

bool RabbitRelay::publish(qint64 roomId, qint64 recipientId,
                          const QString& packetId, int index,
                          const QByteArray& payload) {
    if (isCancelled(roomId, recipientId, packetId) ||
        !ready() || !declared_.contains(queueName(roomId, recipientId)) ||
        payload.isEmpty() || payload.size() > kMaxQueuedFragmentBytes) return false;
    const QString key = publishKey(roomId, recipientId, packetId, index);
    if (publicationStates_.contains(key)) return true;
    AMQP::Envelope envelope(payload.constData(), static_cast<size_t>(payload.size()));
    envelope.setPersistent();
    envelope.setContentType("application/vnd.hyrogramm.fragment+json");
    const uint64_t tag = nextPublicationTag_++;
    publicationStates_.insert(key, PublishState::Pending);
    unconfirmedPublications_.insert(tag, key);
    if (channel_->publish("", queueName(roomId, recipientId).toStdString(),
                          envelope, AMQP::mandatory)) return true;
    unconfirmedPublications_.remove(tag);
    publicationStates_.remove(key);
    --nextPublicationTag_;
    return false;
}

bool RabbitRelay::isCancelled(qint64 roomId, qint64 recipientId,
                              const QString& packetId) const {
    return cancelledPackets_.value(queueName(roomId, recipientId)).contains(packetId);
}

QJsonArray RabbitRelay::cancellations(qint64 roomId, qint64 recipientId) const {
    QJsonArray ids;
    for (const QString& packet : cancelledPackets_.value(queueName(roomId, recipientId)))
        ids.append(packet);
    return ids;
}

void RabbitRelay::cancelPacket(qint64 roomId, qint64 recipientId,
                               const QString& packetId) {
    const QString queue = queueName(roomId, recipientId);
    cancelledPackets_[queue].insert(packetId);
    auto it = deliveries_.find(queue);
    if (it == deliveries_.end() || !ready()) return;
    // Only ACK the cancelled packet. Never purge other messages in the inbox.
    it.value().removeIf([&](const Receipt& item) {
        if (item.fragment.value(QStringLiteral("packet_id")).toString() != packetId)
            return false;
        return channel_->ack(item.deliveryTag);
    });
    if (it.value().isEmpty()) {
        deliveries_.erase(it);
        pendingOffsets_.remove(queue);
    }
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
    const QString packetId = doc.object().value(QStringLiteral("packet_id")).toString();
    if (isCancelled(room, recipient, packetId)) {
        // Cancelled packet fragments arriving after the cancellation are
        // acknowledged individually; other packets are never removed.
        channel_->ack(deliveryTag);
        return;
    }
    Receipt r;
    r.receiptId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    r.roomId = room;
    r.recipientId = recipient;
    r.fragment = doc.object();
    r.deliveryTag = deliveryTag;
    deliveries_[queue].append(r);
    const int index = r.fragment.value(QStringLiteral("index")).toInt();
    const int total = r.fragment.value(QStringLiteral("total")).toInt();
    if (index == 0 || (index + 1) % 32 == 0 || index + 1 == total)
        qInfo() << "RabbitMQ fragment received by server" << queue
                << "fragment" << (index + 1) << "/" << total;
}

QJsonArray RabbitRelay::pending(qint64 roomId, qint64 recipientId, int limit) const {
    QJsonArray result;
    if (!ready()) return result;
    const QString queue = queueName(roomId, recipientId);
    const auto it = deliveries_.constFind(queue);
    if (it == deliveries_.cend() || it.value().isEmpty()) return result;
    const auto& list = it.value();
    // Round-robin reads allow other fragments to progress while receipts
    // await ACK. Clients ACK each fragment after durable SQLite staging.
    const qsizetype count = list.size();
    const qsizetype start = pendingOffsets_.value(queue) % count;
    const qsizetype batch = std::min(qsizetype(std::clamp(limit, 1, 32)), count);
    for (qsizetype i = 0; i < batch; ++i) {
        const auto& item = list.at((start + i) % count);
        QJsonObject object = item.fragment;
        object.insert(QStringLiteral("receipt_id"), item.receiptId);
        result.append(object);
    }
    pendingOffsets_.insert(queue, (start + batch) % count);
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
        if (it.value().isEmpty()) {
            pendingOffsets_.remove(queueName(roomId, recipientId));
            deliveries_.erase(it);
        }
        return true;
    }
    return false;
}

void RabbitRelay::purgeLocal(const QString& queue) {
    deliveries_.remove(queue);
    pendingOffsets_.remove(queue);
    declaring_.remove(queue);
    declared_.remove(queue);
    subscribing_.remove(queue);
    subscribed_.remove(queue);
    if (ready()) channel_->removeQueue(queue.toStdString());
}

void RabbitRelay::dropRoom(qint64 roomId, qint64 creatorId, qint64 peerId) {
    purgeLocal(queueName(roomId, creatorId));
    purgeLocal(queueName(roomId, peerId));
}

} // namespace hyro::server
