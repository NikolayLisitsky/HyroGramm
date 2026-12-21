#pragma once


#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <amqpcpp.h>

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QQueue>
#include <QObject>
#include <QSet>
#include <QString>
#include <QTcpSocket>
#include <memory>
#include <cstdint>

namespace hyro::server {

class RabbitRelay final : public QObject, private AMQP::ConnectionHandler {
public:
    struct Config {
        QString host = QStringLiteral("127.0.0.1");
        quint16 port = 5672;
        QString username;
        QString password;
        QString vhost = QStringLiteral("/");
    };

    explicit RabbitRelay(Config config, QObject* parent = nullptr);
    ~RabbitRelay() override;

    void start();
    bool ready() const;
    QString statusText() const;

    bool ensureInbox(qint64 roomId, qint64 recipientId, bool subscribe = true);
    enum class PublishState { Unknown, Pending, Confirmed, Cancelled };
    PublishState publicationState(qint64 roomId, qint64 recipientId,
                                  const QString& packetId, int index) const;
    bool publish(qint64 roomId, qint64 recipientId, const QString& packetId,
                 int index, const QByteArray& envelope);
    QJsonArray pending(qint64 roomId, qint64 recipientId, int limit = 16) const;
    bool acknowledge(qint64 roomId, qint64 recipientId, const QString& receiptId);
    void cancelPacket(qint64 roomId, qint64 recipientId, const QString& packetId);
    bool isCancelled(qint64 roomId, qint64 recipientId, const QString& packetId) const;
    QJsonArray cancellations(qint64 roomId, qint64 recipientId) const;
    void dropRoom(qint64 roomId, qint64 creatorId, qint64 peerId);

    static QString queueName(qint64 roomId, qint64 recipientId);

private:
    void onData(AMQP::Connection*, const char* data, size_t size) override;
    void onReady(AMQP::Connection*) override;
    void onError(AMQP::Connection*, const char* message) override;
    void onClosed(AMQP::Connection*) override;

    void drainSocket();
    void scheduleReconnect();
    void receive(const QString& queue, const AMQP::Message& message, uint64_t deliveryTag);
    void purgeLocal(const QString& queue);
    static QString publishKey(qint64 roomId, qint64 recipientId,
                              const QString& packetId, int index);
    void confirmPublication(uint64_t tag, bool multiple, bool accepted);

    struct Receipt {
        QString receiptId;
        qint64 roomId = 0;
        qint64 recipientId = 0;
        QJsonObject fragment;
        uint64_t deliveryTag = 0;
    };

    Config config_;
    QTcpSocket socket_;
    std::unique_ptr<AMQP::Connection> connection_;
    std::unique_ptr<AMQP::Channel> channel_;
    QByteArray incoming_;
    QHash<QString, QList<Receipt>> deliveries_;
    mutable QHash<QString, qsizetype> pendingOffsets_;
    QSet<QString> declaring_;
    QSet<QString> declared_;
    QSet<QString> subscribing_;
    QSet<QString> subscribed_;
    QHash<QString, PublishState> publicationStates_;
    QHash<QString, QSet<QString>> cancelledPackets_;
    QHash<uint64_t, QString> unconfirmedPublications_;
    QQueue<QString> recentConfirmations_;
    uint64_t nextPublicationTag_ = 1;
    QString lastError_;
    bool ready_ = false;
    bool reconnectScheduled_ = false;
};

}
