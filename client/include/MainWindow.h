#pragma once

#include "ApiClient.h"
#include "ChatCrypto.h"
#include "LocalHistoryStore.h"

#include <QDateTime>
#include <QFutureWatcher>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QMainWindow>
#include <QSet>
#include <QSharedPointer>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QVector>

class QCheckBox;
class QCloseEvent;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QProgressBar;
class QStackedWidget;
class QTextBrowser;
class QTextEdit;

namespace hyro::client {

class MainWindow final : public QMainWindow {
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
protected:
    void closeEvent(QCloseEvent* event) override;

private:
    struct PreparedAttachment {
        bool ok = false;
        QString error;
        AttachmentPayload attachment;
        QList<QJsonObject> fragments;
        QString packetId;
    };

    struct ReceivedPacket {
        bool authenticated = false;
        QString epoch;
        OpenedChatPacket opened;
        QString error;
    };

    struct ChatLine {
        QString who;
        QString body;
        QString timestamp;
        bool outgoing = false;
        QString messageId;
        QString attachmentName;
        QString attachmentMime;
    };

    // Previous DH generations remain available in this process so delayed
    // ciphertext can be verified against the original session key.
    struct PreviousKey {
        QString epoch;
        QSharedPointer<ChatCrypto> crypto;
    };

    struct PendingAck {
        QString roomId;
        QString receiptId;
        int retries = 0;
    };

    struct PendingPacket {
        int total = 0;
        QString sender;
        QVector<QByteArray> chunks;
        qsizetype bytes = 0;
    };

    void buildUi();
    void authenticate(bool registration);
    void signedIn(const QString& token, QString password);
    void logout();
    void refreshAll();
    void refreshContacts();
    void refreshRequests();
    void refreshRooms();
    void searchUsers();
    void sendContactRequest();
    void removeContact();
    void pollContactEvents();
    void setContactAvailability(bool active);
    void actOnRequest(bool accept);
    void createRoom();
    void openRoom(const QJsonObject& room);
    void closeRoom();
    void disconnectRoom(const QString& id);
    void resetRoomState();
    void joinActiveRoom(quint64 version);
    void publishOwnKey();
    void checkSession();
    void rotateLocalKeys(const QString& epoch);
    void archiveActiveKey();
    void discardUndecryptable();
    void fetchPeerKey();
    void refreshKeyUi();
    [[nodiscard]] bool canSendSecurely() const;
    void pollFragments();
    void receiveFragment(const QJsonObject& fragment);
    void acknowledge(const QString& receipt);
    void processAckQueue();
    void sendMessage();
    void sendSelectedFile();
    void cancelOutboundTransfer();
    void cancelInboundTransfer();
    void discardInboundTransfer();
    void handleCancelledPacket(const QString& packetId);
    void requestOutboundCancellation(const QString& room, const QString& packetId, int attempt = 0);
    void cancelBackgroundJobs();
    void updateSendingUi(bool active);
    void tryStartReadyPacket();
    void showStagedProgress();
    void attachFile();
    void clearStagedAttachment();
    void saveAttachmentFromChat(const QUrl& url);
    void sendNextFragment();
    bool appendAttachmentMessage(const QString& who, const AttachmentPayload& attachment,
                                 bool outgoing, const QString& messageId);
    bool appendMessage(const QString& who, const QString& body, bool outgoing,
                       const QString& messageId = {});
    void renderMessage(const ChatLine& entry);
    [[nodiscard]] bool renderRoomHistory();
    void dropCachedRoom(const QString& id);
    void notice(const QString& message, bool error = false);
    [[nodiscard]] QString roomPath(const QString& suffix = {}) const;

    ApiClient api_;
    LocalHistoryStore historyStore_;
    QSet<QString> historyLoaded_;
    QSharedPointer<ChatCrypto> crypto_ = QSharedPointer<ChatCrypto>::create();
    // A room remains joined while it is hidden. Keep its DH key in memory so
    // the peer can send even when this room is not the current view.
    QHash<QString, QSharedPointer<ChatCrypto>> roomCrypto_;
    QHash<QString, QString> roomEpoch_;
    // DH keys can be used after both participants publish in the current epoch.
    // No manual peer authentication is asserted.
    bool bothKeysReady_ = false;
    QHash<QString, QList<PreviousKey>> previousRoomKeys_;
    QHash<QString, QSet<QString>> undecryptablePackets_;
    QSet<QString> publishedRoomKeys_;
    QHash<QString, QList<ChatLine>> roomHistory_;
    QHash<QString, QHash<QString, PendingPacket>> roomPackets_;
    QHash<QString, QSet<QString>> roomCompleted_;
    QTimer timer_;
    bool heartbeatBusy_ = false;
    bool closing_ = false;
    bool allowClose_ = false;
    void heartbeat();
    QStackedWidget* pages_ = nullptr;
    QLineEdit* loginInput_ = nullptr;
    QLineEdit* passwordInput_ = nullptr;
    QCheckBox* registration_ = nullptr;
    QPushButton* authButton_ = nullptr;
    QLabel* accountTitle_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QLabel* roomTitle_ = nullptr;
    QLabel* keyStatus_ = nullptr;
    QLineEdit* searchInput_ = nullptr;
    QListWidget* searchResults_ = nullptr;
    QListWidget* contactsList_ = nullptr;
    QListWidget* incomingList_ = nullptr;
    QListWidget* outgoingList_ = nullptr;
    QListWidget* roomsList_ = nullptr;
    QTextBrowser* chat_ = nullptr;
    QTextEdit* compose_ = nullptr;
    QPushButton* sendButton_ = nullptr;
    QPushButton* attachButton_ = nullptr;
    QWidget* selectedFileBar_ = nullptr;
    QLabel* selectedFileLabel_ = nullptr;
    QPushButton* removeFileButton_ = nullptr;
    QProgressBar* sendProgress_ = nullptr;
    QLabel* sendProgressLabel_ = nullptr;
    QPushButton* cancelSendButton_ = nullptr;
    QProgressBar* receiveProgress_ = nullptr;
    QLabel* receiveProgressLabel_ = nullptr;
    QPushButton* cancelReceiveButton_ = nullptr;
    QPushButton* discardReceiveButton_ = nullptr;
    QPushButton* closeButton_ = nullptr;
    QPushButton* discardButton_ = nullptr;

    QString myId_;
    QString myLogin_;
    QString roomId_;
    QString peerId_;
    QString roomCreator_;
    QString roomPeer_;
    QString sessionEpoch_;
    RoomOptions options_;
    quint64 roomVersion_ = 0;
    quint64 accountVersion_ = 0;
    bool pollBusy_ = false;
    bool peerBusy_ = false;
    bool sessionBusy_ = false;
    bool joining_ = false;
    bool keyPublishing_ = false;
    bool leaving_ = false;
    bool contactActive_ = true;
    bool contactEventsBusy_ = false;
    qint64 lastContactEventId_ = 0;
    quint64 timerTicks_ = 0;
    bool sending_ = false;
    quint64 outboundGeneration_ = 0;
    QFutureWatcher<PreparedAttachment>* preparationWatcher_ = nullptr;
    QFutureWatcher<ReceivedPacket>* receiveWatcher_ = nullptr;
    QString receivingPacketId_;
    QSet<QString> pausedPackets_;
    QList<QJsonObject> outbound_;
    QString outboundText_;
    QString outboundPacketId_;
    QString stagedAttachmentPath_;
    qint64 stagedAttachmentSize_ = -1;
    QDateTime stagedAttachmentModified_;
    bool outboundIsAttachment_ = false;
    AttachmentPayload outboundAttachment_;
    int outboundIndex_ = 0;
    int outboundRetries_ = 0;
    int outboundNetworkRetries_ = 0;
    QHash<QString, PendingPacket> packets_;
    QSet<QString> completed_;
    QList<PendingAck> ackQueue_;
    QSet<QString> queuedAckIds_;
    QSet<QString> seenAckIds_;
    bool ackBusy_ = false;
};

} // namespace hyro::client
