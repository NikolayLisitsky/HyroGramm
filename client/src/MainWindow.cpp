#include "MainWindow.h"

#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QBuffer>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QImageReader>
#include <QMimeDatabase>
#include <QTextDocument>
#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QFrame>
#include <QIcon>
#include <QPixmap>
#include <QSize>
#include <QJsonArray>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QProgressBar>
#include <QPromise>
#include <QtConcurrent/QtConcurrentRun>
#include <QScrollBar>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTextEdit>
#include <QTimer>
#include <QUuid>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <exception>
#include <functional>
#include <utility>

namespace hyro::client {
namespace {
class ChatComposer final : public QTextEdit {
public:
    explicit ChatComposer(QWidget* parent = nullptr) : QTextEdit(parent) {}

    void setSendHandler(std::function<void()> handler) {
        sendHandler_ = std::move(handler);
    }

protected:
    void keyPressEvent(QKeyEvent* event) override {
        const bool enter = event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter;
        const auto modifiers = event->modifiers();
        const bool plainEnter = !(modifiers & (Qt::ShiftModifier | Qt::ControlModifier |
                                               Qt::AltModifier | Qt::MetaModifier));

        if (enter && plainEnter) {
            event->accept();
            if (!event->isAutoRepeat() && sendHandler_) sendHandler_();
            return;
        }

        QTextEdit::keyPressEvent(event);
    }

private:
    std::function<void()> sendHandler_;
};

QIcon uiIcon(const char* name) {
    return QIcon(QStringLiteral(":/hyro/") + QString::fromLatin1(name) + QStringLiteral(".png"));
}
void decorateButton(QPushButton* button, const char* role, const char* icon = nullptr) {
    button->setObjectName(QString::fromLatin1(role));
    if (icon) {
        button->setIcon(uiIcon(icon));
        button->setIconSize(QSize(17, 17));
    }
}
QLabel* sectionLabel(const QString& text) {
    auto* label = new QLabel(text);
    label->setObjectName(QStringLiteral("sectionTitle"));
    return label;
}
QString idFrom(const QJsonObject& o, const char* key) {
    return o.value(QLatin1String(key)).toString();
}
QJsonObject decodeItem(const QListWidgetItem* item) {
    return item ? QJsonDocument::fromJson(item->data(Qt::UserRole).toByteArray()).object() : QJsonObject{};
}
void addJsonItem(QListWidget* list, const QString& label, const QJsonObject& obj) {
    auto* item = new QListWidgetItem(label, list);
    item->setData(Qt::UserRole, QJsonDocument(obj).toJson(QJsonDocument::Compact));
    item->setIcon(uiIcon(obj.contains(QStringLiteral("room_id")) ? "rooms" : "contacts"));
    item->setToolTip(label);
}
QString hideEndpoint(QString message, const QString& endpoint) {
    if (!endpoint.isEmpty())
        message.replace(endpoint, QStringLiteral("сервер"));
    return message;
}
QString clip(const QString& s, int length = 130) {
    return s.size() > length ? s.left(length) + QStringLiteral("…") : s;
}
}

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent), api_(this) {
    buildUi();
    timer_.setInterval(1400);
    connect(&timer_, &QTimer::timeout, this, [this] {
        if (closing_) return;
        if (api_.authenticated() && ++timerTicks_ % 3 == 0) {
            heartbeat();
            pollContactEvents();
        }
        if (!roomId_.isEmpty() && contactActive_ && !joining_ && !leaving_) checkSession();
    });
    timer_.start();
}

MainWindow::~MainWindow() {
    timer_.stop();
    cancelBackgroundJobs();
    api_.clearToken();
    crypto_->reset();
}

void MainWindow::heartbeat() {
    if (heartbeatBusy_ || closing_ || !api_.authenticated() || myId_.isEmpty()) return;
    heartbeatBusy_ = true;
    const quint64 account = accountVersion_;
    api_.get(QStringLiteral("/api/auth/me"), [this, account](const ApiResponse& response) {
        if (account != accountVersion_ || closing_) return;
        heartbeatBusy_ = false;
        if (response.status == 401) {
            logout();
            QMessageBox::warning(this, QStringLiteral("Сессия"),
                QStringLiteral("Сессия истекла. Войдите в аккаунт снова."));
        }
    });
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (allowClose_ || !api_.authenticated()) { event->accept(); return; }
    event->ignore();
    if (closing_) return;
    closing_ = true;
    timer_.stop();
    ++accountVersion_;
    resetRoomState();
    setEnabled(false);
    const auto finish = [this] {
        if (allowClose_) return;
        api_.clearToken();
        allowClose_ = true;
        close();
    };
    QTimer::singleShot(2000, this, finish);
    api_.post(QStringLiteral("/api/auth/logout"), {}, [finish](const ApiResponse&) { finish(); });
}

void MainWindow::buildUi() {
    setWindowTitle(QStringLiteral("HyroGramm"));
    resize(1160, 760);
    setMinimumSize(880, 560);
    pages_ = new QStackedWidget(this);
    pages_->setObjectName(QStringLiteral("pages"));
    setCentralWidget(pages_);

    auto* authPage = new QWidget;
    authPage->setObjectName(QStringLiteral("authPage"));
    authPage->setAttribute(Qt::WA_StyledBackground, true);
    auto* authOuter = new QVBoxLayout(authPage);
    authOuter->setContentsMargins(35, 20, 35, 20);
    authOuter->addStretch();
    auto* authForm = new QFrame;
    authForm->setObjectName(QStringLiteral("authCard"));
    authForm->setMinimumWidth(340);
    authForm->setMaximumWidth(420);
    auto* form = new QVBoxLayout(authForm);
    form->setContentsMargins(26, 20, 26, 20);
    form->setSpacing(10);
    auto* mark = new QLabel;
    mark->setPixmap(QPixmap(QStringLiteral(":/hyro/hyrogramm.png")).scaled(84, 84, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    mark->setAlignment(Qt::AlignCenter);
    form->addWidget(mark);
    auto* brand = new QLabel(QStringLiteral("HyroGramm"));
    brand->setObjectName(QStringLiteral("brand"));
    brand->setAlignment(Qt::AlignCenter);
    form->addWidget(brand);
    auto* subtitle = new QLabel(QStringLiteral("Учебный защищённый мессенджер"));
    subtitle->setAlignment(Qt::AlignCenter);
    subtitle->setObjectName(QStringLiteral("subtitle"));
    subtitle->setWordWrap(true);
    form->addWidget(subtitle);
    form->addSpacing(8);
    loginInput_ = new QLineEdit;
    loginInput_->setPlaceholderText(QStringLiteral("Логин (латиница, строчные буквы)"));
    passwordInput_ = new QLineEdit;
    passwordInput_->setEchoMode(QLineEdit::Password);
    passwordInput_->setPlaceholderText(QStringLiteral("Пароль (минимум 10 символов)"));
    registration_ = new QCheckBox(QStringLiteral("Создать новый аккаунт"));
    authButton_ = new QPushButton(QStringLiteral("Войти"));
    decorateButton(authButton_, "primary", "rooms");
    form->addWidget(loginInput_);
    form->addWidget(passwordInput_);
    form->addWidget(registration_);
    form->addWidget(authButton_);
    authOuter->addWidget(authForm, 0, Qt::AlignHCenter);
    // Display a configuration error only when the endpoint is invalid.
    if (!api_.configurationError().isEmpty()) {
        auto* authWarning = new QLabel(QStringLiteral(
            "Некорректная конфигурация подключения к серверу. Проверьте HYRO_SERVER_URL."));
        authWarning->setObjectName(QStringLiteral("authWarning"));
        authWarning->setMaximumWidth(700);
        authWarning->setWordWrap(true);
        authWarning->setAlignment(Qt::AlignCenter);
        authOuter->addSpacing(20);
        authOuter->addWidget(authWarning, 0, Qt::AlignHCenter);
    }
    authOuter->addStretch();
    pages_->addWidget(authPage);

    connect(registration_, &QCheckBox::toggled, this, [this](bool yes) {
        authButton_->setText(yes ? QStringLiteral("Зарегистрироваться и войти")
                                 : QStringLiteral("Войти"));
    });
    connect(authButton_, &QPushButton::clicked, this, [this] {
        authenticate(registration_->isChecked());
    });
    connect(passwordInput_, &QLineEdit::returnPressed, this, [this] {
        authenticate(registration_->isChecked());
    });

    auto* dashboard = new QWidget;
    dashboard->setObjectName(QStringLiteral("dashboard"));
    auto* dashLayout = new QVBoxLayout(dashboard);
    dashLayout->setContentsMargins(14, 12, 14, 10);
    auto* topBar = new QFrame;
    topBar->setObjectName(QStringLiteral("topBar"));
    auto* top = new QHBoxLayout(topBar);
    top->setContentsMargins(12, 7, 12, 7);
    auto* appMark = new QLabel;
    appMark->setPixmap(QPixmap(QStringLiteral(":/hyro/hyrogramm.png")).scaled(36, 36, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    top->addWidget(appMark);
    accountTitle_ = new QLabel(QStringLiteral("HyroGramm"));
    accountTitle_->setObjectName(QStringLiteral("pageTitle"));
    auto* refresh = new QPushButton(QStringLiteral("Обновить"));
    auto* logoutButton = new QPushButton(QStringLiteral("Выход"));
    decorateButton(refresh, "secondary", "refresh");
    decorateButton(logoutButton, "secondary", "logout");
    top->addWidget(accountTitle_, 1);
    top->addWidget(refresh);
    top->addWidget(logoutButton);
    dashLayout->addWidget(topBar);
    connect(refresh, &QPushButton::clicked, this, &MainWindow::refreshAll);
    connect(logoutButton, &QPushButton::clicked, this, &MainWindow::logout);

    auto* splitter = new QSplitter(Qt::Horizontal);
    auto* sidebar = new QTabWidget;
    sidebar->setMinimumWidth(290);
    sidebar->setMaximumWidth(415);
    sidebar->setIconSize(QSize(17, 17));

    auto* contactsTab = new QWidget;
    contactsTab->setObjectName(QStringLiteral("tabPage"));
    auto* contactsLayout = new QVBoxLayout(contactsTab);
    contactsLayout->setContentsMargins(9, 11, 9, 9);
    contactsLayout->setSpacing(6);
    contactsLayout->addWidget(sectionLabel(QStringLiteral("Мои контакты")));
    contactsList_ = new QListWidget;
    contactsLayout->addWidget(contactsList_, 1);
    auto* deleteContactButton = new QPushButton(QStringLiteral("Удалить выбранный контакт"));
    decorateButton(deleteContactButton, "danger", "cross");
    deleteContactButton->setToolTip(QStringLiteral(
        "Потребуется подтверждение. Переписка и старые комнаты сохранятся."));
    contactsLayout->addWidget(deleteContactButton);
    contactsLayout->addWidget(sectionLabel(QStringLiteral("Поиск пользователей")));
    searchInput_ = new QLineEdit;
    searchInput_->setPlaceholderText(QStringLiteral("Логин: буквы, цифры, _ (от 2)"));
    auto* searchButton = new QPushButton(QStringLiteral("Найти"));
    decorateButton(searchButton, "secondary", "search");
    searchResults_ = new QListWidget;
    searchResults_->setMaximumHeight(130);
    auto* addButton = new QPushButton(QStringLiteral("Отправить заявку выбранному"));
    decorateButton(addButton, "primary", "plus");
    contactsLayout->addWidget(searchInput_);
    contactsLayout->addWidget(searchButton);
    contactsLayout->addWidget(searchResults_);
    contactsLayout->addWidget(addButton);
    sidebar->addTab(contactsTab, uiIcon("contacts"), QStringLiteral("Контакты"));
    connect(searchButton, &QPushButton::clicked, this, &MainWindow::searchUsers);
    connect(searchInput_, &QLineEdit::returnPressed, this, &MainWindow::searchUsers);
    connect(addButton, &QPushButton::clicked, this, &MainWindow::sendContactRequest);
    connect(deleteContactButton, &QPushButton::clicked, this, &MainWindow::removeContact);

    auto* requestsTab = new QWidget;
    requestsTab->setObjectName(QStringLiteral("tabPage"));
    auto* requestsLayout = new QVBoxLayout(requestsTab);
    requestsLayout->setContentsMargins(9, 11, 9, 9);
    requestsLayout->setSpacing(6);
    requestsLayout->addWidget(sectionLabel(QStringLiteral("Входящие заявки")));
    incomingList_ = new QListWidget;
    requestsLayout->addWidget(incomingList_, 1);
    auto* acceptButton = new QPushButton(QStringLiteral("Принять"));
    decorateButton(acceptButton, "primary", "check");
    auto* rejectButton = new QPushButton(QStringLiteral("Отклонить"));
    decorateButton(rejectButton, "danger", "cross");
    requestsLayout->addWidget(acceptButton);
    requestsLayout->addWidget(rejectButton);
    requestsLayout->addWidget(sectionLabel(QStringLiteral("Исходящие заявки")));
    outgoingList_ = new QListWidget;
    requestsLayout->addWidget(outgoingList_, 1);
    sidebar->addTab(requestsTab, uiIcon("requests"), QStringLiteral("Заявки"));
    connect(acceptButton, &QPushButton::clicked, this, [this]{ actOnRequest(true); });
    connect(rejectButton, &QPushButton::clicked, this, [this]{ actOnRequest(false); });

    auto* roomsTab = new QWidget;
    roomsTab->setObjectName(QStringLiteral("tabPage"));
    auto* roomsLayout = new QVBoxLayout(roomsTab);
    roomsLayout->setContentsMargins(9, 11, 9, 9);
    roomsLayout->setSpacing(6);
    roomsLayout->addWidget(sectionLabel(QStringLiteral("Секретные комнаты")));
    roomsList_ = new QListWidget;
    auto* newRoom = new QPushButton(QStringLiteral("Создать комнату"));
    decorateButton(newRoom, "primary", "plus");
    roomsLayout->addWidget(roomsList_, 1);
    roomsLayout->addWidget(newRoom);
    sidebar->addTab(roomsTab, uiIcon("rooms"), QStringLiteral("Комнаты"));
    connect(newRoom, &QPushButton::clicked, this, &MainWindow::createRoom);
    connect(roomsList_, &QListWidget::itemClicked, this, [this](QListWidgetItem* item) {
        openRoom(decodeItem(item));
    });
    roomsList_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(roomsList_, &QListWidget::customContextMenuRequested,
            this, [this](const QPoint& point) {
        QListWidgetItem* item = roomsList_->itemAt(point);
        if (!item) return;
        const QString id = idFrom(decodeItem(item), "room_id");
        if (id.isEmpty()) return;
        QMenu menu(this);
        QAction* disconnect = menu.addAction(QStringLiteral(
            "Отключиться от комнаты (не закрывать)"));
        if (menu.exec(roomsList_->viewport()->mapToGlobal(point)) == disconnect)
            disconnectRoom(id);
    });

    splitter->addWidget(sidebar);
    auto* right = new QWidget;
    right->setObjectName(QStringLiteral("chatPanel"));
    auto* rightLayout = new QVBoxLayout(right);
    rightLayout->setContentsMargins(12, 10, 12, 10);
    rightLayout->setSpacing(7);
    auto* roomHeader = new QHBoxLayout;
    roomTitle_ = new QLabel(QStringLiteral("Выберите комнату"));
    roomTitle_->setObjectName(QStringLiteral("pageTitle"));
    roomTitle_->setWordWrap(true);
    discardButton_ = new QPushButton(QStringLiteral("Удалить недоступные"));
    decorateButton(discardButton_, "danger", "cross");
    discardButton_->setToolTip(QStringLiteral(
        "Только вручную: удаляет из очереди пакеты, для которых не удалось проверить HMAC. "
        "Это необратимо, если ключ от прежнего сеанса уже утрачен."));
    discardButton_->setEnabled(false);
    closeButton_ = new QPushButton(QStringLiteral("Закрыть комнату"));
    decorateButton(closeButton_, "secondary", "rooms");
    closeButton_->setToolTip(QStringLiteral(
        "Закрывает комнату для обоих участников. Для обычного переключения "
        "просто выберите другой чат слева."));
    roomHeader->addWidget(roomTitle_, 1);
    rightLayout->addLayout(roomHeader);
    auto* roomActions = new QHBoxLayout;
    roomActions->addStretch();
    roomActions->addWidget(discardButton_);
    roomActions->addWidget(closeButton_);
    rightLayout->addLayout(roomActions);
    connect(closeButton_, &QPushButton::clicked, this, [this]{ closeRoom(); });
    connect(discardButton_, &QPushButton::clicked, this, &MainWindow::discardUndecryptable);
    keyStatus_ = new QLabel(QStringLiteral("Выберите комнату, чтобы подключиться."));
    keyStatus_->setObjectName(QStringLiteral("keyStatus"));
    keyStatus_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    keyStatus_->setWordWrap(true);
    rightLayout->addWidget(keyStatus_);
    chat_ = new QTextBrowser;
    chat_->setObjectName(QStringLiteral("chatView"));
    chat_->document()->setDocumentMargin(6);
    chat_->setOpenExternalLinks(false);
    chat_->setOpenLinks(false);
    connect(chat_, &QTextBrowser::anchorClicked, this, &MainWindow::saveAttachmentFromChat);
    rightLayout->addWidget(chat_, 1);
    auto* composer = new ChatComposer;
    compose_ = composer;
    compose_->setObjectName(QStringLiteral("composer"));
    compose_->setPlaceholderText(QStringLiteral("Введите сообщение…"));
    compose_->setToolTip(QStringLiteral("Enter — отправить; Shift+Enter — новая строка"));
    compose_->setMinimumHeight(48);
    compose_->setMaximumHeight(76);
    auto* composeRow = new QHBoxLayout;
    sendButton_ = new QPushButton(QStringLiteral("Отправить"));
    decorateButton(sendButton_, "primary", "send");
    attachButton_ = new QPushButton(QStringLiteral("Файл"));
    decorateButton(attachButton_, "secondary", "file");
    attachButton_->setToolTip(QStringLiteral("Прикрепить файл до 50 МиБ; отправка по Enter или кнопке «Отправить»"));
    composeRow->addWidget(attachButton_);
    composeRow->addWidget(compose_, 1);
    composeRow->addWidget(sendButton_);

    // The file picker stages an attachment only. No network or encryption work
    // starts until the user presses Send or Enter.
    selectedFileBar_ = new QWidget;
    selectedFileBar_->setObjectName(QStringLiteral("selectedFileBar"));
    auto* selectedFileLayout = new QHBoxLayout(selectedFileBar_);
    selectedFileLayout->setContentsMargins(10, 4, 10, 4);
    selectedFileLabel_ = new QLabel;
    selectedFileLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    removeFileButton_ = new QPushButton(QStringLiteral("Убрать"));
    decorateButton(removeFileButton_, "secondary", "cross");
    removeFileButton_->setToolTip(QStringLiteral("Убрать прикреплённый файл без отправки"));
    selectedFileLayout->addWidget(selectedFileLabel_, 1);
    selectedFileLayout->addWidget(removeFileButton_);
    selectedFileBar_->hide();
    rightLayout->addWidget(selectedFileBar_);
    rightLayout->addLayout(composeRow);

    auto* sendTransferRow = new QHBoxLayout;
    sendProgressLabel_ = new QLabel(QStringLiteral("Отправка файла"));
    sendProgress_ = new QProgressBar;
    sendProgress_->setRange(0, 100);
    sendProgress_->setValue(0);
    sendProgress_->hide();
    sendProgressLabel_->hide();
    cancelSendButton_ = new QPushButton(QStringLiteral("Отменить отправку"));
    decorateButton(cancelSendButton_, "danger", "cross");
    cancelSendButton_->hide();
    sendTransferRow->addWidget(sendProgressLabel_);
    sendTransferRow->addWidget(sendProgress_, 1);
    sendTransferRow->addWidget(cancelSendButton_);
    rightLayout->addLayout(sendTransferRow);

    auto* receiveTransferRow = new QHBoxLayout;
    receiveProgressLabel_ = new QLabel(QStringLiteral("Получение файла"));
    receiveProgress_ = new QProgressBar;
    receiveProgress_->setRange(0, 100);
    receiveProgress_->setValue(0);
    receiveProgress_->hide();
    receiveProgressLabel_->hide();
    cancelReceiveButton_ = new QPushButton(QStringLiteral("Приостановить получение"));
    decorateButton(cancelReceiveButton_, "secondary");
    cancelReceiveButton_->hide();
    receiveTransferRow->addWidget(receiveProgressLabel_);
    receiveTransferRow->addWidget(receiveProgress_, 1);
    receiveTransferRow->addWidget(cancelReceiveButton_);
    discardReceiveButton_ = new QPushButton(QStringLiteral("Удалить неполный"));
    decorateButton(discardReceiveButton_, "danger", "cross");
    discardReceiveButton_->setToolTip(QStringLiteral(
        "Безвозвратно отменить этот пакет у отправителя и очистить локальные фрагменты"));
    discardReceiveButton_->hide();
    receiveTransferRow->addWidget(discardReceiveButton_);
    rightLayout->addLayout(receiveTransferRow);
    connect(cancelSendButton_, &QPushButton::clicked, this, &MainWindow::cancelOutboundTransfer);
    connect(cancelReceiveButton_, &QPushButton::clicked, this, &MainWindow::cancelInboundTransfer);
    connect(discardReceiveButton_, &QPushButton::clicked, this, &MainWindow::discardInboundTransfer);
    connect(sendButton_, &QPushButton::clicked, this, &MainWindow::sendMessage);
    composer->setSendHandler([this] {
        if (sendButton_->isEnabled()) sendButton_->click();
    });
    connect(attachButton_, &QPushButton::clicked, this, &MainWindow::attachFile);
    connect(removeFileButton_, &QPushButton::clicked, this, &MainWindow::clearStagedAttachment);
    splitter->addWidget(right);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    dashLayout->addWidget(splitter, 1);
    statusLabel_ = new QLabel(QStringLiteral("Готово"));
    statusLabel_->setObjectName(QStringLiteral("statusBar"));
    statusLabel_->setWordWrap(true);
    dashLayout->addWidget(statusLabel_);
    pages_->addWidget(dashboard);
    sendButton_->setEnabled(false);
    attachButton_->setEnabled(false);
    compose_->setEnabled(true);
    closeButton_->setEnabled(false);
}

void MainWindow::notice(const QString& message, bool error) {
    if (statusLabel_) {
        statusLabel_->setText(clip(hideEndpoint(message, api_.baseUrl()), 240));
        statusLabel_->setStyleSheet(error ? QStringLiteral("color: #ff9292;")
                                          : QStringLiteral("color: #a4c4ea;"));
    }
}

void MainWindow::authenticate(bool registration) {
    if (!api_.configurationError().isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Ошибка подключения"),
            QStringLiteral("Некорректная конфигурация подключения к серверу. Проверьте HYRO_SERVER_URL."));
        return;
    }
    const QString login = loginInput_->text().trimmed();
    QString password = passwordInput_->text();
    if (login.size() < 3 || password.toUtf8().size() < 10) {
        QMessageBox::warning(this, QStringLiteral("Проверьте данные"),
                             QStringLiteral("Логин: от 3 символов; пароль: от 10 UTF-8 байт."));
        return;
    }
    authButton_->setEnabled(false);
    const auto logIn = [this, login](const QString& pass) {
        api_.post(QStringLiteral("/api/auth/login"),
                  QJsonObject{{"login", login}, {"password", pass}},
                  [this, pass = QString(pass)](const ApiResponse& response) mutable {
            authButton_->setEnabled(true);
            passwordInput_->clear();
            if (!response.ok()) {
                pass.fill(QChar(u'\0'));
                QMessageBox::warning(this, QStringLiteral("Ошибка входа"), hideEndpoint(response.error, api_.baseUrl()));
                return;
            }
            const QString token = idFrom(response.data, "token");
            if (token.isEmpty()) {
                pass.fill(QChar(u'\0'));
                QMessageBox::warning(this, QStringLiteral("Ошибка"), QStringLiteral("Сервер не вернул токен."));
                return;
            }
            signedIn(token, pass);
            pass.fill(QChar(u'\0'));
        });
    };
    if (registration) {
        api_.post(QStringLiteral("/api/auth/register"),
                  QJsonObject{{"login", login}, {"password", password}},
                  [this, logIn, password](const ApiResponse& response) mutable {
            if (!response.ok()) {
                authButton_->setEnabled(true);
                passwordInput_->clear();
                QMessageBox::warning(this, QStringLiteral("Ошибка регистрации"), hideEndpoint(response.error, api_.baseUrl()));
            } else {
                logIn(password);
            }
            password.fill(QChar(u'\0'));
        });
    } else {
        logIn(password);
    }
    password.fill(QChar(u'\0'));
}

void MainWindow::signedIn(const QString& token, QString password) {
    api_.setToken(token);
    const quint64 version = ++accountVersion_;
    api_.get(QStringLiteral("/api/auth/me"),
             [this, version, password = std::move(password)](const ApiResponse& result) mutable {
        if (version != accountVersion_) { password.fill(QChar(u'\0')); return; }
        if (!result.ok()) {
            password.fill(QChar(u'\0'));
            api_.post(QStringLiteral("/api/auth/logout"), {}, [](const ApiResponse&){});
            api_.clearToken();
            QMessageBox::warning(this, QStringLiteral("Сессия"), hideEndpoint(result.error, api_.baseUrl()));
            return;
        }
        myId_ = idFrom(result.data, "id");
        myLogin_ = idFrom(result.data, "login");
        QString historyError;
        const bool opened = historyStore_.openAccount(myId_, password, &historyError);
        password.fill(QChar(u'\0'));
        if (!opened) {
            api_.post(QStringLiteral("/api/auth/logout"), {}, [](const ApiResponse&){});
            api_.clearToken();
            myId_.clear();
            myLogin_.clear();
            QMessageBox::critical(this, QStringLiteral("Защищённая история"),
                QStringLiteral("Не удалось открыть локальную историю. Вход отменён, "
                               "чтобы не потерять переписку.\n") + historyError);
            return;
        }
        accountTitle_->setText(QStringLiteral("HyroGramm  •  @") + myLogin_);
        pages_->setCurrentIndex(1);
        notice(QStringLiteral("История зашифрована в SQLite. Вы вошли как @%1.").arg(myLogin_));
        lastContactEventId_ = 0;
        contactEventsBusy_ = false;
        refreshAll();
        pollContactEvents();
    });
}

void MainWindow::logout() {
    ++accountVersion_;
    heartbeatBusy_ = false;
    contactEventsBusy_ = false;
    lastContactEventId_ = 0;
    timerTicks_ = 0;
    ackQueue_.clear();
    queuedAckIds_.clear();
    seenAckIds_.clear();
    ackBusy_ = false;
    resetRoomState();
    // Logging out invalidates the bearer token and its server DH sessions.
    // Local plaintext history and keys are scoped to this login only.
    roomCrypto_.clear();
    roomEpoch_.clear();
    bothKeysReady_ = false;
    previousRoomKeys_.clear();
    undecryptablePackets_.clear();
    publishedRoomKeys_.clear();
    roomHistory_.clear();
    historyLoaded_.clear();
    historyStore_.close();
    roomPackets_.clear();
    roomCompleted_.clear();
    authButton_->setEnabled(false);
    const quint64 logoutVersion = accountVersion_;
    api_.post(QStringLiteral("/api/auth/logout"), {}, [this, logoutVersion](const ApiResponse&) {
        if (logoutVersion == accountVersion_ && !closing_) authButton_->setEnabled(true);
    });
    api_.clearToken();
    myId_.clear();
    myLogin_.clear();
    pages_->setCurrentIndex(0);
    passwordInput_->clear();
    contactsList_->clear();
    roomsList_->clear();
    incomingList_->clear();
    outgoingList_->clear();
}

void MainWindow::refreshAll() {
    if (!api_.authenticated()) return;
    refreshContacts();
    refreshRequests();
    refreshRooms();
    pollContactEvents();
}

void MainWindow::refreshContacts() {
    const quint64 version = accountVersion_;
    api_.get(QStringLiteral("/api/contacts"), [this, version](const ApiResponse& response) {
        if (version != accountVersion_) return;
        if (!response.ok()) { notice(response.error, true); return; }
        contactsList_->clear();
        for (const auto& value : response.data.value(QStringLiteral("contacts")).toArray()) {
            const auto obj = value.toObject();
            addJsonItem(contactsList_, QStringLiteral("@") + idFrom(obj, "login"), obj);
        }
    });
}

void MainWindow::refreshRequests() {
    const quint64 version = accountVersion_;
    api_.get(QStringLiteral("/api/contacts/requests"), [this, version](const ApiResponse& response) {
        if (version != accountVersion_) return;
        if (!response.ok()) { notice(response.error, true); return; }
        incomingList_->clear();
        outgoingList_->clear();
        for (const auto& item : response.data.value(QStringLiteral("incoming")).toArray()) {
            const auto obj = item.toObject();
            addJsonItem(incomingList_, QStringLiteral("@") + idFrom(obj, "login"), obj);
        }
        for (const auto& item : response.data.value(QStringLiteral("outgoing")).toArray()) {
            const auto obj = item.toObject();
            addJsonItem(outgoingList_, QStringLiteral("@") + idFrom(obj, "login"), obj);
        }
    });
}

void MainWindow::refreshRooms() {
    const quint64 version = accountVersion_;
    api_.get(QStringLiteral("/api/rooms"), [this, version](const ApiResponse& response) {
        if (version != accountVersion_) return;
        if (!response.ok()) { notice(response.error, true); return; }
        const QString selectedRoom = idFrom(decodeItem(roomsList_->currentItem()), "room_id");
        const QSignalBlocker blocker(roomsList_);
        roomsList_->clear();
        bool foundActive = false;
        bool activeContact = true;
        int row = 0, activeRow = -1;
        for (const auto& value : response.data.value(QStringLiteral("rooms")).toArray()) {
            const auto o = value.toObject();
            const QString id = idFrom(o, "room_id");
            const QString peer = idFrom(o, "creator_id") == myId_
                ? idFrom(o, "peer_id") : idFrom(o, "creator_id");
            const bool canWrite = o.value(QStringLiteral("contact_active")).toBool(true);
            addJsonItem(roomsList_, QStringLiteral("#%1 · %2/%3 · ID %4%5")
                            .arg(id, idFrom(o,"cipher"), idFrom(o,"mode"), peer,
                                 canWrite ? QString() : QStringLiteral(" · Контакт удалён")), o);
            if (id == roomId_) { foundActive = true; activeContact = canWrite; }
            if (id == (roomId_.isEmpty() ? selectedRoom : roomId_)) activeRow = row;
            ++row;
        }
        if (!roomId_.isEmpty() && !foundActive) {
            resetRoomState();
            notice(QStringLiteral("Комната окончательно закрыта."), true);
        } else if (!roomId_.isEmpty()) {
            setContactAvailability(activeContact);
        }
        if (activeRow >= 0 && activeRow < roomsList_->count())
            roomsList_->setCurrentRow(activeRow);
    });
}

void MainWindow::searchUsers() {
    const QString prefix = searchInput_->text().trimmed();
    if (prefix.size() < 2 || prefix.size() > 32 ||
        prefix.front() < QChar(u'a') || prefix.front() > QChar(u'z') ||
        !std::all_of(prefix.cbegin(), prefix.cend(), [](QChar c) {
            return (c >= QChar(u'a') && c <= QChar(u'z')) ||
                   (c >= QChar(u'0') && c <= QChar(u'9')) || c == QChar(u'_');
        })) {
        notice(QStringLiteral("Введите 2–32 символа: первая — строчная латинская буква, далее буквы, цифры или _."), true);
        return;
    }
    api_.get(QStringLiteral("/api/users/search?prefix=")
             + QString::fromLatin1(QUrl::toPercentEncoding(prefix)),
             [this](const ApiResponse& response) {
        if (!response.ok()) { notice(response.error, true); return; }
        searchResults_->clear();
        for (const auto& value : response.data.value(QStringLiteral("users")).toArray()) {
            const auto obj = value.toObject();
            addJsonItem(searchResults_, QStringLiteral("@") + idFrom(obj, "login"), obj);
        }
        notice(QStringLiteral("Результатов: %1").arg(searchResults_->count()));
    });
}

void MainWindow::sendContactRequest() {
    const auto user = decodeItem(searchResults_->currentItem());
    const QString target = idFrom(user, "login");
    if (target.isEmpty()) { notice(QStringLiteral("Выберите пользователя из поиска."), true); return; }
    api_.post(QStringLiteral("/api/contacts/requests"), QJsonObject{{"login", target}},
              [this](const ApiResponse& result) {
        notice(result.ok() ? QStringLiteral("Заявка отправлена.") : result.error, !result.ok());
        if (result.ok()) refreshRequests();
    });
}

void MainWindow::actOnRequest(bool accept) {
    const QString id = idFrom(decodeItem(incomingList_->currentItem()), "request_id");
    if (id.isEmpty()) { notice(QStringLiteral("Выберите входящую заявку."), true); return; }
    api_.post(QStringLiteral("/api/contacts/requests/") + id
                  + (accept ? QStringLiteral("/accept") : QStringLiteral("/reject")), {},
              [this](const ApiResponse& response) {
        notice(response.ok() ? QStringLiteral("Заявка обработана.") : response.error, !response.ok());
        if (response.ok()) { refreshRequests(); refreshContacts(); }
    });
}

void MainWindow::removeContact() {
    const QJsonObject user = decodeItem(contactsList_->currentItem());
    const QString otherId = idFrom(user, "user_id");
    const QString login = idFrom(user, "login");
    if (otherId.isEmpty() || login.isEmpty()) {
        notice(QStringLiteral("Сначала выберите контакт для удаления."), true);
        return;
    }
    QMessageBox confirm(this);
    confirm.setIcon(QMessageBox::Warning);
    confirm.setWindowTitle(QStringLiteral("Подтверждение удаления контакта"));
    confirm.setText(QStringLiteral("Вы точно хотите удалить контакт @%1?").arg(login));
    confirm.setInformativeText(QStringLiteral(
        "Вы оба потеряете возможность писать друг другу до повторного добавления. "
        "Старая переписка и комнаты останутся доступными для просмотра."));
    QPushButton* removeButton = confirm.addButton(
        QStringLiteral("Подтвердить удаление"), QMessageBox::DestructiveRole);
    QPushButton* cancelButton = confirm.addButton(
        QStringLiteral("Отмена"), QMessageBox::RejectRole);
    confirm.setDefaultButton(cancelButton);
    confirm.exec();
    if (confirm.clickedButton() != removeButton) return;
    const quint64 account = accountVersion_;
    api_.remove(QStringLiteral("/api/contacts/") + otherId,
                [this, account, login](const ApiResponse& response) {
        if (account != accountVersion_) return;
        if (!response.ok()) {
            QMessageBox::warning(this, QStringLiteral("Удаление контакта"), hideEndpoint(response.error, api_.baseUrl()));
            return;
        }
        notice(QStringLiteral("Контакт @%1 удалён. История сохранена.").arg(login));
        refreshAll();
    });
}

void MainWindow::pollContactEvents() {
    if (!api_.authenticated() || !historyStore_.isOpen() || contactEventsBusy_) return;
    contactEventsBusy_ = true;
    const quint64 account = accountVersion_;
    api_.get(QStringLiteral("/api/contacts/events?after=%1").arg(lastContactEventId_),
             [this, account](const ApiResponse& response) {
        if (account != accountVersion_) return;
        contactEventsBusy_ = false;
        if (!response.ok()) { notice(QStringLiteral("События контактов: ") + response.error, true); return; }
        const QJsonArray events = response.data.value(QStringLiteral("events")).toArray();
        bool newEvents = false;
        for (const auto& value : events) {
            const QJsonObject event = value.toObject();
            bool numberOk = false;
            const qint64 eventId = idFrom(event, "id").toLongLong(&numberOk);
            if (!numberOk || eventId <= lastContactEventId_) continue;
            const QString actorId = idFrom(event, "actor_id");
            const QString peerId = idFrom(event, "peer_id");
            const QString kind = idFrom(event, "action");
            if (kind != QStringLiteral("removed") && kind != QStringLiteral("accepted")) continue;
            if (actorId != myId_ && peerId != myId_) continue;
            const bool mine = actorId == myId_;
            const QString login = mine ? idFrom(event, "peer_login")
                                       : idFrom(event, "actor_login");
            const QString message = kind == QStringLiteral("removed")
                ? (mine ? QStringLiteral("Вы удалили пользователя @%1 из контактов.")
                        : QStringLiteral("Пользователь @%1 удалил ваш контакт."))
                : (mine ? QStringLiteral("Вы добавили пользователя @%1 в контакты.")
                        : QStringLiteral("Пользователь @%1 добавил вас в контакты."));
            const QString body = message.arg(login);
            const bool discardIncomplete = kind == QStringLiteral("removed") &&
                !event.value(QStringLiteral("contact_active_now")).toBool();
            const QDateTime happened = QDateTime::fromString(
                idFrom(event, "created_at"), Qt::ISODateWithMs);
            const QString timestamp = happened.isValid()
                ? happened.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"))
                : QDateTime::currentDateTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));
            bool saved = true;
            for (const auto& roomValue : event.value(QStringLiteral("room_ids")).toArray()) {
                const QString eventRoom = roomValue.toString();
                if (eventRoom.isEmpty()) continue;
                const QString messageId = QStringLiteral("contact-event-%1").arg(eventId);
                const StoredMessage record{eventRoom, messageId,
                                           QStringLiteral("Система"), body, timestamp, false};
                QString error;
                bool inserted = false;
                if (!historyStore_.saveContactEvent(
                        record, discardIncomplete, &inserted, &error)) {
                    notice(QStringLiteral("Не удалось сохранить уведомление: ") + error, true);
                    saved = false;
                    break;
                }
                if (discardIncomplete && inserted) {
                    // The server invalidated pending deliveries for this pair.
                    // Only incomplete fragments are discarded, never old messages.
                    roomPackets_.remove(eventRoom);
                    if (eventRoom == roomId_) {
                        packets_.clear();
                        undecryptablePackets_[eventRoom].clear();
                        completed_.clear();
                    }
                }
                if (inserted && historyLoaded_.contains(eventRoom)) {
                    const ChatLine line{record.author, record.body, record.timestamp,
                                        false, record.messageId};
                    roomHistory_[eventRoom].append(line);
                    if (eventRoom == roomId_) renderMessage(line);
                }
            }
            if (!saved) break;  // Retry with the same event cursor.
            lastContactEventId_ = eventId;
            newEvents = true;
        }
        if (newEvents) {
            refreshContacts();
            refreshRequests();
            refreshRooms();
        }
        if (events.size() == 100 && !events.isEmpty() &&
            lastContactEventId_ == idFrom(events.last().toObject(), "id").toLongLong())
            QTimer::singleShot(0, this, [this] { pollContactEvents(); });
    });
}

void MainWindow::setContactAvailability(bool active) {
    if (roomId_.isEmpty() || contactActive_ == active) return;
    contactActive_ = active;
    if (!active) {
        // The server has already revoked access for both peers. Cancel local
        // sending and discard volatile DH state, but never touch SQLite history.
        cancelBackgroundJobs();
        ++outboundGeneration_;
        ++roomVersion_;
        joining_ = false;
        keyPublishing_ = false;
        leaving_ = false;
        peerBusy_ = false;
        sessionBusy_ = false;
        pollBusy_ = false;
        sending_ = false;
        outbound_.clear();
        outboundText_.clear();
        outboundPacketId_.clear();
        outboundAttachment_ = {};
        outboundIsAttachment_ = false;
        roomCrypto_.remove(roomId_);
        previousRoomKeys_.remove(roomId_);
        publishedRoomKeys_.remove(roomId_);
        roomEpoch_.remove(roomId_);
        bothKeysReady_ = false;
        crypto_ = QSharedPointer<ChatCrypto>::create();
        sessionEpoch_.clear();
        keyStatus_->setText(QStringLiteral(
            "Контакт удалён. История доступна, но сообщения и файлы запрещены "
            "до повторного принятия заявки."));
        sendButton_->setEnabled(false);
        attachButton_->setEnabled(false);
        compose_->setEnabled(false);
        closeButton_->setEnabled(false);
        notice(QStringLiteral("Контакт удалён: доступ к переписке заблокирован."), true);
    } else {
        keyStatus_->setText(QStringLiteral("Контакт восстановлен. Подключаем новый DH-сеанс…"));
        compose_->setEnabled(false);
        closeButton_->setEnabled(true);
        joinActiveRoom(roomVersion_);
    }
}

void MainWindow::createRoom() {
    if (contactsList_->count() == 0) {
        notice(QStringLiteral("Сначала добавьте хотя бы один подтверждённый контакт."), true);
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Новая секретная комната"));
    QFormLayout layout(&dialog);
    QComboBox contact, cipher, mode, padding;
    for (int i=0;i<contactsList_->count();++i) {
        const auto obj = decodeItem(contactsList_->item(i));
        const QString login = idFrom(obj, "login");
        contact.addItem(QStringLiteral("@") + login, login);
    }
    cipher.addItems({QStringLiteral("Camellia"), QStringLiteral("RC6")});
    mode.addItems({QStringLiteral("CBC"),QStringLiteral("CTR"),QStringLiteral("CFB"),
                   QStringLiteral("OFB"),QStringLiteral("PCBC"),QStringLiteral("ECB"),
                   QStringLiteral("RandomDelta")});
    padding.addItems({QStringLiteral("PKCS7"),QStringLiteral("ANSI_X923"),
                      QStringLiteral("ISO10126"),QStringLiteral("Zeros")});
    layout.addRow(QStringLiteral("Контакт"), &contact);
    layout.addRow(QStringLiteral("Алгоритм"), &cipher);
    layout.addRow(QStringLiteral("Режим"), &mode);
    layout.addRow(QStringLiteral("Набивка"), &padding);
    QPushButton make(QStringLiteral("Создать"));
    layout.addRow(&make);
    connect(&make, &QPushButton::clicked, &dialog, &QDialog::accept);
    if (dialog.exec() != QDialog::Accepted) return;
    api_.post(QStringLiteral("/api/rooms"),
              QJsonObject{{"contact_login", contact.currentData().toString()},
                          {"cipher", cipher.currentText()}, {"mode", mode.currentText()},
                          {"padding", padding.currentText()}},
              [this](const ApiResponse& response) {
        if (!response.ok()) { notice(response.error, true); return; }
        notice(QStringLiteral("Независимая комната создана. Выберите её в списке."));
        refreshRooms();
    });
}

QString MainWindow::roomPath(const QString& suffix) const {
    return QStringLiteral("/api/rooms/") + roomId_ + suffix;
}

void MainWindow::resetRoomState() {
    // Switching the active room while an in-flight fragment stream is still
    // running must not strand the recipient waiting for an incomplete packet.
    if (sending_ && !outboundPacketId_.isEmpty())
        requestOutboundCancellation(roomId_, outboundPacketId_);
    cancelBackgroundJobs();
    ++outboundGeneration_;
    // Save transient per-room transport state before changing the view. Never
    // wipe the DH/session key or message history on an ordinary UI switch.
    if (!roomId_.isEmpty()) {
        roomEpoch_.insert(roomId_, sessionEpoch_);
        roomPackets_.insert(roomId_, std::move(packets_));
        roomCompleted_.insert(roomId_, std::move(completed_));
    }
    ++roomVersion_;
    roomId_.clear();
    peerId_.clear();
    roomCreator_.clear();
    roomPeer_.clear();
    sessionEpoch_.clear();
    bothKeysReady_ = false;
    crypto_ = QSharedPointer<ChatCrypto>::create();
    packets_.clear();
    completed_.clear();
    outbound_.clear();
    outboundText_.clear();
    outboundPacketId_.clear();
    sending_ = false;
    clearStagedAttachment();
    if (removeFileButton_) removeFileButton_->setEnabled(true);
    outboundIsAttachment_ = false;
    outboundAttachment_ = {};
    outboundIndex_ = 0;
    outboundRetries_ = 0;
    outboundNetworkRetries_ = 0;
    peerBusy_ = false;
    pollBusy_ = false;
    sessionBusy_ = false;
    joining_ = false;
    keyPublishing_ = false;
    leaving_ = false;
    options_ = {};
    contactActive_ = true;
    roomTitle_->setText(QStringLiteral("Выберите комнату"));
    keyStatus_->setText(QStringLiteral("Не подключено"));
    chat_->clear();  // Clear only the view; roomHistory_ remains untouched.
    sendButton_->setEnabled(false);
    attachButton_->setEnabled(false);
    compose_->setEnabled(false);
    closeButton_->setEnabled(false);
    discardButton_->setEnabled(false);
}

void MainWindow::dropCachedRoom(const QString& id) {
    roomCrypto_.remove(id);
    roomEpoch_.remove(id);
    previousRoomKeys_.remove(id);
    undecryptablePackets_.remove(id);
    publishedRoomKeys_.remove(id);
    roomHistory_.remove(id);
    historyLoaded_.remove(id); // Local SQLite copy remains until explicitly deleted.
    roomPackets_.remove(id);
    roomCompleted_.remove(id);
}

void MainWindow::disconnectRoom(const QString& id) {
    if (id.isEmpty() || leaving_ || (id == roomId_ && sending_)) {
        notice(QStringLiteral("Не удалось отключиться: идёт другая операция."), true);
        return;
    }
    const quint64 account = accountVersion_;
    api_.post(QStringLiteral("/api/rooms/") + id + QStringLiteral("/leave"), {},
              [this, id, account](const ApiResponse& response) {
        if (account != accountVersion_) return;
        if (!response.ok()) {
            notice(response.error, true);
            return;
        }
        if (id == roomId_) {
            archiveActiveKey();
            resetRoomState();
        } else {
            const auto old = roomCrypto_.value(id);
            if (old && old->ready()) {
                auto& archive = previousRoomKeys_[id];
                archive.append(PreviousKey{roomEpoch_.value(id), old});
                while (archive.size() > 4) archive.removeFirst();
            }
        }
        roomCrypto_.remove(id);
        roomEpoch_.remove(id);
        publishedRoomKeys_.remove(id);
        roomPackets_.remove(id);
        roomCompleted_.remove(id);
        // Deleting an active DH session is not deletion of its saved history.
        notice(QStringLiteral("Отключились от комнаты #%1. Кликните по ней для повторного входа.").arg(id));
    });
}

void MainWindow::openRoom(const QJsonObject& room) {
    if (leaving_) return;
    const QString nextId = idFrom(room, "room_id");
    if (nextId.isEmpty() || nextId == roomId_) return;
    if (sending_) {
        notice(QStringLiteral("Дождитесь завершения отправки перед переключением комнаты."), true);
        return;
    }
    resetRoomState();
    roomId_ = nextId;
    roomCreator_ = idFrom(room, "creator_id");
    roomPeer_ = idFrom(room, "peer_id");
    peerId_ = roomCreator_ == myId_ ? roomPeer_ : roomCreator_;
    options_ = {idFrom(room, "cipher"), idFrom(room, "mode"), idFrom(room, "padding")};
    contactActive_ = room.value(QStringLiteral("contact_active")).toBool(true);
    crypto_ = roomCrypto_.value(nextId);
    if (!crypto_) {
        crypto_ = QSharedPointer<ChatCrypto>::create();
        roomCrypto_.insert(nextId, crypto_);
    }
    sessionEpoch_ = roomEpoch_.value(nextId);
    bothKeysReady_ = false;
    packets_ = roomPackets_.take(nextId);
    completed_ = roomCompleted_.take(nextId);
    // Recover chunks already acknowledged to RabbitMQ, with authenticated
    // local SQLite encryption. Never ACK before this transaction commits.
    QList<StagedFragment> persisted;
    QString stagingError;
    if (!historyStore_.loadStagedRoom(nextId, &persisted, &stagingError)) {
        notice(QStringLiteral("Не удалось прочитать временные фрагменты: ") + stagingError, true);
        resetRoomState();
        return;
    }
    for (const auto& part : persisted) {
        if (completed_.contains(part.packetId)) continue;
        auto& cached = packets_[part.packetId];
        if (cached.total == 0) {
            cached.total = part.total;
            cached.sender = part.senderId;
            cached.chunks.resize(part.total);
        }
        if (cached.total != part.total || cached.sender != part.senderId ||
            (cached.chunks[part.index].isEmpty() &&
             cached.bytes + part.ciphertext.size() > AttachmentCodec::maxSealedBytes)) {
            notice(QStringLiteral("Конфликт сохранённых фрагментов в комнате."), true);
            return;
        }
        if (cached.chunks[part.index].isEmpty()) {
            cached.bytes += part.ciphertext.size();
            cached.chunks[part.index] = part.ciphertext;
        } else if (cached.chunks[part.index] != part.ciphertext) {
            notice(QStringLiteral("Нарушена целостность восстановленного пакета."), true);
            return;
        }
    }
    roomTitle_->setText(QStringLiteral("Комната #%1 • %2 / %3 / %4")
                         .arg(roomId_, options_.cipher, options_.mode, options_.padding));
    if (!renderRoomHistory()) {
        resetRoomState();
        return; // Never continue with a room whose saved history fails integrity checks.
    }
    discardButton_->setEnabled(!undecryptablePackets_.value(roomId_).isEmpty());
    keyStatus_->setText(QStringLiteral("Проверяем DH-сеанс комнаты…"));
    sendButton_->setEnabled(false);
    attachButton_->setEnabled(false);
    compose_->setEnabled(false);
    closeButton_->setEnabled(contactActive_);
    if (!contactActive_) {
        keyStatus_->setText(QStringLiteral(
            "Контакт удалён. Старая история сохранена, но переписываться нельзя. "
            "Отправьте новую заявку и дождитесь принятия."));
        sendButton_->setEnabled(false);
        attachButton_->setEnabled(false);
        compose_->setEnabled(false);
        return;
    }
    joining_ = true;
    joinActiveRoom(roomVersion_);
}

void MainWindow::joinActiveRoom(quint64 version) {
    if (roomId_.isEmpty() || !contactActive_) return;
    joining_ = true;
    api_.post(roomPath(QStringLiteral("/join")), {}, [this, version](const ApiResponse& response) {
        if (version != roomVersion_ || roomId_.isEmpty()) return;
        joining_ = false;
        if (!response.ok()) {
            const QString detail = response.error;
            resetRoomState();
            notice(QStringLiteral("Не удалось присоединиться: ") + detail, true);
            return;
        }
        const QString actualEpoch = idFrom(response.data.value(QStringLiteral("session")).toObject(), "epoch");
        if (!sessionEpoch_.isEmpty() && !actualEpoch.isEmpty() && actualEpoch != sessionEpoch_) {
            // The server invalidated DH (explicit leave/logout/new login).
            // Old chat messages stay visible, but old keys must not be reused.
            archiveActiveKey();
            publishedRoomKeys_.remove(roomId_);
            // Preserve completed packet IDs across DH generations to reject replays.
            // Pending ciphertext is still present in RabbitMQ and will be retried.
            appendMessage(QStringLiteral("Система"),
                          QStringLiteral("Сервер обновил DH-сеанс. Создаётся новый ключ; "
                                         "старые сообщения в истории сохранены."), false);
        }
        sessionEpoch_ = actualEpoch;
        roomEpoch_.insert(roomId_, sessionEpoch_);
        const QJsonObject session = response.data.value("session").toObject();
        bothKeysReady_ = session.value("both_keys_published").toBool();
        if (crypto_->ready()) {
            refreshKeyUi();
            if (canSendSecurely()) {
                showStagedProgress();
                tryStartReadyPacket();
                pollFragments();
            }
        } else if (publishedRoomKeys_.contains(roomId_)) {
            keyStatus_->setText(QStringLiteral("Ожидание DH-ключа второго участника…"));
            fetchPeerKey();
        } else {
            publishOwnKey();
        }
    });
}

void MainWindow::publishOwnKey() {
    if (roomId_.isEmpty() || keyPublishing_ || !contactActive_) return;
    keyPublishing_ = true;
    const quint64 version = roomVersion_;
    const quint64 account = accountVersion_;
    const QString publishingRoom = roomId_;
    try {
        const QString pub = crypto_->startExchange();
        bothKeysReady_ = false;
        publishedRoomKeys_.insert(publishingRoom); // also marks in-flight publishes
        keyStatus_->setText(QStringLiteral("Ожидание DH-ключа второго участника…"));
        api_.post(roomPath(QStringLiteral("/dh/public-key")),
                  QJsonObject{{"public_key_hex", pub}},
                  [this, version, account, publishingRoom](const ApiResponse& result) {
            if (account != accountVersion_) return;
            if (!result.ok()) publishedRoomKeys_.remove(publishingRoom);
            if (version != roomVersion_ || roomId_ != publishingRoom) return;
            keyPublishing_ = false;
            if (!result.ok()) {
                keyStatus_->setText(QStringLiteral("Не удалось опубликовать ключ."));
                notice(result.error, true);
            } else fetchPeerKey();
        });
    } catch (const std::exception& e) {
        publishedRoomKeys_.remove(publishingRoom);
        keyPublishing_ = false;
        keyStatus_->setText(QStringLiteral("Ошибка DH."));
        notice(QStringLiteral("DH: ") + QString::fromUtf8(e.what()), true);
    }
}

void MainWindow::archiveActiveKey() {
    if (roomId_.isEmpty()) return;
    if (crypto_ && crypto_->ready() && !sessionEpoch_.isEmpty()) {
        auto& archive = previousRoomKeys_[roomId_];
        archive.append(PreviousKey{sessionEpoch_, crypto_});
        // Keep a small bounded number of historical keys, only in process memory.
        while (archive.size() > 4) archive.removeFirst();
    }
    crypto_ = QSharedPointer<ChatCrypto>::create();
    roomCrypto_.insert(roomId_, crypto_);
}

void MainWindow::rotateLocalKeys(const QString& epoch) {
    if (roomId_.isEmpty() || epoch.isEmpty()) return;
    cancelBackgroundJobs();
    ++outboundGeneration_;
    ++roomVersion_; // invalidate outstanding replies of previous key generation
    archiveActiveKey();
    sessionEpoch_ = epoch;
    roomEpoch_.insert(roomId_, epoch);
    publishedRoomKeys_.remove(roomId_);
    bothKeysReady_ = false;
    // The old key must survive to verify still-queued ciphertext.
    // Do not reset completed IDs: replays may arrive after a rotation.
    outbound_.clear();
    outboundText_.clear();
    outboundAttachment_ = {};
    outboundIsAttachment_ = false;
    outboundIndex_ = 0;
    outboundRetries_ = 0;
    outboundNetworkRetries_ = 0;
    sending_ = false;
    peerBusy_ = false;
    pollBusy_ = false;
    keyPublishing_ = false;
    sessionBusy_ = false;
    sendButton_->setEnabled(false);
    attachButton_->setEnabled(false);
    compose_->setEnabled(false);
    appendMessage(QStringLiteral("Система"),
                  QStringLiteral("DH-сеанс обновлён. Предыдущий ключ временно сохранён "
                                 "для запоздавших сообщений; создаётся новый сеансовый ключ."), false);
    publishOwnKey();
}

void MainWindow::checkSession() {
    if (roomId_.isEmpty() || !contactActive_ || sessionBusy_ || joining_ || leaving_) return;
    sessionBusy_ = true;
    const quint64 version = roomVersion_;
    api_.get(roomPath(QStringLiteral("/session")), [this, version](const ApiResponse& response) {
        if (version != roomVersion_) return;
        sessionBusy_ = false;
        if (leaving_) return;
        if (response.status == 404) {
            // A deleted contact still has an old room, visible as read-only.
            // Refresh its actual state instead of erasing the chat view.
            refreshRooms();
            pollContactEvents();
            return;
        }
        if (!response.ok()) { notice(response.error, true); return; }
        const QJsonObject session = response.data.value(QStringLiteral("session")).toObject();
        if (!session.value(QStringLiteral("joined")).toBool()) {
            resetRoomState();
            notice(QStringLiteral("Сервер сбросил подключение. Выберите комнату и присоединитесь снова."), true);
            refreshRooms();
            return;
        }
        const QString epoch = idFrom(session, "epoch");
        if (!epoch.isEmpty() && epoch != sessionEpoch_) {
            rotateLocalKeys(epoch);
            return;
        }
        bothKeysReady_ = session.value("both_keys_published").toBool();
        // A missing peer DH key or epoch rotation must stop an in-progress send.
        if (sending_ && !bothKeysReady_) {
            cancelOutboundTransfer();
            notice(QStringLiteral("DH-сеанс больше не готов. Отправка остановлена."), true);
        }
        if (!keyPublishing_ && !crypto_->ready()) fetchPeerKey();
        else if (crypto_->ready()) {
            refreshKeyUi();
            if (canSendSecurely()) {
                tryStartReadyPacket();
                pollFragments();
            }
        }
    });
}

void MainWindow::fetchPeerKey() {
    if (peerBusy_ || keyPublishing_ || joining_ || roomId_.isEmpty() ||
        !contactActive_ || crypto_->ready()) return;
    peerBusy_ = true;
    const quint64 version = roomVersion_;
    api_.get(roomPath(QStringLiteral("/dh/peer-key")), [this, version](const ApiResponse& response) {
        if (version != roomVersion_) return;
        peerBusy_ = false;
        const QString epoch = idFrom(response.data, "epoch");
        if (!epoch.isEmpty() && epoch != sessionEpoch_) {
            rotateLocalKeys(epoch);
            return;
        }
        if (response.status == 202) return; // peer not connected yet
        if (!response.ok()) { notice(response.error, true); return; }
        if (idFrom(response.data, "status") != QStringLiteral("available")) return;
        try {
            const QByteArray expected = ChatCrypto::expectedContext(
                roomId_, roomCreator_, roomPeer_, options_);
            if (sessionEpoch_.isEmpty() || QUuid(sessionEpoch_).isNull())
                throw std::runtime_error("DH session epoch is missing");
            crypto_->finishExchange(idFrom(response.data, "public_key_hex"),
                                   idFrom(response.data, "key_context").toUtf8(), expected,
                                   sessionEpoch_.toUtf8());
            // The server only provides the peer key after BOTH public keys exist.
            // Peer identity remains UNAUTHENTICATED without independent comparison.
            bothKeysReady_ = true;
            refreshKeyUi();
            appendMessage(QStringLiteral("Система"),
                          QStringLiteral("DH-сеанс согласован. Сообщения и файлы доступны."), false);
            showStagedProgress();
            tryStartReadyPacket();
            pollFragments();
        } catch (const std::exception& e) {
            keyStatus_->setText(QStringLiteral("Ошибка согласования ключа."));
            notice(QString::fromUtf8(e.what()), true);
        }
    });
}

bool MainWindow::canSendSecurely() const {
    return contactActive_ && !roomId_.isEmpty() && crypto_ && crypto_->ready() &&
           !sessionEpoch_.isEmpty() && bothKeysReady_;
}

void MainWindow::refreshKeyUi() {
    const bool ready = crypto_ && crypto_->ready() && !sessionEpoch_.isEmpty();
    if (ready && contactActive_) {
        keyStatus_->setText(QStringLiteral(
            "DH-код: %1 • сеанс %2")
            .arg(crypto_->verificationCode(), sessionEpoch_.left(8)));
    }
    sendButton_->setEnabled(canSendSecurely() && !sending_);
    attachButton_->setEnabled(canSendSecurely() && !sending_);
    compose_->setEnabled(canSendSecurely() && !sending_);
}

void MainWindow::closeRoom() {
    if (roomId_.isEmpty() || leaving_ || joining_) return;
    if (sending_) {
        notice(QStringLiteral("Дождитесь отправки всех фрагментов перед закрытием комнаты."), true);
        return;
    }
    const QString closedRoom = roomId_;
    const quint64 version = roomVersion_;
    leaving_ = true;
    closeButton_->setEnabled(false);
    sendButton_->setEnabled(false);
    attachButton_->setEnabled(false);
    api_.post(roomPath(QStringLiteral("/close")), {}, [this, version, closedRoom](const ApiResponse& response) {
        if (version != roomVersion_) return;
        leaving_ = false;
        if (!response.ok()) {
            closeButton_->setEnabled(true);
            sendButton_->setEnabled(canSendSecurely() && !sending_);
            attachButton_->setEnabled(canSendSecurely() && !sending_);
            notice(response.error, true);
            return;
        }
        resetRoomState();
        dropCachedRoom(closedRoom);
        notice(QStringLiteral("Комната закрыта. Её локальный сеанс удалён."));
        refreshRooms();
    });
}

void MainWindow::renderMessage(const ChatLine& entry) {
    const QString color = entry.who == QStringLiteral("Система")
        ? QStringLiteral("#e5c185")
        : (entry.outgoing ? QStringLiteral("#9ac4ff") : QStringLiteral("#aee3cf"));
    QString html = entry.body.toHtmlEscaped().replace(u'\n', QStringLiteral("<br>"));
    if (!entry.attachmentName.isEmpty()) {
        html = QStringLiteral("📎 <b>%1</b> (%2)<br>")
                   .arg(entry.attachmentName.toHtmlEscaped(), entry.attachmentMime.toHtmlEscaped());
        const QString safeId = entry.messageId.toHtmlEscaped();
        html += QStringLiteral("<a href='hyrofile:%1' style='color:#8cbfff'>Сохранить файл…</a>")
                    .arg(safeId);
        if (entry.attachmentMime.startsWith(QStringLiteral("image/"))) {
            AttachmentPayload attachment;
            QString err;
            if (historyStore_.loadAttachment(roomId_, entry.messageId, &attachment, &err)) {
                QBuffer buffer(&attachment.content);
                if (buffer.open(QIODevice::ReadOnly)) {
                    QImageReader reader(&buffer);
                    const QSize dims = reader.size();
                    if (dims.isValid() && dims.width() <= 8000 && dims.height() <= 8000 &&
                        qint64(dims.width()) * dims.height() <= 20'000'000) {
                        reader.setScaledSize(dims.scaled(QSize(420, 260), Qt::KeepAspectRatio));
                        const QImage thumbnail = reader.read();
                        if (!thumbnail.isNull()) {
                            const QUrl resource(QStringLiteral("hyroimg:%1").arg(entry.messageId));
                            chat_->document()->addResource(QTextDocument::ImageResource, resource, thumbnail);
                            html += QStringLiteral("<br><img src='hyroimg:%1'>").arg(safeId);
                        }
                    }
                }
            }
        }
        const QString legacyLabel = QStringLiteral("📎 ") + entry.attachmentName;
        if (!entry.body.isEmpty() && entry.body != legacyLabel)
            html += QStringLiteral("<br><span>%1</span>")
                        .arg(entry.body.toHtmlEscaped().replace(u'\n', QStringLiteral("<br>")));
    }
    // Flat message layout: keep the original author, timestamp and content.
    chat_->append(QStringLiteral("<p><span style='color:%1'><b>%2</b></span> "
                                  "<span style='color:#a6c6da'>%3</span><br>%4</p>")
                      .arg(color, entry.who.toHtmlEscaped(), entry.timestamp.toHtmlEscaped(), html));
    chat_->verticalScrollBar()->setValue(chat_->verticalScrollBar()->maximum());
}

void MainWindow::saveAttachmentFromChat(const QUrl& url) {
    if (url.scheme() != QStringLiteral("hyrofile") || roomId_.isEmpty()) return;
    const QString id = url.path();
    if (QUuid(id).isNull()) return;
    AttachmentPayload attachment;
    QString error;
    if (!historyStore_.loadAttachment(roomId_, id, &attachment, &error)) {
        notice(QStringLiteral("Не удалось открыть вложение: ") + error, true);
        return;
    }
    const QString destination = QFileDialog::getSaveFileName(
        this, QStringLiteral("Сохранить вложение"),
        QDir::home().filePath(attachment.filename));
    if (destination.isEmpty()) return;
    QSaveFile out(destination); // atomic replacement after confirmation in QFileDialog
    if (!out.open(QIODevice::WriteOnly)) {
        notice(QStringLiteral("Не удалось создать файл: ") + out.errorString(), true);
        return;
    }
    if (out.write(attachment.content) != attachment.content.size() || !out.commit()) {
        out.cancelWriting();
        notice(QStringLiteral("Не удалось полностью записать файл."), true);
        return;
    }
    notice(QStringLiteral("Вложение сохранено: ") + QFileInfo(destination).fileName());
}

bool MainWindow::renderRoomHistory() {
    chat_->clear();
    if (!historyLoaded_.contains(roomId_) && historyStore_.isOpen()) {
        QVector<StoredMessage> stored;
        QString error;
        if (!historyStore_.loadRoom(roomId_, &stored, &error)) {
            notice(QStringLiteral("Не удалось загрузить локальную историю: ") + error, true);
            sendButton_->setEnabled(false);
            return false;
        }
        auto& history = roomHistory_[roomId_];
        history.clear();
        for (const auto& entry : stored) {
            history.append(ChatLine{entry.author, entry.body, entry.timestamp, entry.outgoing,
                                    entry.messageId, entry.attachmentName, entry.attachmentMime});
        }
        historyLoaded_.insert(roomId_);
    }
    for (const auto& item : roomHistory_.value(roomId_)) renderMessage(item);
    return true;
}

bool MainWindow::appendMessage(const QString& who, const QString& body, bool outgoing,
                               const QString& messageId) {
    if (roomId_.isEmpty()) return false;
    const QString timestamp = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    if (who != QStringLiteral("Система")) {
        if (!historyStore_.isOpen() || messageId.isEmpty()) {
            notice(QStringLiteral("SQLite недоступна: сообщение не сохранено."), true);
            return false;
        }
        QString error;
        bool inserted = false;
        const StoredMessage record{roomId_, messageId, who, body, timestamp, outgoing};
        if (!historyStore_.save(record, &inserted, &error)) {
            notice(QStringLiteral("Ошибка сохранения в SQLite: ") + error, true);
            return false;
        }
        if (!inserted) return true;
    }
    const ChatLine line{who, body, timestamp, outgoing, messageId};
    roomHistory_[roomId_].append(line);
    renderMessage(line);
    return true;
}

bool MainWindow::appendAttachmentMessage(const QString& who, const AttachmentPayload& attachment,
                                         bool outgoing, const QString& messageId) {
    if (roomId_.isEmpty() || !historyStore_.isOpen() || messageId.isEmpty()) return false;
    const QString timestamp = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    const QString label = attachment.caption.isEmpty()
        ? QStringLiteral("📎 ") + attachment.filename : attachment.caption;
    const StoredMessage record{roomId_, messageId, who, label, timestamp, outgoing,
                               attachment.filename, attachment.mimeType};
    bool inserted = false;
    QString error;
    if (!historyStore_.saveAttachment(record, attachment, &inserted, &error)) {
        notice(QStringLiteral("Не удалось сохранить вложение в SQLite: ") + error, true);
        return false;
    }
    if (!inserted) return true;
    const ChatLine line{who, label, timestamp, outgoing, messageId,
                        attachment.filename, attachment.mimeType};
    roomHistory_[roomId_].append(line);
    renderMessage(line);
    return true;
}

void MainWindow::sendMessage() {
    if (!canSendSecurely() || sending_) return;
    if (!stagedAttachmentPath_.isEmpty()) {
        sendSelectedFile(); // the current text becomes the attachment caption
        return;
    }
    const QString body = compose_->toPlainText();
    if (body.trimmed().isEmpty()) return;
    try {
        const QByteArray packet = crypto_->sealText(body, options_);
        const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        outbound_ = ChatCrypto::fragmentPacket(packet, id);
        outboundPacketId_ = id;
        outboundIsAttachment_ = false;
        outboundAttachment_ = {};
        outboundText_ = body;
        outboundIndex_ = 0;
        outboundRetries_ = 0;
        outboundNetworkRetries_ = 0;
        sending_ = true;
        ++outboundGeneration_;
        sendProgress_->hide();
        sendProgressLabel_->hide();
        cancelSendButton_->hide();
        sendButton_->setEnabled(false);
        attachButton_->setEnabled(false);
        compose_->setEnabled(false);
        sendNextFragment();
    } catch (const std::exception& e) {
        notice(QString::fromUtf8(e.what()), true);
    }
}

void MainWindow::clearStagedAttachment() {
    if (sending_) return;
    stagedAttachmentPath_.clear();
    stagedAttachmentSize_ = -1;
    stagedAttachmentModified_ = {};
    if (selectedFileBar_) selectedFileBar_->hide();
    if (selectedFileLabel_) selectedFileLabel_->clear();
    if (removeFileButton_) removeFileButton_->setEnabled(true);
    if (compose_) compose_->setEnabled(true);
}

void MainWindow::attachFile() {
    if (!canSendSecurely() || sending_) return;
    const QString path = QFileDialog::getOpenFileName(this, QStringLiteral("Прикрепить файл (до 50 МиБ)"));
    if (path.isEmpty()) return;
    const QFileInfo info(path);
    if (!info.isFile() || !info.isReadable() || info.size() < 0 ||
        info.size() > AttachmentCodec::maxFileBytes ||
        !AttachmentCodec::validFilename(info.fileName())) {
        notice(QStringLiteral("Недопустимый или недоступный файл (максимум 50 МиБ)."), true);
        return;
    }
    stagedAttachmentPath_ = info.absoluteFilePath();
    stagedAttachmentSize_ = info.size();
    stagedAttachmentModified_ = info.lastModified();
    selectedFileLabel_->setText(QStringLiteral("📎 %1 · %2 — нажмите Enter или «Отправить»")
        .arg(info.fileName(), QLocale().formattedDataSize(info.size(), 1, QLocale::DataSizeIecFormat)));
    selectedFileLabel_->setToolTip(stagedAttachmentPath_);
    selectedFileBar_->show();
    // Keep text editable: it is sent together with the file in one encrypted
    // packet when the user presses Send or Enter.
    compose_->setEnabled(true);
    notice(QStringLiteral("Файл прикреплён. Можно добавить подпись; отправка по Enter или «Отправить»."));
}

void MainWindow::updateSendingUi(bool active) {
    sendButton_->setEnabled(!active && canSendSecurely());
    attachButton_->setEnabled(!active && canSendSecurely());
    removeFileButton_->setEnabled(!active);
    compose_->setEnabled(!active && canSendSecurely());
    if (cancelSendButton_) cancelSendButton_->setVisible(active);
}

void MainWindow::cancelBackgroundJobs() {
    if (preparationWatcher_) {
        preparationWatcher_->cancel();
        preparationWatcher_ = nullptr;
    }
    if (receiveWatcher_) {
        receiveWatcher_->cancel();
        receiveWatcher_ = nullptr;
    }
    receivingPacketId_.clear();
    pausedPackets_.clear();
    if (sendProgress_) sendProgress_->hide();
    if (sendProgressLabel_) sendProgressLabel_->hide();
    if (cancelSendButton_) cancelSendButton_->hide();
    if (receiveProgress_) receiveProgress_->hide();
    if (receiveProgressLabel_) receiveProgressLabel_->hide();
    if (cancelReceiveButton_) cancelReceiveButton_->hide();
    if (discardReceiveButton_) discardReceiveButton_->hide();
}

void MainWindow::cancelOutboundTransfer() {
    if (!sending_) return;
    if (preparationWatcher_) {
        preparationWatcher_->cancel();
        cancelSendButton_->setEnabled(false);
        sendProgressLabel_->setText(QStringLiteral("Отменяем подготовку…"));
        return;
    }
    // The in-flight HTTP request may already have reached RabbitMQ. The
    // server persists a tombstone and ACKs ONLY this packet's fragments.
    const QString cancelledRoom = roomId_;
    const QString cancelledId = outboundPacketId_;
    ++outboundGeneration_;
    sending_ = false;
    outbound_.clear();
    outboundText_.clear();
    outboundAttachment_ = {};
    outboundPacketId_.clear();
    outboundIsAttachment_ = false;
    outboundIndex_ = 0;
    updateSendingUi(false);
    sendProgress_->hide();
    sendProgressLabel_->hide();
    cancelSendButton_->hide();
    if (!cancelledId.isEmpty())
        requestOutboundCancellation(cancelledRoom, cancelledId);
    if (!stagedAttachmentPath_.isEmpty() && selectedFileBar_) selectedFileBar_->show();
    notice(QStringLiteral("Отправка остановлена. Уведомляем получателя об отмене пакета…"));
}

void MainWindow::cancelInboundTransfer() {
    if (receivingPacketId_.isEmpty()) return;
    if (pausedPackets_.contains(receivingPacketId_)) {
        pausedPackets_.remove(receivingPacketId_);
        cancelReceiveButton_->setText(QStringLiteral("Приостановить получение"));
        receiveProgressLabel_->setText(QStringLiteral("Возобновление получения…"));
        tryStartReadyPacket();
        pollFragments();
        return;
    }
    pausedPackets_.insert(receivingPacketId_);
    if (receiveWatcher_) {
        receiveWatcher_->cancel();
        cancelReceiveButton_->setEnabled(false);
    }
    cancelReceiveButton_->setText(QStringLiteral("Возобновить получение"));
    receiveProgressLabel_->setText(QStringLiteral("Получение приостановлено — фрагменты сохраняются в SQLite"));
    // Pausing only stops decryption. Encrypted fragments may still be staged
    // durably and ACKed, so other messages cannot be blocked by RabbitMQ QoS.
}

void MainWindow::requestOutboundCancellation(const QString& room,
                                               const QString& packetId, int attempt) {
    if (room.isEmpty() || QUuid(packetId).isNull() || !api_.authenticated()) return;
    const quint64 account = accountVersion_;
    api_.post(QStringLiteral("/api/rooms/") + room + QStringLiteral("/fragments/") +
              packetId + QStringLiteral("/cancel"), {},
              [this, account, room, packetId, attempt](const ApiResponse& response) {
        if (account != accountVersion_) return;
        if (response.ok()) {
            notice(QStringLiteral("Пакет отменён: сервер удаляет его оставшиеся фрагменты."));
            return;
        }
        if (attempt < 8 && api_.authenticated() &&
            (response.status == 0 || response.status == 503 || response.status >= 500)) {
            QTimer::singleShot(1000, this, [this, account, room, packetId, attempt] {
                if (account == accountVersion_)
                    requestOutboundCancellation(room, packetId, attempt + 1);
            });
        } else {
            notice(QStringLiteral("Не удалось отменить пакет на сервере: ") + response.error +
                   QStringLiteral(". Неполная передача может остаться в очереди."), true);
        }
    });
}

void MainWindow::handleCancelledPacket(const QString& packetId) {
    if (roomId_.isEmpty() || QUuid(packetId).isNull() || completed_.contains(packetId)) return;
    const bool visible = receivingPacketId_ == packetId;
    // Keep the partial packet until the DB DELETE succeeds; never lose track
    // of chunks that were previously acknowledged to RabbitMQ.
    QString error;
    if (!historyStore_.discardStagedPacket(roomId_, packetId, &error)) {
        notice(QStringLiteral("Не удалось удалить отменённый пакет: ") + error, true);
        return;
    }
    packets_.remove(packetId);
    pausedPackets_.remove(packetId);
    undecryptablePackets_[roomId_].remove(packetId);
    discardButton_->setEnabled(!undecryptablePackets_.value(roomId_).isEmpty());
    if (completed_.size() > 1024) completed_.clear();
    completed_.insert(packetId);
    if (visible) {
        if (receiveWatcher_) {
            receiveWatcher_->cancel();
            receiveWatcher_ = nullptr;
        }
        receivingPacketId_.clear();
        receiveProgress_->hide();
        receiveProgressLabel_->hide();
        cancelReceiveButton_->hide();
        discardReceiveButton_->hide();
        notice(QStringLiteral("Незавершённый файл отменён. Остальные сообщения продолжают поступать."));
        tryStartReadyPacket();
    }
}

void MainWindow::discardInboundTransfer() {
    if (roomId_.isEmpty() || receivingPacketId_.isEmpty()) return;
    if (QMessageBox::question(this, QStringLiteral("Удалить неполный файл?"),
            QStringLiteral("Отказаться от этого пакета, сообщить серверу об отмене "
                           "и удалить локальные фрагменты? Если отправитель уже завершил "
                           "передачу, его локальную копию это не удалит."),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
    const QString packetId = receivingPacketId_;
    const QString room = roomId_;
    const quint64 version = roomVersion_;
    discardReceiveButton_->setEnabled(false);
    api_.post(roomPath(QStringLiteral("/fragments/") + packetId + QStringLiteral("/reject")), {},
              [this, version, room, packetId](const ApiResponse& response) {
        if (version != roomVersion_ || room != roomId_) return;
        discardReceiveButton_->setEnabled(true);
        if (!response.ok()) {
            notice(QStringLiteral("Сервер не подтвердил удаление: ") + response.error, true);
            return;
        }
        handleCancelledPacket(packetId);
    });
}

void MainWindow::sendSelectedFile() {
    if (!canSendSecurely() || sending_ || stagedAttachmentPath_.isEmpty()) return;
    const QFileInfo info(stagedAttachmentPath_);
    if (!info.isFile() || !info.isReadable() || info.size() != stagedAttachmentSize_ ||
        info.lastModified() != stagedAttachmentModified_ ||
        info.size() > AttachmentCodec::maxFileBytes ||
        !AttachmentCodec::validFilename(info.fileName())) {
        notice(QStringLiteral("Файл изменился или больше не доступен. Прикрепите его заново."), true);
        return;
    }
    const QString caption = compose_->toPlainText();
    if (caption.toUtf8().size() > AttachmentCodec::maxCaptionBytes) {
        notice(QStringLiteral("Подпись слишком длинная (максимум 128 КиБ в UTF-8)."), true);
        return;
    }
    ChatCrypto::SessionSnapshot session;
    try { session = crypto_->snapshot(); }
    catch (const std::exception& e) { notice(QString::fromUtf8(e.what()), true); return; }
    const QString path = info.absoluteFilePath();
    const QString filename = info.fileName();
    const QDateTime modified = info.lastModified();
    const qint64 originalSize = info.size();
    QString mime = QMimeDatabase().mimeTypeForFile(info, QMimeDatabase::MatchExtension).name();
    if (!AttachmentCodec::validMime(mime)) mime = QStringLiteral("application/octet-stream");
    const RoomOptions opts = options_;
    const QString packetId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const quint64 version = roomVersion_;
    const quint64 account = accountVersion_;
    sending_ = true;
    ++outboundGeneration_;
    const quint64 generation = outboundGeneration_;
    updateSendingUi(true);
    cancelSendButton_->setEnabled(true);
    sendProgressLabel_->setText(QStringLiteral("Чтение и шифрование файла…"));
    sendProgressLabel_->show();
    sendProgress_->setValue(0);
    sendProgress_->show();
    auto* watcher = new QFutureWatcher<PreparedAttachment>(this);
    preparationWatcher_ = watcher;
    connect(watcher, &QFutureWatcher<PreparedAttachment>::progressValueChanged,
            this, [this, watcher](int value) {
        if (preparationWatcher_ == watcher) sendProgress_->setValue(value);
    });
    connect(watcher, &QFutureWatcher<PreparedAttachment>::finished,
            watcher, &QObject::deleteLater);
    connect(watcher, &QFutureWatcher<PreparedAttachment>::finished,
            this, [this, watcher, version, account, generation] {
        if (preparationWatcher_ != watcher) return;
        preparationWatcher_ = nullptr;
        if (version != roomVersion_ || account != accountVersion_ ||
            generation != outboundGeneration_) return;
        const bool cancelled = watcher->isCanceled();
        PreparedAttachment prepared;
        if (!cancelled) {
            try { prepared = watcher->future().result(); }
            catch (const std::exception& e) { prepared.error = QString::fromUtf8(e.what()); }
        }
        if (cancelled || !prepared.ok) {
            sending_ = false;
            outbound_.clear();
            updateSendingUi(false);
            sendProgress_->hide();
            sendProgressLabel_->hide();
            cancelSendButton_->hide();
            notice(cancelled ? QStringLiteral("Подготовка вложения отменена.")
                       : QStringLiteral("Ошибка подготовки вложения: ") + prepared.error, true);
            return;
        }
        outbound_ = std::move(prepared.fragments);
        outboundPacketId_ = prepared.packetId;
        outboundText_.clear();
        outboundIsAttachment_ = true;
        outboundAttachment_ = std::move(prepared.attachment);
        outboundIndex_ = 0;
        outboundRetries_ = 0;
        outboundNetworkRetries_ = 0;
        sendProgressLabel_->setText(QStringLiteral("Передача фрагментов: 0/%1").arg(outbound_.size()));
        sendProgress_->setValue(0);
        sendNextFragment();
    });
    auto future = QtConcurrent::run([path, filename, caption, mime, originalSize,
                                      modified, opts, packetId,
                                      session = std::move(session)](QPromise<PreparedAttachment>& promise) mutable {
        promise.setProgressRange(0, 100);
        PreparedAttachment result;
        result.packetId = packetId;
        try {
            QFile file(path);
            if (!file.open(QIODevice::ReadOnly) || file.size() != originalSize)
                throw std::runtime_error("Cannot read selected file");
            AttachmentPayload attachment;
            attachment.filename = filename;
            attachment.mimeType = mime;
            attachment.caption = caption.trimmed().isEmpty() ? QString() : caption;
            attachment.content.reserve(originalSize);
            while (!file.atEnd()) {
                if (promise.isCanceled()) throw std::runtime_error("Operation cancelled");
                const QByteArray chunk = file.read(1024 * 1024);
                if (chunk.isEmpty() && !file.atEnd())
                    throw std::runtime_error("File read error");
                attachment.content.append(chunk);
                promise.setProgressValue(int(20.0 * attachment.content.size() /
                                              std::max<qint64>(1, originalSize)));
            }
            if (file.error() != QFileDevice::NoError ||
                attachment.content.size() != originalSize ||
                QFileInfo(path).lastModified() != modified)
                throw std::runtime_error("File changed while reading");
            if (promise.isCanceled()) throw std::runtime_error("Operation cancelled");
            const QByteArray packet = ChatCrypto::sealAttachmentDetached(
                attachment, opts, session, [&](std::size_t done, std::size_t total) {
                    promise.setProgressValue(20 + int(65.0 * double(done) /
                                              double(std::max<std::size_t>(1,total))));
                    return !promise.isCanceled();
                });
            if (promise.isCanceled()) throw std::runtime_error("Operation cancelled");
            result.fragments = ChatCrypto::fragmentPacket(packet, packetId,
                [&](std::size_t done, std::size_t total) {
                    promise.setProgressValue(85 + int(15.0 * double(done) /
                                              double(std::max<std::size_t>(1,total))));
                    return !promise.isCanceled();
                });
            result.attachment = std::move(attachment);
            result.ok = true;
        } catch (const std::exception& e) {
            result.error = QString::fromUtf8(e.what());
        }
        promise.addResult(std::move(result));
    });
    watcher->setFuture(future);
}

void MainWindow::sendNextFragment() {
    if (!sending_ || preparationWatcher_) return;
    if (!canSendSecurely()) {
        cancelOutboundTransfer();
        return;
    }
    if (outboundIndex_ >= outbound_.size()) {
        sending_ = false;
        updateSendingUi(false);
        sendProgress_->setValue(100);
        sendProgressLabel_->setText(QStringLiteral("Публикация всех фрагментов в RabbitMQ подтверждена"));
        cancelSendButton_->hide();
        const bool saved = outboundIsAttachment_
            ? appendAttachmentMessage(QStringLiteral("Вы"), outboundAttachment_, true,
                                      outboundPacketId_)
            : appendMessage(QStringLiteral("Вы"), outboundText_, true, outboundPacketId_);
        if (saved) {
            if (outboundIsAttachment_) clearStagedAttachment();
            compose_->clear();
            notice(QStringLiteral("Отправка в брокер завершена. Сообщение сохранено в локальной истории. "
                                  "Статус доставки собеседнику не отслеживается."));
        }
        outbound_.clear();
        outboundText_.clear();
        outboundPacketId_.clear();
        outboundAttachment_ = {};
        outboundIsAttachment_ = false;
        return;
    }
    const quint64 version = roomVersion_;
    const quint64 generation = outboundGeneration_;
    QJsonObject fragment = outbound_.at(outboundIndex_);
    fragment.insert(QStringLiteral("epoch"), sessionEpoch_);
    api_.post(roomPath(QStringLiteral("/fragments")), fragment,
              [this, version, generation](const ApiResponse& response) {
        if (version != roomVersion_ || generation != outboundGeneration_ || !sending_) return;
        const QString status = idFrom(response.data, "status");
        // A timeout or temporary server failure does not mean the broker did
        // not receive the fragment. Retry the SAME packet ID and index; the
        // server already deduplicates publisher-confirm retries.
        const bool transient = response.status == 0 || response.status == 408 ||
            response.status == 429 || (response.status >= 500 && response.status < 600) ||
            (response.status == 202 && status.isEmpty());
        if (transient && outboundNetworkRetries_ < 5) {
            ++outboundNetworkRetries_;
            const int delay = 1000 * (1 << std::min(outboundNetworkRetries_ - 1, 3));
            const QString reason = response.error.isEmpty()
                ? QStringLiteral("Некорректный ответ API (HTTP %1)").arg(response.status)
                : response.error;
            const QString message = QStringLiteral("Фрагмент %1/%2: повтор %3/5 (%4)")
                .arg(outboundIndex_ + 1).arg(outbound_.size())
                .arg(outboundNetworkRetries_).arg(reason);
            sendProgressLabel_->setText(message);
            sendProgressLabel_->show();
            cancelSendButton_->setEnabled(true);
            cancelSendButton_->show();
            notice(message, true);
            QTimer::singleShot(delay, this, [this, version, generation] {
                if (roomVersion_ == version && outboundGeneration_ == generation && sending_)
                    sendNextFragment();
            });
            return;
        }
        if (response.status == 202 &&
            (status == QStringLiteral("queue_initializing") ||
             status == QStringLiteral("broker_confirm_pending"))) {
            if (++outboundRetries_ > 100) {
                const qsizetype fragmentCount = outbound_.size();
                requestOutboundCancellation(roomId_, outboundPacketId_);
                sending_ = false;
                updateSendingUi(false);
                cancelSendButton_->hide();
                outbound_.clear();
                outboundAttachment_ = {};
                const QString message = QStringLiteral("Нет подтверждения RabbitMQ: фрагмент %1/%2 (%3). Передача остановлена.")
                    .arg(outboundIndex_ + 1).arg(fragmentCount).arg(status);
                sendProgressLabel_->setText(message);
                sendProgressLabel_->show();
                notice(message, true);
                return;
            }
            const int delay = status == QStringLiteral("queue_initializing") ? 700 : 200;
            QTimer::singleShot(delay, this, [this, version, generation] {
                if (roomVersion_ == version && outboundGeneration_ == generation && sending_)
                    sendNextFragment();
            });
            return;
        }
        if (!response.ok() || status != QStringLiteral("broker_confirmed")) {
            if (response.status != 409)
                requestOutboundCancellation(roomId_, outboundPacketId_);
            sending_ = false;
            updateSendingUi(false);
            cancelSendButton_->hide();
            const QString reason = !response.error.isEmpty() ? response.error
                : !status.isEmpty() ? status
                : QStringLiteral("Некорректный ответ API (HTTP %1)").arg(response.status);
            const QString message = QStringLiteral("Отправка остановлена на фрагменте %1/%2: %3")
                .arg(outboundIndex_ + 1).arg(outbound_.size()).arg(reason);
            outbound_.clear();
            outboundAttachment_ = {};
            // Keep the failure visible even when the cancellation reply later
            // overwrites the general status label.
            sendProgressLabel_->setText(message);
            sendProgressLabel_->show();
            notice(message, true);
            return;
        }
        ++outboundIndex_;
        outboundRetries_ = 0;
        outboundNetworkRetries_ = 0;
        if (outboundIsAttachment_) {
            sendProgress_->setValue(int(100.0 * outboundIndex_ /
                                        std::max<qsizetype>(1, outbound_.size())));
            sendProgressLabel_->setText(QStringLiteral("Передача фрагментов: %1/%2")
                .arg(outboundIndex_).arg(outbound_.size()));
        }
        sendNextFragment();
    });
}

void MainWindow::pollFragments() {
    // Pause is per packet. Other encrypted packets continue arriving.
    // Pausing skips decryption only; each staged chunk is still ACKed.
    if (pollBusy_ || !canSendSecurely()) return;
    pollBusy_ = true;
    const quint64 version = roomVersion_;
    api_.get(roomPath(QStringLiteral("/fragments")), [this, version](const ApiResponse& response) {
        if (version != roomVersion_) return;
        pollBusy_ = false;
        if (!response.ok()) { notice(response.error, true); return; }
        const QJsonArray cancelled = response.data.value(QStringLiteral("cancelled_packet_ids")).toArray();
        for (const auto& idValue : cancelled)
            if (idValue.isString()) handleCancelledPacket(idValue.toString());
        if (response.status == 202) return;
        const QJsonArray fragments = response.data.value(QStringLiteral("fragments")).toArray();
        qsizetype beforeBytes = 0;
        for (auto it = packets_.cbegin(); it != packets_.cend(); ++it)
            beforeBytes += it.value().bytes;
        for (const auto& item : fragments)
            receiveFragment(item.toObject());
        qsizetype afterBytes = 0;
        for (auto it = packets_.cbegin(); it != packets_.cend(); ++it)
            afterBytes += it.value().bytes;
        // Large encrypted files may take >1000 fragments. Fetch the next
        // page promptly while reassembly is still in progress; idle chats
        // keep the ordinary 1400-ms DH/session timer.
        // Do not spin on duplicates or deliberately paused fragments.
        if (afterBytes > beforeBytes && !packets_.isEmpty()) {
            QTimer::singleShot(300, this, [this, version] {
                if (roomVersion_ == version && !pollBusy_ && canSendSecurely())
                    pollFragments();
            });
        }
    });
}

void MainWindow::acknowledge(const QString& receipt) {
    if (roomId_.isEmpty() || QUuid(receipt).isNull() || seenAckIds_.contains(receipt)) return;
    seenAckIds_.insert(receipt);
    queuedAckIds_.insert(receipt);
    ackQueue_.append(PendingAck{roomId_, receipt, 0});
    processAckQueue();
}

void MainWindow::processAckQueue() {
    if (ackBusy_ || ackQueue_.isEmpty() || !api_.authenticated()) return;
    ackBusy_ = true;
    const PendingAck ack = ackQueue_.first();
    const quint64 account = accountVersion_;
    const QString path = QStringLiteral("/api/rooms/") + ack.roomId
                       + QStringLiteral("/fragments/") + ack.receiptId
                       + QStringLiteral("/ack");
    api_.post(path, {}, [this, account](const ApiResponse& response) {
        if (account != accountVersion_) return;
        ackBusy_ = false;
        if (ackQueue_.isEmpty()) return;
        if (response.ok() || response.status == 404) {
            queuedAckIds_.remove(ackQueue_.first().receiptId);
            ackQueue_.removeFirst();
            processAckQueue();
            return;
        }
        if (++ackQueue_.first().retries <= 3) {
            QTimer::singleShot(500, this, [this] { processAckQueue(); });
        } else {
            // Do not silently abandon receipt ACKs; the stored part is durable
            // but unacked AMQP deliveries would otherwise hit the QoS ceiling.
            if (ackQueue_.first().retries % 10 == 0)
                notice(QStringLiteral("Ожидаем доступности ACK RabbitMQ: ") + response.error, true);
            QTimer::singleShot(3000, this, [this] { processAckQueue(); });
        }
    });
}

void MainWindow::receiveFragment(const QJsonObject& obj) {
    if (!canSendSecurely()) return;
    const QString id = idFrom(obj, "packet_id");
    const QString receipt = idFrom(obj, "receipt_id");
    const QString sender = idFrom(obj, "sender_id");
    const QJsonValue indexVal = obj.value(QStringLiteral("index"));
    const QJsonValue totalVal = obj.value(QStringLiteral("total"));
    if (QUuid(id).isNull() || QUuid(receipt).isNull() || sender != peerId_ ||
        !indexVal.isDouble() || !totalVal.isDouble()) return;
    const int index = indexVal.toInt(-1);
    const int total = totalVal.toInt(0);
    if (total <= 0 || total > 1280 || index < 0 || index >= total ||
        indexVal.toDouble() != index || totalVal.toDouble() != total) return;
    if (completed_.contains(id)) { acknowledge(receipt); return; }
    const QByteArray chunk = ChatCrypto::decodeBase64Canonical(
        idFrom(obj, "ciphertext_base64"), 64 * 1024);
    if (chunk.isEmpty()) return;
    if (!packets_.contains(id)) {
        if (packets_.size() >= 4) { notice(QStringLiteral("Слишком много незавершённых пакетов."), true); return; }
        PendingPacket fresh;
        fresh.total = total;
        fresh.sender = sender;
        fresh.chunks.resize(total);
        packets_.insert(id, std::move(fresh));
    }
    auto& pending = packets_[id];
    if (pending.total != total || pending.sender != sender) return;
    if (!pending.chunks[index].isEmpty() && pending.chunks[index] != chunk) return;
    if (pending.chunks[index].isEmpty()) {
        if (pending.bytes + chunk.size() > AttachmentCodec::maxSealedBytes) {
            packets_.remove(id);
            notice(QStringLiteral("Слишком большой пакет: фрагменты не подтверждены."), true);
            return;
        }
        pending.bytes += chunk.size();
        pending.chunks[index] = chunk;
    }
    QString stagingError;
    if (!historyStore_.stageFragment(roomId_, StagedFragment{id, sender, index, total, chunk},
                                      &stagingError)) {
        // Do not ACK an uncommitted fragment; the broker can redeliver it.
        notice(QStringLiteral("Не удалось сохранить фрагмент в SQLite: ") + stagingError, true);
        return;
    }
    // SQLite has committed encrypted bytes, so a broker ACK cannot lose the
    // part on a crash. The completed packet's HMAC is checked later.
    acknowledge(receipt);
    if (receivingPacketId_.isEmpty() && !receiveWatcher_) receivingPacketId_ = id;
    if (receivingPacketId_ == id && !receiveWatcher_ && !pausedPackets_.contains(id)) {
        int received = 0;
        for (const auto& part : pending.chunks) if (!part.isEmpty()) ++received;
        receiveProgress_->setValue(int(100.0 * received / pending.total));
        receiveProgressLabel_->setText(QStringLiteral("Получение фрагментов: %1/%2")
                                        .arg(received).arg(pending.total));
        receiveProgress_->show();
        receiveProgressLabel_->show();
        cancelReceiveButton_->setText(QStringLiteral("Приостановить получение"));
        cancelReceiveButton_->show();
        cancelReceiveButton_->setEnabled(true);
        discardReceiveButton_->show();
        discardReceiveButton_->setEnabled(true);
    }
    tryStartReadyPacket();
}

void MainWindow::showStagedProgress() {
    if (roomId_.isEmpty() || !receivingPacketId_.isEmpty() || receiveWatcher_) return;
    for (auto it = packets_.cbegin(); it != packets_.cend(); ++it) {
        if (completed_.contains(it.key()) || it.value().total < 1) continue;
        int received = 0;
        for (const auto& part : it.value().chunks)
            if (!part.isEmpty()) ++received;
        receivingPacketId_ = it.key();
        receiveProgress_->setValue(int(100.0 * received / it.value().total));
        receiveProgressLabel_->setText(QStringLiteral("Сохранено в SQLite: %1/%2 фрагментов")
                                          .arg(received).arg(it.value().total));
        cancelReceiveButton_->setText(QStringLiteral("Приостановить получение"));
        cancelReceiveButton_->setEnabled(true);
        receiveProgressLabel_->show();
        receiveProgress_->show();
        cancelReceiveButton_->show();
        discardReceiveButton_->setEnabled(true);
        discardReceiveButton_->show();
        break;
    }
}

void MainWindow::tryStartReadyPacket() {
    if (receiveWatcher_ || !canSendSecurely()) return;
    QString packetId;
    QByteArray packet;
    for (auto it = packets_.cbegin(); it != packets_.cend(); ++it) {
        if (pausedPackets_.contains(it.key()) ||
            undecryptablePackets_.value(roomId_).contains(it.key())) continue;
        bool complete = it.value().total > 0;
        for (const auto& part : it.value().chunks) {
            if (part.isEmpty()) { complete = false; break; }
        }
        if (!complete) continue;
        packetId = it.key();
        packet.reserve(it.value().bytes);
        for (const auto& part : it.value().chunks) packet.append(part);
        break;
    }
    if (packetId.isEmpty()) return;
    struct KeyCandidate {
        QString epoch;
        ChatCrypto::SessionSnapshot session;
    };
    QList<KeyCandidate> candidates;
    try {
        candidates.append(KeyCandidate{sessionEpoch_, crypto_->snapshot()});
        for (const PreviousKey& previous : previousRoomKeys_.value(roomId_)) {
            if (previous.crypto && previous.crypto->ready())
                candidates.append(KeyCandidate{previous.epoch, previous.crypto->snapshot()});
        }
    } catch (const std::exception& e) {
        notice(QString::fromUtf8(e.what()), true);
        return;
    }
    const QString incomingRoom = roomId_;
    const RoomOptions options = options_;
    const quint64 version = roomVersion_;
    const quint64 account = accountVersion_;
    receivingPacketId_ = packetId;
    receiveProgress_->setValue(0);
    receiveProgress_->show();
    receiveProgressLabel_->setText(QStringLiteral("Проверка HMAC и расшифрование…"));
    receiveProgressLabel_->show();
    cancelReceiveButton_->setText(QStringLiteral("Приостановить получение"));
    cancelReceiveButton_->setEnabled(true);
    cancelReceiveButton_->show();
    discardReceiveButton_->show();

    auto* watcher = new QFutureWatcher<ReceivedPacket>(this);
    receiveWatcher_ = watcher;
    connect(watcher, &QFutureWatcher<ReceivedPacket>::progressValueChanged,
            this, [this, watcher](int value) {
        if (receiveWatcher_ == watcher) receiveProgress_->setValue(value);
    });
    connect(watcher, &QFutureWatcher<ReceivedPacket>::finished, watcher, &QObject::deleteLater);
    connect(watcher, &QFutureWatcher<ReceivedPacket>::finished, this,
            [this, watcher, version, account, incomingRoom, packetId] {
        if (receiveWatcher_ != watcher) return;
        receiveWatcher_ = nullptr;
        if (version != roomVersion_ || account != accountVersion_ || roomId_ != incomingRoom)
            return;
        if (watcher->isCanceled()) {
            pausedPackets_.insert(packetId);
            cancelReceiveButton_->setText(QStringLiteral("Возобновить получение"));
            cancelReceiveButton_->setEnabled(true);
            receiveProgressLabel_->setText(QStringLiteral("Получение приостановлено (без ACK)"));
            return;
        }
        ReceivedPacket result;
        try { result = watcher->future().result(); }
        catch (const std::exception& e) { result.error = QString::fromUtf8(e.what()); }
        if (!result.authenticated) {
            const bool firstError = !undecryptablePackets_[roomId_].contains(packetId);
            undecryptablePackets_[roomId_].insert(packetId);
            discardButton_->setEnabled(true);
            if (firstError) notice(QStringLiteral(
                "Пакет %1 не прошёл HMAC ни с одним доступным DH-ключом. "
                "Не подтверждён; при необходимости удалите его вручную.").arg(packetId), true);
        } else {
            const auto it = packets_.constFind(packetId);
            if (it != packets_.cend()) {
                // Fragments were individually committed to SQLite and ACKed.
                // Now authenticate the complete packet and save its message.
                const bool stored = result.opened.isAttachment
                    ? appendAttachmentMessage(QStringLiteral("Собеседник"),
                                              result.opened.attachment, false, packetId)
                    : appendMessage(QStringLiteral("Собеседник"), result.opened.text,
                                    false, packetId);
                if (!stored) {
                    // No ACK on failed SQLite persistence; pause instead of
                    // decrypting this same 50-MiB packet in an endless loop.
                    pausedPackets_.insert(packetId);
                    receivingPacketId_ = packetId;
                    cancelReceiveButton_->setText(QStringLiteral("Возобновить получение"));
                    cancelReceiveButton_->setEnabled(true);
                    receiveProgressLabel_->setText(QStringLiteral("Сохранение не удалось — получение приостановлено"));
                    receiveProgress_->setValue(100);
                    return;
                }
                if (stored) {
                    packets_.remove(packetId);
                    undecryptablePackets_[roomId_].remove(packetId);
                    discardButton_->setEnabled(!undecryptablePackets_.value(roomId_).isEmpty());
                    if (completed_.size() >= 512) completed_.clear();
                    completed_.insert(packetId);
                    if (result.epoch != sessionEpoch_)
                        notice(QStringLiteral("Получено сообщение из предыдущего DH-сеанса."));
                    QString cleanupError;
                    if (!historyStore_.discardStagedPacket(roomId_, packetId, &cleanupError))
                        notice(QStringLiteral("Не удалось очистить временные фрагменты: ") + cleanupError, true);
                }
            }
        }
        receivingPacketId_.clear();
        receiveProgress_->hide();
        receiveProgressLabel_->hide();
        cancelReceiveButton_->hide();
        discardReceiveButton_->hide();
        tryStartReadyPacket();
    });
    auto future = QtConcurrent::run([packet = std::move(packet), options,
                                      candidates = std::move(candidates)](
                                      QPromise<ReceivedPacket>& promise) mutable {
        promise.setProgressRange(0, 100);
        ReceivedPacket result;
        for (const auto& candidate : candidates) {
            if (promise.isCanceled()) break;
            try {
                result.opened = ChatCrypto::openPacketDetached(
                    packet, options, candidate.session,
                    [&](std::size_t done, std::size_t total) {
                        promise.setProgressValue(int(100.0 * double(done) /
                                   double(std::max<std::size_t>(1, total))));
                        return !promise.isCanceled();
                    });
                if (promise.isCanceled()) break;
                result.authenticated = true;
                result.epoch = candidate.epoch;
                break;
            } catch (const std::exception& e) {
                result.error = QString::fromUtf8(e.what());
            }
        }
        promise.addResult(std::move(result));
    });
    watcher->setFuture(future);
}

void MainWindow::discardUndecryptable() {
    if (roomId_.isEmpty()) return;
    const QSet<QString> ids = undecryptablePackets_.value(roomId_);
    if (ids.isEmpty()) return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Удаление непроверенных пакетов"),
        QStringLiteral("Не удалось проверить HMAC у %1 пакетов. "
                       "Они могли быть отправлены с ключом предыдущего запуска или повреждены. "
                       "Удалить эти пакеты из очереди без возможности восстановления? ")
            .arg(ids.size()),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) return;
    int discardCount = 0;
    for (const QString& packetId : ids) {
        const auto it = packets_.constFind(packetId);
        if (it == packets_.cend()) continue;
        QString cleanupError;
        if (!historyStore_.discardStagedPacket(roomId_, packetId, &cleanupError)) {
            notice(QStringLiteral("Не удалось очистить временные фрагменты: ") + cleanupError, true);
            continue;
        }
        packets_.remove(packetId);
        pausedPackets_.remove(packetId);
        ++discardCount;
        if (completed_.size() > 1024) completed_.clear();
        completed_.insert(packetId);
    }
    for (const QString& id : completed_) undecryptablePackets_[roomId_].remove(id);
    discardButton_->setEnabled(!undecryptablePackets_.value(roomId_).isEmpty());
    notice(QStringLiteral("Удалено %1 непроверенных пакетов из локального хранилища.")
               .arg(discardCount));
}

} // namespace hyro::client
