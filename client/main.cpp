#include <QApplication>
#include <QLabel>
#include <QMainWindow>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    QMainWindow window;
    window.setWindowTitle(QStringLiteral("HyroGramm — Stage 1"));
    window.resize(520, 280);

    auto* central = new QWidget(&window);
    auto* layout = new QVBoxLayout(central);
    auto* title = new QLabel(QStringLiteral("HyroGramm: стартовый клиент"), central);
    auto* status = new QLabel(QStringLiteral("Сервер ещё не проверен"), central);
    auto* button = new QPushButton(QStringLiteral("Проверить соединение с сервером"), central);
    auto* network = new QNetworkAccessManager(central);

    layout->addWidget(title);
    layout->addWidget(status);
    layout->addWidget(button);
    layout->addStretch();
    window.setCentralWidget(central);

    QObject::connect(button, &QPushButton::clicked, &window, [network, status, button]() {
        button->setEnabled(false);
        status->setText(QStringLiteral("Подключение к localhost:8080..."));
        QNetworkReply* reply = network->get(QNetworkRequest(QUrl(QStringLiteral("http://127.0.0.1:8080/health"))));
        QObject::connect(reply, &QNetworkReply::finished, status, [reply, status, button]() {
            button->setEnabled(true);
            if (reply->error() == QNetworkReply::NoError) {
                status->setText(QStringLiteral("Сервер отвечает: %1").arg(QString::fromUtf8(reply->readAll())));
            } else {
                status->setText(QStringLiteral("Ошибка подключения: %1").arg(reply->errorString()));
            }
            reply->deleteLater();
        });
    });

    window.show();
    return app.exec();
}
