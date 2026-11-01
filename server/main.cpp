#include <QCoreApplication>
#include <QHostAddress>
#include <QHttpServer>
#include <QJsonObject>
#include <QTcpServer>
#include <QDebug>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QHttpServer httpServer;
    httpServer.route("/health", []() {
        return QJsonObject{{"service", "HyroGrammServer"},
                           {"status", "ok"},
                           {"version", "0.1.0"}};
    });

    QTcpServer tcpServer;
    // Safe default for Stage 1: listen only on the local machine.
    if (!tcpServer.listen(QHostAddress::LocalHost, 8080) || !httpServer.bind(&tcpServer)) {
        qCritical() << "Cannot start HyroGramm server on localhost:8080:" << tcpServer.errorString();
        return 1;
    }
    qInfo() << "HyroGrammServer: http://127.0.0.1:8080/health";
    return app.exec();
}
