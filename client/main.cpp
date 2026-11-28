#include "MainWindow.h"

#include <QApplication>
#include <QFont>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("HyroGramm"));
    app.setApplicationVersion(QStringLiteral(HYROGRAMM_VERSION));
    app.setOrganizationName(QStringLiteral("HyroGramm"));
    QFont font = app.font();
    font.setPointSize(10);
    app.setFont(font);
    hyro::client::MainWindow window;
    window.show();
    return app.exec();
}
