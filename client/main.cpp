#include "MainWindow.h"

#include <QApplication>
#include <QFont>
#include <QFile>
#include <QIcon>
#include <QPalette>
#include <QColor>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("HyroGramm"));
    app.setApplicationVersion(QStringLiteral(HYROGRAMM_VERSION));
    app.setOrganizationName(QStringLiteral("HyroGramm"));
    app.setStyle(QStringLiteral("Fusion"));
    QPalette palette = app.palette();
    palette.setColor(QPalette::Window, QColor("#102d46"));
    palette.setColor(QPalette::WindowText, QColor("#e8f5ff"));
    palette.setColor(QPalette::Base, QColor("#0b2b48"));
    palette.setColor(QPalette::AlternateBase, QColor("#173b56"));
    palette.setColor(QPalette::Text, QColor("#e8f5ff"));
    palette.setColor(QPalette::Button, QColor("#23577f"));
    palette.setColor(QPalette::ButtonText, QColor("#e8f5ff"));
    palette.setColor(QPalette::Highlight, QColor("#285b86"));
    palette.setColor(QPalette::HighlightedText, Qt::white);
    palette.setColor(QPalette::Link, QColor("#a4c9e6"));
    palette.setColor(QPalette::PlaceholderText, QColor("#9bbbd0"));
    palette.setColor(QPalette::Disabled, QPalette::Text, QColor("#7e99ad"));
    palette.setColor(QPalette::Disabled, QPalette::ButtonText, QColor("#7e99ad"));
    app.setPalette(palette);
    app.setWindowIcon(QIcon(QStringLiteral(":/hyro/hyrogramm.png")));
    QFile stylesheet(QStringLiteral(":/hyro/glass.qss"));
    if (stylesheet.open(QIODevice::ReadOnly))
        app.setStyleSheet(QString::fromUtf8(stylesheet.readAll()));
    QFont font = app.font();
    font.setPointSize(10);
    app.setFont(font);
    hyro::client::MainWindow window;
    window.show();
    return app.exec();
}
