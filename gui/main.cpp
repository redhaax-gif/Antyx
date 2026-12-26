#include <QApplication>
#include <QTimer>

#include "window.hpp"

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Antyx"));

    app.setApplicationVersion(QStringLiteral("0.1"));
    AntyxWindow window;
    window.show();
    if (app.arguments().contains(QStringLiteral("--smoke-test"))) {
        QTimer::singleShot(100, &app, &QCoreApplication::quit);
    }
    return app.exec();
}
