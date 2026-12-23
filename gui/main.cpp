#include <QApplication>

#include "window.hpp"

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Antyx"));

    AntyxWindow window;
    window.show();
    return app.exec();
}
