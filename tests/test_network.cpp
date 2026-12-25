#include "../gui/offline_box.hpp"
#include <QCoreApplication>
#include <QFileInfo>
#include <QProcessEnvironment>
#include <QDebug>
#include <unistd.h>

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    char id[128];
    const auto count = readlink("/proc/self/ns/net", id, sizeof id);
    if (count <= 0 || count >= static_cast<ssize_t>(sizeof id)) return 1;
    const auto host = QString::fromLatin1(id, count);
    const auto observer = QCoreApplication::applicationDirPath() + "/offline_check";
    if (!QFileInfo(observer).isExecutable()) return 2;

    // Control: the observer must reject the host namespace itself.
    QProcess control;
    control.start(observer, {host});
    if (!control.waitForFinished(5000) || control.exitStatus() != QProcess::NormalExit ||
        control.exitCode() == 0 || !control.readAllStandardError().contains("espace réseau partagé"))
        return 3;

    auto args = offlineSandboxPrefix();
    if (args.isEmpty() || args.takeLast() != "--") return 4;
    args << "--ro-bind" << observer << "/offline_check" << "--" << "/offline_check" << host;
    QProcess box;
    QProcessEnvironment env;
    env.insert("ANTYX_HOST_CANARY", "synthetic");
    box.setProcessEnvironment(env);
    box.start("/usr/bin/bwrap", args);
    if (!box.waitForFinished(10000) || box.exitStatus() != QProcess::NormalExit ||
        box.exitCode() != 0 || box.readAllStandardOutput().trimmed() != "offline-ok") {
        qCritical() << box.readAllStandardError();
        return 5;
    }
    qInfo() << "Réseau privé, loopback seul, résolveur hôte absent, environnement séparé";
}
