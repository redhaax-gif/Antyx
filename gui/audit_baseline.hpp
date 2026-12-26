#pragma once

#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSaveFile>

namespace AuditBaseline {
inline bool writeFile(const QString& path, const QByteArray& data) {
    QSaveFile file(path);
    return file.open(QIODevice::WriteOnly)
        && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        && file.write(data) == data.size() && file.commit();
}

inline bool transfer(bool save, const QString& path, const QString& password, QJsonObject& states) {
    if (password.size() < 12 || password.contains('\n')) return false;
    QFile script(":/baseline.py");
    if (!script.open(QIODevice::ReadOnly)) return false;
    QByteArray data;
    if (save) {
        data = QJsonDocument(states).toJson(QJsonDocument::Compact);
    } else {
        QFile file(path);
        if (!QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly)) return false;
        data = file.read(65537);
        if (data.size() > 65536) return false;
    }
    QProcess proc;
    proc.setProcessEnvironment(QProcessEnvironment());
    proc.start("/usr/bin/python3", {"-I", "-B", "-c", QString::fromUtf8(script.readAll()),
                                    save ? "save" : "open"});
    if (!proc.waitForStarted(2000)) return false;
    proc.write(password.toUtf8() + '\n');
    proc.write(data);
    proc.closeWriteChannel();
    if (!proc.waitForFinished(6000) || proc.exitStatus() != QProcess::NormalExit || proc.exitCode()) return false;
    const auto result = proc.readAllStandardOutput();
    if (result.isEmpty()) return false;
    if (save) return writeFile(path, result);
    const auto decoded = QJsonDocument::fromJson(result).object();
    if (decoded.isEmpty()) return false;
    states = decoded;
    return true;
}
}
