#pragma once

#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSaveFile>
#include <QString>

#include "local_file.hpp"

namespace AuditBaseline {
inline bool isValidStatus(const QString& st) {
    return st == QStringLiteral("pass") || st == QStringLiteral("fail")
        || st == QStringLiteral("unknown") || st == QStringLiteral("na");
}

inline bool isValidStateMap(const QJsonObject& states) {
    if (states.isEmpty()) return false;
    for (auto it = states.begin(); it != states.end(); ++it) {
        if (it.key().trimmed().isEmpty() || !it.value().isString()
            || !isValidStatus(it.value().toString())) {
            return false;
        }
    }
    return true;
}

inline bool writeFile(const QString& path, const QByteArray& data) {
    if (path.isEmpty()) return false;
    QSaveFile file(path);
    return file.open(QIODevice::WriteOnly)
        && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        && file.write(data) == data.size() && file.commit();
}

inline bool transfer(bool save, const QString& path, const QString& password, QJsonObject& states) {
    if (path.isEmpty() || password.size() < 12
        || password.contains(QLatin1Char('\n'))
        || password.contains(QLatin1Char('\r'))
        || password.contains(QChar(0))) {
        return false;
    }
    if (!QFileInfo(QStringLiteral("/usr/bin/python3")).isExecutable()) return false;
    QFile script(QStringLiteral(":/baseline.py"));
    if (!script.open(QIODevice::ReadOnly)) return false;
    QByteArray data;
    if (save) {
        if (!isValidStateMap(states)) return false;
        data = QJsonDocument(states).toJson(QJsonDocument::Compact);
    } else {
        if (!antyx::readRegularLimited(path, 65536, data)) return false;
    }
    QProcess proc;
    proc.setProcessEnvironment(QProcessEnvironment());
    proc.start(QStringLiteral("/usr/bin/python3"),
               {QStringLiteral("-I"), QStringLiteral("-B"), QStringLiteral("-c"),
                QString::fromUtf8(script.readAll()),
                save ? QStringLiteral("save") : QStringLiteral("open")});
    if (!proc.waitForStarted(2000)) return false;
    proc.write(password.toUtf8() + '\n');
    proc.write(data);
    proc.closeWriteChannel();
    if (!proc.waitForFinished(6000)) {
        proc.kill();
        proc.waitForFinished(1000);
        return false;
    }
    if (proc.exitStatus() != QProcess::NormalExit || proc.exitCode() != 0) return false;
    const auto result = proc.readAllStandardOutput();
    if (result.isEmpty()) return false;
    if (save) return writeFile(path, result);
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(result, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
    const QJsonObject decoded = doc.object();
    if (!isValidStateMap(decoded)) return false;
    states = decoded;
    return true;
}
}
