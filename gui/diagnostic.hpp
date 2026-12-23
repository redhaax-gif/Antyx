#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QString>
#include <QTemporaryDir>
#include <QTimer>
#include <functional>
#include <memory>

class LinuxIsolationDiagnostic {
public:
    using DoneCallback = std::function<void(const QString&)>;

    explicit LinuxIsolationDiagnostic(QObject* owner) : owner_(owner) {}
    ~LinuxIsolationDiagnostic() { cleanup(true); }

    LinuxIsolationDiagnostic(const LinuxIsolationDiagnostic&) = delete;
    LinuxIsolationDiagnostic& operator=(const LinuxIsolationDiagnostic&) = delete;

    bool isRunning() const { return active_; }
    void stop() { cleanup(true); }

    void start(DoneCallback onDone) {
        if (active_) return;
        onDone_ = std::move(onDone);

#if !defined(Q_OS_LINUX)
        finishWith(QStringLiteral("[Diagnostic Linux] Vérification indisponible."));
        return;
#else
        const QString python = QStringLiteral("/usr/bin/python3");
        if (!QFileInfo(python).isExecutable()) {
            finishWith(QStringLiteral("[Diagnostic Linux] Vérification indisponible."));
            return;
        }

        auto tmp = std::make_unique<QTemporaryDir>();
        if (!tmp->isValid() ||
            !extractResource(QStringLiteral(":/tests/test_isolation.py"), tmp->path(), QStringLiteral("tests/test_isolation.py")) ||
            !extractResource(QStringLiteral(":/tools/probe_linux.py"), tmp->path(), QStringLiteral("tools/probe_linux.py"))) {
            finishWith(QStringLiteral("[Diagnostic Linux] Vérification indisponible."));
            return;
        }

        active_ = true;
        tempDir_ = std::move(tmp);
        proc_ = std::make_unique<QProcess>();
        proc_->setWorkingDirectory(tempDir_->path());
        proc_->setStandardInputFile(QProcess::nullDevice());

        QProcessEnvironment env;
        env.insert(QStringLiteral("PATH"), QStringLiteral("/usr/bin:/bin"));
        env.insert(QStringLiteral("LANG"), QStringLiteral("C.UTF-8"));
        env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C.UTF-8"));
        proc_->setProcessEnvironment(env);

        timer_ = std::make_unique<QTimer>();
        timer_->setSingleShot(true);
        QObject::connect(timer_.get(), &QTimer::timeout, owner_, [this] {
            if (!active_) return;
            finishWith(QStringLiteral("[Diagnostic Linux] Échec : délai dépassé (30 s)."));
        });

        QObject::connect(proc_.get(), &QProcess::errorOccurred, owner_, [this](QProcess::ProcessError err) {
            if (!active_) return;
            if (err == QProcess::FailedToStart) {
                finishWith(QStringLiteral("[Diagnostic Linux] Vérification indisponible."));
            }
        });

        QObject::connect(proc_.get(), &QProcess::finished, owner_,
            [this](int exitCode, QProcess::ExitStatus exitStatus) {
                if (!active_) return;
                const QString errOut = proc_
                    ? QString::fromUtf8(proc_->readAllStandardError()).replace(QStringLiteral("\r\n"), QStringLiteral("\n")).trimmed()
                    : QString();
                if (isStrictUnittestSuccess(exitCode, exitStatus, errOut)) {
                    finishWith(QStringLiteral("[Diagnostic Linux] 7 contrôles réussis"));
                } else if (exitStatus == QProcess::NormalExit && exitCode == 69) {
                    finishWith(QStringLiteral("[Diagnostic Linux] Vérification indisponible."));
                } else {
                    finishWith(QStringLiteral("[Diagnostic Linux] Échec de la vérification d'isolation."));
                }
            });

        timer_->start(30000);
        proc_->start(python, {QStringLiteral("-I"), QStringLiteral("-B"), QStringLiteral("tests/test_isolation.py")});
#endif
    }

private:
    QObject* owner_ = nullptr;
    bool active_ = false;
    DoneCallback onDone_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> timer_;

    static bool extractResource(const QString& resPath, const QString& rootDir, const QString& relPath) {
        QFile in(resPath);
        if (!in.exists() || !in.open(QIODevice::ReadOnly)) return false;
        const QByteArray data = in.readAll();
        if (data.isEmpty()) return false;
        const QString dstPath = QDir(rootDir).filePath(relPath);
        if (!QDir().mkpath(QFileInfo(dstPath).absolutePath())) return false;
        QFile out(dstPath);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        return out.write(data) == data.size() && out.flush();
    }

    static bool isStrictUnittestSuccess(int exitCode, QProcess::ExitStatus status, const QString& stderrText) {
        if (status != QProcess::NormalExit || exitCode != 0) return false;
        if (stderrText.contains(QStringLiteral("skipped"), Qt::CaseInsensitive)) return false;
        static const QRegularExpression re(QStringLiteral(R"((?:^|\n)Ran 1 test in [0-9]+(?:\.[0-9]+)?s\n\nOK$)"));
        return re.match(stderrText).hasMatch();
    }

    void cleanup(bool synchronous) {
        active_ = false;
        if (timer_) {
            timer_->stop();
            timer_->disconnect();
            if (synchronous) timer_.reset();
            else timer_.release()->deleteLater();
        }
        if (proc_) {
            proc_->disconnect();
            if (proc_->state() != QProcess::NotRunning) {
                if (synchronous) {
                    if (!proc_->waitForFinished(3000)) {
                        proc_->terminate();
                        if (!proc_->waitForFinished(1500)) {
                            proc_->kill();
                            proc_->waitForFinished(1500);
                        }
                    }
                } else {
                    proc_->kill();
                    proc_->waitForFinished(2000);
                }
            }
            if (synchronous) proc_.reset();
            else proc_.release()->deleteLater();
        }
        tempDir_.reset();
    }

    void finishWith(const QString& line) {
        cleanup(false);
        auto cb = std::move(onDone_);
        onDone_ = nullptr;
        if (cb) cb(line);
    }
};
