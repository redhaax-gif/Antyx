#pragma once

#include <QByteArray>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <memory>

inline QStringList offlineSandboxPrefix() {
    QStringList args{
        QStringLiteral("--unshare-user"),
        QStringLiteral("--unshare-ipc"),
        QStringLiteral("--unshare-pid"),
        QStringLiteral("--unshare-net"),
        QStringLiteral("--unshare-uts"),
        QStringLiteral("--unshare-cgroup-try"),
        QStringLiteral("--die-with-parent"),
        QStringLiteral("--new-session"),
        QStringLiteral("--clearenv"),
        QStringLiteral("--setenv"), QStringLiteral("LC_ALL"), QStringLiteral("C"),
        QStringLiteral("--ro-bind"), QStringLiteral("/usr"), QStringLiteral("/usr"),
    };

    for (const char* p : {"/bin", "/lib", "/lib64"}) {
        const QString path = QString::fromLatin1(p);
        const QFileInfo fi(path);
        if (fi.isSymLink()) {
            args << QStringLiteral("--symlink") << fi.symLinkTarget() << path;
        } else if (fi.isDir()) {
            args << QStringLiteral("--ro-bind") << path << path;
        }
    }
    if (QFileInfo::exists(QStringLiteral("/etc/ld.so.cache"))) {
        args << QStringLiteral("--ro-bind-try")
             << QStringLiteral("/etc/ld.so.cache")
             << QStringLiteral("/etc/ld.so.cache");
    }

    args << QStringLiteral("--proc") << QStringLiteral("/proc")
         << QStringLiteral("--dev") << QStringLiteral("/dev")
         << QStringLiteral("--tmpfs") << QStringLiteral("/tmp")
         << QStringLiteral("--chdir") << QStringLiteral("/tmp")
         << QStringLiteral("--");
    return args;
}

class OfflineBoxDialog : public QDialog {
public:
    explicit OfflineBoxDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setObjectName(QStringLiteral("offlineDialog"));
        setWindowTitle(QStringLiteral("Boîte hors ligne — Antyx"));
        setModal(false);
        resize(660, 480);
        setMinimumSize(480, 360);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(14, 12, 14, 12);
        root->setSpacing(10);

        auto* topRow = new QHBoxLayout();
        topRow->setSpacing(8);
        auto* toolLbl = new QLabel(QStringLiteral("Outil :"), this);
        toolCombo_ = new QComboBox(this);
        toolCombo_->setObjectName(QStringLiteral("offlineTool"));
        toolCombo_->addItem(QStringLiteral("Trier (sort)"), QStringLiteral("sort"));
        toolCombo_->addItem(QStringLiteral("Compter les mots (wc -w)"), QStringLiteral("wc"));
        toolCombo_->addItem(QStringLiteral("Dédupliquer (uniq)"), QStringLiteral("uniq"));

        runBtn_ = new QPushButton(QStringLiteral("Exécuter"), this);
        runBtn_->setObjectName(QStringLiteral("offlineRun"));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("offlineStop"));
        stopBtn_->setEnabled(false);

        topRow->addWidget(toolLbl);
        topRow->addWidget(toolCombo_, 1);
        topRow->addWidget(runBtn_);
        topRow->addWidget(stopBtn_);
        root->addLayout(topRow);

        auto* inLbl = new QLabel(QStringLiteral("Texte à traiter :"), this);
        inLbl->setStyleSheet(QStringLiteral("color: #9fb0b4;"));
        inputEdit_ = new QPlainTextEdit(this);
        inputEdit_->setObjectName(QStringLiteral("offlineInput"));
        inputEdit_->setPlaceholderText(QStringLiteral("Saisissez le texte à traiter hors ligne..."));
        root->addWidget(inLbl);
        root->addWidget(inputEdit_, 1);

        auto* outLbl = new QLabel(QStringLiteral("Résultat :"), this);
        outLbl->setStyleSheet(QStringLiteral("color: #9fb0b4;"));
        outputEdit_ = new QPlainTextEdit(this);
        outputEdit_->setObjectName(QStringLiteral("offlineOutput"));
        outputEdit_->setReadOnly(true);
        outputEdit_->setPlaceholderText(QStringLiteral("Résultat du traitement hors ligne..."));
        root->addWidget(outLbl);
        root->addWidget(outputEdit_, 1);

        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("offlineStatus"));
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setStyleSheet(QStringLiteral("color: #efb16b;"));
        root->addWidget(statusLabel_);

        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; }"
            "QComboBox, QPushButton { background: #162327; color: #ece6d8; border: 1px solid #2c4147; padding: 5px 10px; }"
            "QComboBox:focus, QPushButton:hover { border-color: #efb16b; }"
            "QPushButton:disabled { color: #6e7f83; border-color: #223338; }"
            "QPlainTextEdit { background: #10191c; color: #ece6d8; border: 1px solid #223338; font-family: monospace; font-size: 13px; }"));

#if defined(Q_OS_LINUX)
        setStatus("idle", QStringLiteral("Prêt — exécution prévue sans réseau."));
#else
        runBtn_->setEnabled(false);
        toolCombo_->setEnabled(false);
        setStatus("error", QStringLiteral("Indisponible : la boîte hors ligne requiert Linux."));
#endif

        connect(runBtn_, &QPushButton::clicked, this, [this] { startExecution(); });
        connect(stopBtn_, &QPushButton::clicked, this, [this] { stopExecution(true); });
    }

    ~OfflineBoxDialog() override { stopExecution(false, true); }

    void stopExecution(bool markStopped = false, bool synchronous = false) {
        const bool wasActive = active_;
        cleanup(synchronous);
        outputBuf_.clear();
        if (wasActive && markStopped) {
            setStatus("stopped", QStringLiteral("Arrêté par l'utilisateur."));
        }
        updateControls();
    }

    void resetSession() {
        stopExecution(false, true);
        inputEdit_->clear();
        outputEdit_->clear();
        outputBuf_.clear();
        pendingInput_.clear();
#if defined(Q_OS_LINUX)
        setStatus("idle", QStringLiteral("Prêt — exécution prévue sans réseau."));
#else
        setStatus("error", QStringLiteral("Indisponible : la boîte hors ligne requiert Linux."));
#endif
        updateControls();
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        resetSession();
        QDialog::closeEvent(e);
    }

    void reject() override {
        resetSession();
        QDialog::reject();
    }

private:
    static constexpr qint64 kMaxInputBytes = 256 * 1024;
    static constexpr qint64 kMaxOutputBytes = 256 * 1024;
    static constexpr int kTimeoutMs = 10000;

    QComboBox* toolCombo_ = nullptr;
    QPlainTextEdit* inputEdit_ = nullptr;
    QPlainTextEdit* outputEdit_ = nullptr;
    QPushButton* runBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    bool active_ = false;
    QByteArray pendingInput_;
    QByteArray outputBuf_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> timer_;

    void setStatus(const char* state, const QString& text) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(text);
    }

    void updateControls() {
#if defined(Q_OS_LINUX)
        runBtn_->setEnabled(!active_);
        toolCombo_->setEnabled(!active_);
        stopBtn_->setEnabled(active_);
#else
        runBtn_->setEnabled(false);
        toolCombo_->setEnabled(false);
        stopBtn_->setEnabled(false);
#endif
    }

    static bool resolveToolCommand(const QString& toolId, QString& binPath, QStringList& toolArgs) {
        toolArgs.clear();
        if (toolId == QStringLiteral("sort")) {
            binPath = QStringLiteral("/usr/bin/sort");
            return true;
        }
        if (toolId == QStringLiteral("wc")) {
            binPath = QStringLiteral("/usr/bin/wc");
            toolArgs << QStringLiteral("-w");
            return true;
        }
        if (toolId == QStringLiteral("uniq")) {
            binPath = QStringLiteral("/usr/bin/uniq");
            return true;
        }
        return false;
    }

    static QStringList buildBwrapArgs(const QString& toolBin, const QStringList& toolArgs) {
        QStringList args = offlineSandboxPrefix();
        args << toolBin;
        args.append(toolArgs);
        return args;
    }

    void startExecution() {
        if (active_) return;
        outputEdit_->clear();

#if !defined(Q_OS_LINUX)
        setStatus("error", QStringLiteral("Indisponible hors Linux."));
        return;
#else
        const QString bwrap = QStringLiteral("/usr/bin/bwrap");
        if (!QFileInfo(bwrap).isExecutable()) {
            setStatus("error", QStringLiteral("Indisponible : /usr/bin/bwrap introuvable."));
            return;
        }

        const QString toolId = toolCombo_->currentData().toString();
        QString toolBin;
        QStringList toolArgs;
        if (!resolveToolCommand(toolId, toolBin, toolArgs) || !QFileInfo(toolBin).isExecutable()) {
            setStatus("error", QStringLiteral("Indisponible : outil système non autorisé ou absent."));
            return;
        }

        pendingInput_ = inputEdit_->toPlainText().toUtf8();
        if (pendingInput_.size() > kMaxInputBytes) {
            pendingInput_.clear();
            setStatus("error", QStringLiteral("Erreur : entrée trop volumineuse (limite 256 Kio)."));
            return;
        }

        outputBuf_.clear();
        active_ = true;
        updateControls();
        setStatus("running", QStringLiteral("Exécution confinée en cours..."));

        proc_ = std::make_unique<QProcess>();
        proc_->setProcessEnvironment(QProcessEnvironment());
        proc_->setWorkingDirectory(QStringLiteral("/tmp"));

        timer_ = std::make_unique<QTimer>();
        timer_->setSingleShot(true);
        connect(timer_.get(), &QTimer::timeout, this, [this] {
            if (!active_) return;
            finishError(QStringLiteral("Erreur : délai dépassé (10 s)."));
        });

        connect(proc_.get(), &QProcess::started, this, [this] {
            if (!active_ || !proc_) return;
            if (!pendingInput_.isEmpty()) {
                proc_->write(pendingInput_);
            }
            pendingInput_.clear();
            proc_->closeWriteChannel();
        });

        connect(proc_.get(), &QProcess::readyReadStandardOutput, this, [this] {
            if (!active_ || !proc_) return;
            const QByteArray chunk = proc_->readAllStandardOutput();
            if (outputBuf_.size() + chunk.size() > kMaxOutputBytes) {
                finishError(QStringLiteral("Erreur : sortie trop volumineuse (limite 256 Kio)."));
                return;
            }
            outputBuf_.append(chunk);
        });

        connect(proc_.get(), &QProcess::readyReadStandardError, this, [this] {
            if (proc_) proc_->readAllStandardError();
        });

        connect(proc_.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
            if (!active_) return;
            if (err == QProcess::FailedToStart) {
                finishError(QStringLiteral("Erreur : impossible de démarrer le confinement bwrap."));
            }
        });

        connect(proc_.get(), &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!active_) return;
            if (proc_) {
                const QByteArray tail = proc_->readAllStandardOutput();
                if (outputBuf_.size() + tail.size() > kMaxOutputBytes) {
                    finishError(QStringLiteral("Erreur : sortie trop volumineuse (limite 256 Kio)."));
                    return;
                }
                outputBuf_.append(tail);
            }
            cleanup(false);
            if (exitStatus == QProcess::NormalExit && exitCode == 0) {
                outputEdit_->setPlainText(QString::fromUtf8(outputBuf_));
                setStatus("success", QStringLiteral("Terminé (succès)."));
            } else {
                outputEdit_->clear();
                setStatus("error", QStringLiteral("Erreur d'exécution confinée (code %1).").arg(exitCode));
            }
            outputBuf_.clear();
            updateControls();
        });

        timer_->start(kTimeoutMs);
        proc_->start(bwrap, buildBwrapArgs(toolBin, toolArgs));
#endif
    }

    void finishError(const QString& message) {
        cleanup(false);
        outputBuf_.clear();
        outputEdit_->clear();
        setStatus("error", message);
        updateControls();
    }

    void cleanup(bool synchronous) {
        active_ = false;
        pendingInput_.clear();
        if (timer_) {
            timer_->stop();
            timer_->disconnect();
            if (synchronous) timer_.reset();
            else timer_.release()->deleteLater();
        }
        if (proc_) {
            proc_->disconnect();
            if (proc_->state() != QProcess::NotRunning) {
                proc_->kill();
                proc_->waitForFinished(2000);
            }
            if (synchronous) proc_.reset();
            else proc_.release()->deleteLater();
        }
    }
};
