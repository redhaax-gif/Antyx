#pragma once

#include <QByteArray>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>
#include <memory>

#if defined(Q_OS_LINUX)
#include <pwd.h>
#include <unistd.h>
#endif

class AppLauncherDialog : public QDialog {
public:
    using StateCallback = std::function<void(const QString& appKey, const QString& state)>;
    static constexpr const char* kCustomAppKey = "__custom__";

    explicit AppLauncherDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setObjectName(QStringLiteral("appDialog"));
        setWindowTitle(QStringLiteral("Lancer en boîte — Antyx"));
        setModal(false);
        resize(520, 260);
        setMinimumSize(460, 230);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(18, 16, 18, 16);
        root->setSpacing(10);

        auto* header = new QLabel(QStringLiteral("Application graphique isolée"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);

        auto* badge = new QLabel(
            QStringLiteral("Écran privé  •  Réseau coupé  •  Session temporaire  •  Dossier personnel bloqué"), this);
        badge->setTextFormat(Qt::PlainText);
        badge->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(badge);

        auto* notice = new QLabel(
            QStringLiteral("Aucun réseau externe ni paramètre libre. Les fichiers de cette session temporaire disparaissent à la fermeture."),
            this);
        notice->setTextFormat(Qt::PlainText);
        notice->setWordWrap(true);
        notice->setStyleSheet(QStringLiteral("color: #c8c2b4; font-size: 12px;"));
        root->addWidget(notice);

        auto* choiceRow = new QHBoxLayout();
        choiceRow->setSpacing(8);
        auto* lbl = new QLabel(QStringLiteral("Application :"), this);
        appChoice_ = new QComboBox(this);
        appChoice_->setObjectName(QStringLiteral("appChoice"));
        populateApps();
        browseBtn_ = new QPushButton(QStringLiteral("Parcourir…"), this);
        browseBtn_->setObjectName(QStringLiteral("appBrowse"));
        browseBtn_->setToolTip(QStringLiteral(
            "Choisir un exécutable ELF Linux (/usr, /opt ou dossier personnel) sans aperçu ni exécution sur l'hôte."));
        choiceRow->addWidget(lbl);
        choiceRow->addWidget(appChoice_, 1);
        choiceRow->addWidget(browseBtn_);
        root->addLayout(choiceRow);

        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(10);
        startBtn_ = new QPushButton(QStringLiteral("Démarrer"), this);
        startBtn_->setObjectName(QStringLiteral("appStart"));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("appStop"));
        stopBtn_->setEnabled(false);
        btnRow->addWidget(startBtn_);
        btnRow->addWidget(stopBtn_);
        btnRow->addStretch();
        root->addLayout(btnRow);

        auto* divider = new QFrame(this);
        divider->setFrameShape(QFrame::HLine);
        divider->setStyleSheet(QStringLiteral("color: #223338;"));
        root->addWidget(divider);

        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("appStatus"));
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setWordWrap(true);
        statusLabel_->setStyleSheet(QStringLiteral("color: #efb16b;"));
        root->addWidget(statusLabel_);
        root->addStretch();

        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 14px; }"
            "QComboBox, QPushButton { background: #162327; color: #ece6d8; border: 1px solid #2c4147; padding: 6px 12px; }"
            "QComboBox:focus, QPushButton:hover { border-color: #efb16b; }"
            "QPushButton:disabled, QComboBox:disabled { color: #6e7f83; border-color: #223338; }"));

        resetIdleState();

        connect(browseBtn_, &QPushButton::clicked, this, [this] { browseCustomBinary(); });
        connect(startBtn_, &QPushButton::clicked, this, [this] { startApp(); });
        connect(stopBtn_, &QPushButton::clicked, this, [this] { requestStop(); });
    }

    ~AppLauncherDialog() override { stopAndCleanupSync(); }

    void setStateObserver(StateCallback cb) {
        stateObserver_ = std::move(cb);
        notifyState();
    }

    QString currentAppKey() const { return activeAppKey_; }
    QString currentState() const {
        return statusLabel_ ? statusLabel_->property("state").toString() : QStringLiteral("idle");
    }

    void preselectApp(const QString& appId) {
        if (active_ || appId.isEmpty() || !appChoice_) return;
        const int idx = appChoice_->findData(appId);
        if (idx >= 0) appChoice_->setCurrentIndex(idx);
    }

    static bool validateCustomElfPath(const QString& rawPath, QString& canonicalOut) {
        canonicalOut.clear();
#if !defined(Q_OS_LINUX)
        Q_UNUSED(rawPath);
        return false;
#else
        if (rawPath.isEmpty()) return false;
        const QString canon = QFileInfo(rawPath).canonicalFilePath();
        if (canon.isEmpty() || !canon.startsWith(QLatin1Char('/'))) return false;
        const QFileInfo cfi(canon);
        if (!cfi.exists() || !cfi.isFile() || !cfi.isExecutable()) return false;

        const QString homeCanon = realHomeCanonical();
        const bool underUsr = canon.startsWith(QStringLiteral("/usr/"));
        const bool underOpt = canon.startsWith(QStringLiteral("/opt/"));
        const bool underHome = !homeCanon.isEmpty() && homeCanon != QStringLiteral("/")
            && canon.startsWith(homeCanon + QLatin1Char('/'));
        if (!(underUsr || underOpt || underHome)) return false;

        QFile f(canon);
        if (!f.open(QIODevice::ReadOnly)) return false;
        const QByteArray magic = f.read(4);
        if (magic.size() != 4 || magic[0] != '\x7f' || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') {
            return false;
        }
        canonicalOut = canon;
        return true;
#endif
    }

    bool selectCustomBinary(const QString& rawPath) {
        if (active_) return false;
        QString canon;
        if (!validateCustomElfPath(rawPath, canon)) {
            setStatus("error", QStringLiteral(
                "Exécutable refusé : fichier ELF exécutable requis sous /usr, /opt ou dossier personnel."));
            updateControls();
            return false;
        }
        const QString label = QStringLiteral("Exécutable choisi : %1").arg(QFileInfo(canon).fileName());
        int customIdx = -1;
        for (int i = 0; i < appChoice_->count(); ++i) {
            if (appChoice_->itemData(i, Qt::UserRole + 1).toBool()) {
                customIdx = i;
                break;
            }
        }
        if (customIdx >= 0) {
            appChoice_->setItemText(customIdx, label);
            appChoice_->setItemData(customIdx, canon, Qt::UserRole);
        } else {
            customIdx = appChoice_->count();
            appChoice_->addItem(label, canon);
            appChoice_->setItemData(customIdx, true, Qt::UserRole + 1);
        }
        appChoice_->setCurrentIndex(customIdx);
        setStatus("idle", QStringLiteral("Prêt — exécutable sélectionné (réseau coupé, session temporaire)."));
        updateControls();
        return true;
    }

    void stopAndCleanupSync() {
        cleanup(true);
        resetIdleState();
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        stopAndCleanupSync();
        QDialog::closeEvent(e);
    }

    void reject() override {
        stopAndCleanupSync();
        QDialog::reject();
    }

private:
    static constexpr int kStartTimeoutMs = 20000;
    static constexpr int kStopGraceMs = 4000;
    static constexpr int kMaxStdoutBuf = 8192;

    QComboBox* appChoice_ = nullptr;
    QPushButton* browseBtn_ = nullptr;
    QPushButton* startBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    bool active_ = false;
    bool stopping_ = false;
    bool ready_ = false;
    QString activeAppKey_;
    StateCallback stateObserver_;
    QByteArray stdoutBuf_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> startTimer_;
    std::unique_ptr<QTimer> killTimer_;

    static QString realHomeCanonical() {
#if defined(Q_OS_LINUX)
        if (const passwd* pw = ::getpwuid(::getuid()); pw && pw->pw_dir && pw->pw_dir[0] != '\0') {
            return QFileInfo(QString::fromLocal8Bit(pw->pw_dir)).canonicalFilePath();
        }
#endif
        return QFileInfo(QDir::homePath()).canonicalFilePath();
    }

    void populateApps() {
#if defined(Q_OS_LINUX)
        struct AppEntry {
            const char* id;
            const char* label;
        };
        static constexpr AppEntry kApps[] = {
            {"xclock", "Horloge (xclock)"},
            {"xcalc", "Calculatrice (xcalc)"},
            {"xeyes", "Yeux suiveurs (xeyes)"},
            {"xedit", "Éditeur simple (xedit)"},
        };
        for (const auto& entry : kApps) {
            const QString id = QString::fromLatin1(entry.id);
            if (QFileInfo(QStringLiteral("/usr/bin/") + id).isExecutable()) {
                appChoice_->addItem(QString::fromUtf8(entry.label), id);
            }
        }
#endif
    }

    static bool isSupportedAppId(const QString& id) {
        return id == QStringLiteral("xclock") || id == QStringLiteral("xcalc") ||
               id == QStringLiteral("xeyes") || id == QStringLiteral("xedit");
    }

    void notifyState() {
        if (stateObserver_ && statusLabel_) {
            stateObserver_(activeAppKey_, statusLabel_->property("state").toString());
        }
    }

    void setStatus(const char* state, const QString& text) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(text);
        notifyState();
    }

    void updateControls() {
#if defined(Q_OS_LINUX)
        const bool hasChoice = appChoice_->count() > 0;
        appChoice_->setEnabled(hasChoice && !active_);
        browseBtn_->setEnabled(!active_);
        startBtn_->setEnabled(hasChoice && !active_);
        stopBtn_->setEnabled(active_ && !stopping_);
#else
        appChoice_->setEnabled(false);
        browseBtn_->setEnabled(false);
        startBtn_->setEnabled(false);
        stopBtn_->setEnabled(false);
#endif
    }

    void resetIdleState() {
#if defined(Q_OS_LINUX)
        if (appChoice_->count() > 0) {
            setStatus("idle", QStringLiteral("Prêt — réseau coupé, session temporaire."));
        } else {
            setStatus("error", QStringLiteral(
                "Aucune application par défaut détectée dans /usr/bin. Utilisez Parcourir… pour choisir un exécutable ELF."));
        }
#else
        setStatus("error", QStringLiteral("Indisponible : le lancement graphique en boîte requiert Linux."));
#endif
        updateControls();
    }

    void browseCustomBinary() {
        if (active_) return;
#if defined(Q_OS_LINUX)
        // Boîte Qt non native en mode liste uniquement : aucun aperçu externe ni exécution hôte.
        QFileDialog dlg(this, QStringLiteral("Choisir un exécutable ELF Linux"), QStringLiteral("/usr/bin"));
        dlg.setOption(QFileDialog::DontUseNativeDialog, true);
        dlg.setOption(QFileDialog::ReadOnly, true);
        dlg.setFileMode(QFileDialog::ExistingFile);
        dlg.setViewMode(QFileDialog::List);
        dlg.setFilter(QDir::Files | QDir::Executable | QDir::AllDirs | QDir::NoDotAndDotDot);
        if (dlg.exec() == QDialog::Accepted) {
            const QStringList files = dlg.selectedFiles();
            if (!files.isEmpty()) {
                selectCustomBinary(files.first());
            }
        }
#endif
    }

    static bool extractLauncher(const QString& rootDir, QString& outPath) {
        QFile in(QStringLiteral(":/launcher.py"));
        if (!in.exists() || !in.open(QIODevice::ReadOnly)) return false;
        const QByteArray data = in.readAll();
        if (data.isEmpty()) return false;
        outPath = QDir(rootDir).filePath(QStringLiteral("launcher.py"));
        QFile out(outPath);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        return out.write(data) == data.size() && out.flush();
    }

    void processStdoutChunk(const QByteArray& chunk) {
        if (ready_ || chunk.isEmpty()) return;
        if (stdoutBuf_.size() < kMaxStdoutBuf) {
            stdoutBuf_.append(chunk.left(kMaxStdoutBuf - stdoutBuf_.size()));
        }
        int nl = -1;
        while ((nl = stdoutBuf_.indexOf('\n')) >= 0) {
            QByteArray line = stdoutBuf_.left(nl);
            stdoutBuf_.remove(0, nl + 1);
            if (!line.isEmpty() && line.endsWith('\r')) {
                line.chop(1);
            }
            if (line == "READY") {
                ready_ = true;
                if (startTimer_) startTimer_->stop();
                if (!stopping_) {
                    setStatus("running", QStringLiteral("Application active dans l'écran privé (réseau coupé, session temporaire)."));
                }
                break;
            }
        }
    }

    void startApp() {
        if (active_) return;
#if !defined(Q_OS_LINUX)
        setStatus("error", QStringLiteral("Indisponible hors Linux."));
        updateControls();
        return;
#else
        const QString selected = appChoice_->currentData().toString();
        QString launchArg;
        QString appKey;
        if (isSupportedAppId(selected)) {
            if (!QFileInfo(QStringLiteral("/usr/bin/") + selected).isExecutable()) {
                setStatus("error", QStringLiteral("Application absente dans /usr/bin."));
                updateControls();
                return;
            }
            launchArg = selected;
            appKey = selected;
        } else {
            QString canon;
            if (!validateCustomElfPath(selected, canon)) {
                setStatus("error", QStringLiteral(
                    "Exécutable refusé : fichier ELF exécutable requis sous /usr, /opt ou dossier personnel."));
                updateControls();
                return;
            }
            launchArg = canon;
            appKey = QString::fromLatin1(kCustomAppKey);
        }

        const QString python = QStringLiteral("/usr/bin/python3");
        if (!QFileInfo(python).isExecutable()) {
            setStatus("error", QStringLiteral("Moteur de lancement indisponible."));
            updateControls();
            return;
        }
        auto tmp = std::make_unique<QTemporaryDir>();
        QString scriptPath;
        if (!tmp->isValid() || !extractLauncher(tmp->path(), scriptPath)) {
            setStatus("error", QStringLiteral("Moteur de lancement indisponible."));
            updateControls();
            return;
        }

        active_ = true;
        stopping_ = false;
        ready_ = false;
        activeAppKey_ = appKey;
        stdoutBuf_.clear();
        tempDir_ = std::move(tmp);
        proc_ = std::make_unique<QProcess>();
        proc_->setWorkingDirectory(tempDir_->path());
        proc_->setProcessEnvironment(QProcessEnvironment::systemEnvironment());
        proc_->setStandardInputFile(QProcess::nullDevice());

        startTimer_ = std::make_unique<QTimer>();
        startTimer_->setSingleShot(true);
        connect(startTimer_.get(), &QTimer::timeout, this, [this] {
            if (!active_ || ready_) return;
            cleanup(false);
            setStatus("error", QStringLiteral("Échec du démarrage dans la boîte (délai dépassé)."));
            updateControls();
        });

        connect(proc_.get(), &QProcess::readyReadStandardOutput, this, [this] {
            if (!active_ || !proc_) return;
            processStdoutChunk(proc_->readAllStandardOutput());
        });

        connect(proc_.get(), &QProcess::readyReadStandardError, this, [this] {
            if (proc_) proc_->readAllStandardError();
        });

        connect(proc_.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
            if (!active_) return;
            if (err == QProcess::FailedToStart) {
                cleanup(false);
                setStatus("error", QStringLiteral("Impossible de démarrer le moteur graphique."));
                updateControls();
            }
        });

        connect(proc_.get(), &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!active_) return;
            if (proc_) {
                processStdoutChunk(proc_->readAllStandardOutput());
            }
            const bool userStopped = stopping_;
            cleanup(false);
            if (userStopped) {
                setStatus("stopped", QStringLiteral("Application arrêtée (session temporaire effacée)."));
            } else if (exitStatus == QProcess::NormalExit && exitCode == 0) {
                setStatus("stopped", QStringLiteral("Application fermée normalement (session temporaire effacée)."));
            } else {
                setStatus("error", QStringLiteral("Lancement refusé ou interrompu."));
            }
            updateControls();
        });

        setStatus("starting", QStringLiteral("Démarrage dans l'écran privé (réseau coupé, session temporaire)..."));
        updateControls();
        startTimer_->start(kStartTimeoutMs);
        proc_->start(python, {QStringLiteral("-I"), QStringLiteral("-B"), scriptPath, launchArg});
#endif
    }

    void requestStop() {
        if (!active_ || !proc_ || stopping_) return;
        stopping_ = true;
        if (startTimer_) startTimer_->stop();
        updateControls();
        proc_->terminate();
        killTimer_ = std::make_unique<QTimer>();
        killTimer_->setSingleShot(true);
        connect(killTimer_.get(), &QTimer::timeout, this, [this] {
            if (active_ && proc_ && proc_->state() != QProcess::NotRunning) {
                proc_->kill();
            }
        });
        killTimer_->start(kStopGraceMs);
    }

    void cleanup(bool synchronous) {
        active_ = false;
        stopping_ = false;
        ready_ = false;
        activeAppKey_.clear();
        stdoutBuf_.clear();
        for (auto* tptr : {&startTimer_, &killTimer_}) {
            if (*tptr) {
                (*tptr)->stop();
                (*tptr)->disconnect();
                if (synchronous) tptr->reset();
                else tptr->release()->deleteLater();
            }
        }
        if (proc_) {
            proc_->disconnect();
            if (proc_->state() != QProcess::NotRunning) {
                proc_->terminate();
                if (!proc_->waitForFinished(kStopGraceMs)) {
                    proc_->kill();
                    proc_->waitForFinished(2000);
                }
            }
            if (synchronous) proc_.reset();
            else proc_.release()->deleteLater();
        }
        tempDir_.reset();
    }
};
