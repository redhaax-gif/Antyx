#pragma once
#include <optional>

#include <QByteArray>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMessageBox>
#include <QProcess>
#include <QProcessEnvironment>
#include <QProgressBar>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <functional>
#include <memory>

class PrivacyCheckDialog : public QDialog {
public:
    struct LocalCheck {
        QString name;
        bool passed = false;
        QString advice;
    };

    using SessionActiveFn = std::function<bool()>;
    using RouteFn = std::function<std::optional<QString>()>;
    using OpenAuditFn = std::function<void()>;

    explicit PrivacyCheckDialog(QWidget* parent = nullptr,
                                SessionActiveFn isSessionActive = {},
                                OpenAuditFn openAudit = {}, RouteFn route = {})
        : QDialog(parent), isSessionActive_(std::move(isSessionActive)), openAudit_(std::move(openAudit)), route_(std::move(route)) {
        setObjectName(QStringLiteral("privacyDialog"));
        setWindowTitle(QStringLiteral("Confidentialité Firefox — Antyx"));
        setModal(false);
        resize(760, 630);
        setMinimumSize(540, 440);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);

        auto* header = new QLabel(QStringLiteral("Contrôle de confidentialité Firefox"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);

        auto* disclaimer = new QLabel(
            QStringLiteral("Chaque contrôle local vaut un point. Ce score ne mesure pas votre anonymat sur Internet."),
            this);
        disclaimer->setWordWrap(true);
        disclaimer->setTextFormat(Qt::PlainText);
        disclaimer->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(disclaimer);

        // Bandeau de score & progression
        auto* scoreCard = new QFrame(this);
        scoreCard->setObjectName(QStringLiteral("privacyScoreCard"));
        auto* scoreCol = new QVBoxLayout(scoreCard);
        scoreCol->setContentsMargins(12, 10, 12, 10);
        scoreCol->setSpacing(6);

        scoreLabel_ = new QLabel(QStringLiteral("Prêt — aucun résultat encore calculé."), scoreCard);
        scoreLabel_->setObjectName(QStringLiteral("privacyScore"));
        scoreLabel_->setTextFormat(Qt::PlainText);
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        scoreCol->addWidget(scoreLabel_);

        progressBar_ = new QProgressBar(scoreCard);
        progressBar_->setObjectName(QStringLiteral("privacyProgress"));
        progressBar_->setFixedHeight(14);
        progressBar_->setTextVisible(false);
        progressBar_->setRange(0, 100);
        progressBar_->setValue(0);
        progressBar_->setVisible(false);
        scoreCol->addWidget(progressBar_);

        root->addWidget(scoreCard);

        // Tableau des résultats
        resultsTree_ = new QTreeWidget(this);
        resultsTree_->setObjectName(QStringLiteral("privacyResults"));
        resultsTree_->setColumnCount(3);
        resultsTree_->setHeaderLabels({
            QStringLiteral("Contrôle / Page"),
            QStringLiteral("Résultat"),
            QStringLiteral("Conseil / Détail")
        });
        resultsTree_->setRootIsDecorated(false);
        resultsTree_->setUniformRowHeights(false);
        resultsTree_->setWordWrap(true);
        resultsTree_->header()->setStretchLastSection(true);
        resultsTree_->header()->setSectionResizeMode(0, QHeaderView::Interactive);
        resultsTree_->header()->setSectionResizeMode(1, QHeaderView::Interactive);
        resultsTree_->setColumnWidth(0, 254);
        resultsTree_->setColumnWidth(1, 132);
        root->addWidget(resultsTree_, 1);

        // Barre d'actions
        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(8);
        localBtn_ = new QPushButton(QStringLiteral("Relancer le scan local"), this);
        localBtn_->setObjectName(QStringLiteral("privacyLocalBtn"));
        onlineBtn_ = new QPushButton(QStringLiteral("Vérifier sur BrowserLeaks"), this);
        onlineBtn_->setObjectName(QStringLiteral("privacyOnlineBtn"));
        auditBtn_ = new QPushButton(QStringLiteral("Centre d’audit"), this);
        auditBtn_->setObjectName(QStringLiteral("privacyAuditBtn"));
        auditBtn_->setVisible(static_cast<bool>(openAudit_));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("privacyStopBtn"));
        stopBtn_->setEnabled(false);
        closeBtn_ = new QPushButton(QStringLiteral("Fermer"), this);
        closeBtn_->setObjectName(QStringLiteral("privacyCloseBtn"));
        btnRow->addWidget(localBtn_);
        btnRow->addWidget(onlineBtn_);
        btnRow->addWidget(auditBtn_);
        btnRow->addWidget(stopBtn_);
        btnRow->addStretch();
        btnRow->addWidget(closeBtn_);
        root->addLayout(btnRow);

        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("privacyStatus"));
        statusLabel_->setWordWrap(true);
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(statusLabel_);

        applyStyle();
        setState("idle", QStringLiteral("Prêt."));

        connect(localBtn_, &QPushButton::clicked, this, [this] { startLocalScan(); });
        connect(onlineBtn_, &QPushButton::clicked, this, [this] { requestBrowserLeaksScan(); });
        connect(auditBtn_, &QPushButton::clicked, this, [this] {
            if (openAudit_) openAudit_();
        });
        connect(stopBtn_, &QPushButton::clicked, this, [this] { requestStop(); });
        connect(closeBtn_, &QPushButton::clicked, this, &QDialog::close);
    }

    ~PrivacyCheckDialog() override { stopSync(); }

    QString currentState() const {
        return statusLabel_ ? statusLabel_->property("state").toString() : QStringLiteral("idle");
    }

    static bool parseLocalJson(const QByteArray& raw, QList<LocalCheck>& outChecks) {
        outChecks.clear();
        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(raw.trimmed(), &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        const QJsonValue checksVal = doc.object().value(QStringLiteral("checks"));
        if (!checksVal.isArray()) return false;
        const QJsonArray arr = checksVal.toArray();
        if (arr.isEmpty()) return false;
        for (const QJsonValue& item : arr) {
            if (!item.isObject()) return false;
            const QJsonObject obj = item.toObject();
            const QJsonValue nameV = obj.value(QStringLiteral("name"));
            const QJsonValue passV = obj.value(QStringLiteral("passed"));
            const QJsonValue advV = obj.value(QStringLiteral("advice"));
            if (!nameV.isString() || !passV.isBool() || !advV.isString()) return false;
            const QString name = nameV.toString().trimmed();
            const QString advice = advV.toString().trimmed();
            if (name.isEmpty()) return false;
            outChecks.append(LocalCheck{name, passV.toBool(), advice});
        }
        return !outChecks.isEmpty();
    }

    static QString verdictLabel(const QString& code) {
        if (code == QStringLiteral("unknown")) return QStringLiteral("non concluant");
        if (code == QStringLiteral("visible")) return QStringLiteral("IP visible");
        if (code == QStringLiteral("disabled")) return QStringLiteral("désactivé");
        if (code == QStringLiteral("geo-off")) return QStringLiteral("géolocalisation désactivée");
        if (code == QStringLiteral("denied")) return QStringLiteral("refusé");
        if (code == QStringLiteral("gpc")) return QStringLiteral("signal GPC actif");
        if (code == QStringLiteral("unused")) return QStringLiteral("protocole non utilisé");
        if (code == QStringLiteral("signature")) return QStringLiteral("empreinte mesurable");
        if (code == QStringLiteral("cores")) return QStringLiteral("cœurs déclarés");
        if (code == QStringLiteral("error")) return QStringLiteral("test incomplet");
        return {};
    }

    static QString browserLeaksPageLabel(const QString& slug) {
        static const QMap<QString, QString> kPages = {
            {QStringLiteral("ip"), QStringLiteral("Adresse IP")},
            {QStringLiteral("javascript"), QStringLiteral("JavaScript")},
            {QStringLiteral("webrtc"), QStringLiteral("WebRTC")},
            {QStringLiteral("canvas"), QStringLiteral("Canvas")},
            {QStringLiteral("webgl"), QStringLiteral("WebGL")},
            {QStringLiteral("fonts"), QStringLiteral("Polices")},
            {QStringLiteral("geo"), QStringLiteral("Géolocalisation")},
            {QStringLiteral("features"), QStringLiteral("Fonctions web")},
            {QStringLiteral("tls"), QStringLiteral("TLS")},
            {QStringLiteral("proxy"), QStringLiteral("Filtres de contenu")},
            {QStringLiteral("quic"), QStringLiteral("QUIC")},
            {QStringLiteral("tcp"), QStringLiteral("TCP/IP")},
            {QStringLiteral("http2"), QStringLiteral("HTTP/2")},
            {QStringLiteral("chrome"), QStringLiteral("Extensions Chrome")},
            {QStringLiteral("webgpu"), QStringLiteral("WebGPU")},
            {QStringLiteral("client-hints"), QStringLiteral("Client Hints")},
            {QStringLiteral("dns"), QStringLiteral("Résolveurs DNS")},
            {QStringLiteral("css"), QStringLiteral("Requêtes CSS")},
            {QStringLiteral("rects"), QStringLiteral("Rectangles de texte")},
            {QStringLiteral("donottrack"), QStringLiteral("Signal GPC")},
            {QStringLiteral("flash"), QStringLiteral("Flash")},
            {QStringLiteral("silverlight"), QStringLiteral("Silverlight")},
            {QStringLiteral("java"), QStringLiteral("Java")},
            {QStringLiteral("resource-urls"), QStringLiteral("Ressources Firefox")},
        };
        return kPages.value(slug);
    }

    static constexpr int kBrowserLeaksPageCount = 24;

    void startLocalScan() {
        if (running_) return;
#if !defined(Q_OS_LINUX)
        setScoreError(QStringLiteral("Indisponible hors Linux."));
        setState("error", QStringLiteral("Le contrôle local Firefox requiert Linux."));
        return;
#else
        if (!extractScripts()) {
            setScoreError(QStringLiteral("Non concluant — scripts de contrôle indisponibles."));
            setState("error", QStringLiteral("Impossible d'extraire les scripts de contrôle."));
            return;
        }
        const QString python = QStringLiteral("/usr/bin/python3");
        if (!QFileInfo(python).isExecutable()) {
            tempDir_.reset();
            setScoreError(QStringLiteral("Non concluant — Python 3 introuvable."));
            setState("error", QStringLiteral("/usr/bin/python3 indisponible."));
            return;
        }

        mode_ = Mode::Local;
        running_ = true;
        stopping_ = false;
        stdoutBuf_.clear();
        resultsTree_->clear();
        scoreLabel_->setText(QStringLiteral("Analyse locale hors ligne en cours…"));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        progressBar_->setRange(0, 0);
        progressBar_->setVisible(true);
        setState("running_local", QStringLiteral("Exécution de Firefox hors ligne dans un écran privé…"));
        updateControls();

        launchProcess(python, {
            QStringLiteral("-I"),
            QStringLiteral("-B"),
            QDir(tempDir_->path()).filePath(QStringLiteral("privacy_check.py"))
        }, cleanAntyxEnv(QString()), kLocalTimeoutMs);
#endif
    }

    void stopSync() {
        cleanup(true);
        if (mode_ == Mode::Online) {
            restoreModality();
        }
        mode_ = Mode::None;
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        stopSync();
        QDialog::closeEvent(e);
    }

    void reject() override {
        stopSync();
        QDialog::reject();
    }

private:
    enum class Mode { None, Local, Online };
    static constexpr int kLocalTimeoutMs = 45000;
    static constexpr int kOnlineTimeoutMs = 220000;
    static constexpr int kStopGraceMs = 3500;
    static constexpr int kMaxStdoutBuf = 65536;

    SessionActiveFn isSessionActive_;
    OpenAuditFn openAudit_;
    RouteFn route_;
    QLabel* scoreLabel_ = nullptr;
    QProgressBar* progressBar_ = nullptr;
    QTreeWidget* resultsTree_ = nullptr;
    QPushButton* localBtn_ = nullptr;
    QPushButton* onlineBtn_ = nullptr;
    QPushButton* auditBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* closeBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    Mode mode_ = Mode::None;
    bool running_ = false;
    bool stopping_ = false;
    int onlineReceived_ = 0;
    QMap<QString, QTreeWidgetItem*> onlineRows_;
    QByteArray stdoutBuf_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> timeoutTimer_;
    std::unique_ptr<QTimer> killTimer_;

    void applyStyle() {
        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QFrame#privacyScoreCard { background: #162327; border: 1px solid #223338; border-radius: 6px; }"
            "QTreeWidget { background: #10191c; color: #ece6d8; border: 1px solid #223338; border-radius: 4px; }"
            "QTreeWidget::item { padding: 4px 6px; border-bottom: 1px solid #1b2a2e; }"
            "QHeaderView::section { background: #162327; color: #c8c2b4; border: none; border-bottom: 1px solid #26383d; padding: 5px 8px; font-weight: 600; }"
            "QProgressBar { background: #10191c; border: 1px solid #223338; border-radius: 4px; }"
            "QProgressBar::chunk { background: #efb16b; border-radius: 3px; }"
            "QPushButton { background: #1a2a2f; color: #ece6d8; border: 1px solid #2c4147; border-radius: 4px; padding: 5px 12px; }"
            "QPushButton:hover { border-color: #efb16b; background: #20343a; }"
            "QPushButton:disabled { color: #6e7f83; border-color: #223338; background: #131e21; }"));
    }

    void setState(const char* state, const QString& text) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(text);
    }

    void setScoreError(const QString& text) {
        scoreLabel_->setText(text);
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #e07a6b;"));
    }

    void updateControls() {
#if defined(Q_OS_LINUX)
        localBtn_->setEnabled(!running_);
        onlineBtn_->setEnabled(!running_);
        if (auditBtn_) auditBtn_->setEnabled(!running_);
        stopBtn_->setEnabled(running_ && !stopping_);
#else
        localBtn_->setEnabled(false);
        onlineBtn_->setEnabled(false);
        if (auditBtn_) auditBtn_->setEnabled(false);
        stopBtn_->setEnabled(false);
#endif
    }

    static bool extractResourceFile(const QString& resPath, const QString& rootDir, const QString& name) {
        QFile in(resPath);
        if (!in.exists() || !in.open(QIODevice::ReadOnly)) return false;
        const QByteArray data = in.readAll();
        if (data.isEmpty()) return false;
        QFile out(QDir(rootDir).filePath(name));
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        return out.write(data) == data.size() && out.flush();
    }

    bool extractScripts() {
        auto tmp = std::make_unique<QTemporaryDir>();
        if (!tmp->isValid()) return false;
        static const char* kScripts[] = {
            "launcher.py", "gateway.py", "bridge.py", "privacy_check.py", "online_check.py"
        };
        for (const char* name : kScripts) {
            const QString fname = QString::fromLatin1(name);
            if (!extractResourceFile(QStringLiteral(":/") + fname, tmp->path(), fname)) {
                return false;
            }
        }
        tempDir_ = std::move(tmp);
        return true;
    }

    static QProcessEnvironment cleanAntyxEnv(const QString& socks5Proxy) {
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        const QStringList keys = env.keys();
        for (const QString& k : keys) {
            if (k.startsWith(QStringLiteral("ANTYX_"))) {
                env.remove(k);
            }
        }
        if (!socks5Proxy.isEmpty()) {
            env.insert(QStringLiteral("ANTYX_SOCKS5"), socks5Proxy);
        }
        return env;
    }

    void restoreModality() {
        if (windowModality() != Qt::NonModal) {
            setWindowModality(Qt::NonModal);
            if (isVisible()) {
                // Re-apply non-modal state cleanly without hiding user's results.
                show();
            }
        }
    }

    void requestBrowserLeaksScan() {
        if (running_) return;
#if !defined(Q_OS_LINUX)
        return;
#else
        if (isSessionActive_ && isSessionActive_()) {
            setState("error", QStringLiteral(
                "Test externe refusé : arrêtez d'abord la session Antyx en cours."));
            return;
        }

        const auto route = route_ ? route_() : std::nullopt;
        if (!route) {
            setState("error", QStringLiteral(
                "Test externe refusé. Vérifiez la sortie SOCKS5 dans Lancer. Aucun repli direct."));
            return;
        }
        const QString socks5Val = *route;
        const bool useSocks5 = !socks5Val.isEmpty();
        const int relayCount = useSocks5 ? 1 + socks5Val.count(',') : 0;
        const QString routeDesc = !useSocks5
            ? QStringLiteral("via la connexion directe de cet ordinateur")
            : relayCount == 1
              ? QStringLiteral("via le proxy SOCKS5 configuré, sans repli direct")
              : QStringLiteral("via %1 relais SOCKS5 de secours, sans repli direct. "
                               "Une bascule peut changer l’IP en cours de test").arg(relayCount);
        const QString confirmMsg = QStringLiteral(
            "Ce test optionnel ouvre 24 pages sur browserleaks.com et ses sous-domaines de test "
            "(durée ~2 min) %1.\n\n"
            "Votre adresse IP de sortie et les empreintes navigateur seront exposées à browserleaks.com. "
            "L'interface Antyx sera verrouillée pendant toute la durée du test.\n\n"
            "Continuer ?").arg(routeDesc);

        const auto reply = QMessageBox::question(
            this,
            QStringLiteral("Confirmer la vérification BrowserLeaks"),
            confirmMsg,
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (reply != QMessageBox::Yes) return;

        if (isSessionActive_ && isSessionActive_()) {
            setState("error", QStringLiteral(
                "Test externe refusé : une session Antyx a démarré entre-temps."));
            return;
        }
        if (!extractScripts()) {
            setScoreError(QStringLiteral("Non concluant — scripts indisponibles."));
            setState("error", QStringLiteral("Impossible d'extraire online_check.py."));
            return;
        }
        const QString python = QStringLiteral("/usr/bin/python3");
        if (!QFileInfo(python).isExecutable()) {
            tempDir_.reset();
            setScoreError(QStringLiteral("Non concluant — Python 3 introuvable."));
            setState("error", QStringLiteral("/usr/bin/python3 indisponible."));
            return;
        }

        // Bloquer toute interaction avec la fenêtre principale Antyx pendant le test externe.
        setWindowModality(Qt::ApplicationModal);

        mode_ = Mode::Online;
        running_ = true;
        stopping_ = false;
        onlineReceived_ = 0;
        onlineRows_.clear();
        stdoutBuf_.clear();
        resultsTree_->clear();
        scoreLabel_->setText(QStringLiteral("Vérification BrowserLeaks en cours (0/%1)…").arg(kBrowserLeaksPageCount));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        progressBar_->setRange(0, kBrowserLeaksPageCount);
        progressBar_->setValue(0);
        progressBar_->setVisible(true);
        setState("running_online", QStringLiteral("Consultation des 24 pages BrowserLeaks en cours…"));
        updateControls();

        launchProcess(python, {
            QStringLiteral("-I"),
            QStringLiteral("-B"),
            QDir(tempDir_->path()).filePath(QStringLiteral("online_check.py")),
            QStringLiteral("--browserleaks")
        }, cleanAntyxEnv(useSocks5 ? socks5Val : QString()), kOnlineTimeoutMs + relayCount * 3000);
#endif
    }

    void launchProcess(const QString& program, const QStringList& args,
                       const QProcessEnvironment& env, int timeoutMs) {
        proc_ = std::make_unique<QProcess>();
        proc_->setWorkingDirectory(tempDir_->path());
        proc_->setProcessEnvironment(env);
        proc_->setStandardInputFile(QProcess::nullDevice());

        timeoutTimer_ = std::make_unique<QTimer>();
        timeoutTimer_->setSingleShot(true);
        connect(timeoutTimer_.get(), &QTimer::timeout, this, [this] {
            if (!running_) return;
            const Mode prevMode = mode_;
            cleanup(false);
            if (prevMode == Mode::Online) restoreModality();
            mode_ = Mode::None;
            progressBar_->setVisible(false);
            setScoreError(QStringLiteral("Non concluant — délai dépassé."));
            setState("error", QStringLiteral("Le contrôle a dépassé le délai maximal."));
            updateControls();
        });

        connect(proc_.get(), &QProcess::readyReadStandardOutput, this, [this] {
            if (!running_ || !proc_) return;
            const QByteArray chunk = proc_->readAllStandardOutput();
            if (mode_ == Mode::Local) {
                if (stdoutBuf_.size() < kMaxStdoutBuf) {
                    stdoutBuf_.append(chunk.left(kMaxStdoutBuf - stdoutBuf_.size()));
                }
            } else if (mode_ == Mode::Online) {
                processOnlineStdout(chunk);
            }
        });

        connect(proc_.get(), &QProcess::readyReadStandardError, this, [this] {
            if (proc_) proc_->readAllStandardError();
        });

        connect(proc_.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
            if (!running_ || err != QProcess::FailedToStart) return;
            const Mode prevMode = mode_;
            cleanup(false);
            if (prevMode == Mode::Online) restoreModality();
            mode_ = Mode::None;
            progressBar_->setVisible(false);
            setScoreError(QStringLiteral("Non concluant — impossible de lancer le script."));
            setState("error", QStringLiteral("Échec de démarrage du processus de contrôle."));
            updateControls();
        });

        connect(proc_.get(), &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!running_) return;
            if (proc_) {
                const QByteArray rem = proc_->readAllStandardOutput();
                if (mode_ == Mode::Local && stdoutBuf_.size() < kMaxStdoutBuf) {
                    stdoutBuf_.append(rem.left(kMaxStdoutBuf - stdoutBuf_.size()));
                } else if (mode_ == Mode::Online) {
                    processOnlineStdout(rem);
                }
            }
            const Mode finishedMode = mode_;
            const bool userStopped = stopping_;
            const QByteArray captured = stdoutBuf_;
            cleanup(false);
            if (finishedMode == Mode::Online) restoreModality();
            mode_ = Mode::None;
            progressBar_->setVisible(false);

            if (userStopped) {
                setScoreError(QStringLiteral("Contrôle interrompu — résultat incomplet."));
                setState("stopped", QStringLiteral("Arrêté par l'utilisateur."));
            } else if (finishedMode == Mode::Local) {
                finalizeLocal(exitCode, exitStatus, captured);
            } else if (finishedMode == Mode::Online) {
                finalizeOnline(exitCode, exitStatus);
            }
            updateControls();
        });

        timeoutTimer_->start(timeoutMs);
        proc_->start(program, args);
    }

    QMap<QString, bool> previousChecks_;

    void finalizeLocal(int exitCode, QProcess::ExitStatus exitStatus, const QByteArray& raw) {
        QList<LocalCheck> checks;
        if (exitStatus != QProcess::NormalExit || exitCode != 0 || !parseLocalJson(raw, checks)) {
            setScoreError(QStringLiteral("Non concluant — aucun score calculé."));
            setState("error", QStringLiteral("Échec du contrôle local hors ligne (Firefox natif requis)."));
            return;
        }
        int passedCount = 0;
        resultsTree_->clear();
        QMap<QString, bool> current;
        int restored = 0, lost = 0;
        for (bool success : {false, true}) {
            for (const auto& c : checks) {
                if (success != c.passed) continue;
                current.insert(c.name, success);
                if (success) ++passedCount;
                const bool changed = previousChecks_.contains(c.name)
                    && previousChecks_.value(c.name) != success;
                if (changed) {
                    if (success) ++restored;
                    else ++lost;
                }
                const auto verdict = success
                    ? (changed ? QStringLiteral("Rétabli") : QStringLiteral("Vérifié"))
                    : (changed ? QStringLiteral("Perdu") : QStringLiteral("À vérifier"));
                auto* item = new QTreeWidgetItem(resultsTree_, {
                    c.name, verdict, success ? QStringLiteral("—") : c.advice
                });
                item->setToolTip(0, c.name);
                item->setToolTip(2, c.advice);
                if (!success) item->setSizeHint(2, QSize(0, 74));
                item->setForeground(1, QColor(success ? QStringLiteral("#78d66b") : QStringLiteral("#efb16b")));
            }
        }
        resultsTree_->scrollToTop();
        const bool compare = !previousChecks_.isEmpty();
        previousChecks_ = current;
        const int total = checks.size();
        const int pct = (total > 0) ? ((passedCount * 100 + total / 2) / total) : 0;
        scoreLabel_->setText(QStringLiteral("Protections Firefox : %1/%2 (%3/100)")
            .arg(passedCount).arg(total).arg(pct));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: %1;")
            .arg(passedCount == total ? QStringLiteral("#78d66b") : QStringLiteral("#efb16b")));
        setState("done", compare
            ? QStringLiteral("Depuis le dernier test  ·  Protections rétablies %1  ·  Protections perdues %2").arg(restored).arg(lost)
            : QStringLiteral("Test hors ligne terminé. Le prochain test comparera les protections tant qu’Antyx reste ouvert."));
    }

    void processOnlineStdout(const QByteArray& chunk) {
        if (chunk.isEmpty()) return;
        if (stdoutBuf_.size() < kMaxStdoutBuf) {
            stdoutBuf_.append(chunk.left(kMaxStdoutBuf - stdoutBuf_.size()));
        }
        int nl = -1;
        while ((nl = stdoutBuf_.indexOf('\n')) >= 0) {
            QByteArray line = stdoutBuf_.left(nl);
            stdoutBuf_.remove(0, nl + 1);
            if (line.endsWith('\r')) line.chop(1);
            if (!line.startsWith("CHECK ")) continue;
            const QList<QByteArray> parts = line.split(' ');
            if (parts.size() != 3) continue;
            const QString slug = QString::fromLatin1(parts[1]);
            const QString code = QString::fromLatin1(parts[2]);
            const QString pageName = browserLeaksPageLabel(slug);
            const QString verdict = verdictLabel(code);
            if (pageName.isEmpty() || verdict.isEmpty()) continue;

            if (!onlineRows_.contains(slug)) {
                auto* item = new QTreeWidgetItem(resultsTree_, {pageName, verdict, slug});
                const bool good = (code == QStringLiteral("disabled") || code == QStringLiteral("geo-off")
                    || code == QStringLiteral("denied") || code == QStringLiteral("gpc")
                    || code == QStringLiteral("unused"));
                const bool warn = (code == QStringLiteral("visible") || code == QStringLiteral("signature")
                    || code == QStringLiteral("cores") || code == QStringLiteral("error"));
                if (good) item->setForeground(1, QColor(QStringLiteral("#78d66b")));
                else if (warn) item->setForeground(1, QColor(QStringLiteral("#efb16b")));
                else item->setForeground(1, QColor(QStringLiteral("#9fb0b4")));
                onlineRows_.insert(slug, item);
                ++onlineReceived_;
                progressBar_->setValue(onlineReceived_);
                scoreLabel_->setText(QStringLiteral("Vérification BrowserLeaks : %1/%2 pages…")
                    .arg(onlineReceived_).arg(kBrowserLeaksPageCount));
            }
        }
    }

    void finalizeOnline(int exitCode, QProcess::ExitStatus exitStatus) {
        if (exitStatus == QProcess::NormalExit && exitCode == 0 && onlineReceived_ == kBrowserLeaksPageCount) {
            scoreLabel_->setText(QStringLiteral("Vérification BrowserLeaks terminée (%1/%2 pages).")
                .arg(onlineReceived_).arg(kBrowserLeaksPageCount));
            scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #78d66b;"));
            setState("done", QStringLiteral("Résultats BrowserLeaks affichés (aucune donnée sauvegardée)."));
        } else {
            setScoreError(QStringLiteral("Vérification BrowserLeaks incomplète (%1/%2 pages).")
                .arg(onlineReceived_).arg(kBrowserLeaksPageCount));
            setState("error", QStringLiteral("Test externe incomplet ou interrompu (aucun faux succès)."));
        }
    }

    void requestStop() {
        if (!running_ || !proc_ || stopping_) return;
        stopping_ = true;
        if (timeoutTimer_) timeoutTimer_->stop();
        updateControls();
        proc_->terminate();
        killTimer_ = std::make_unique<QTimer>();
        killTimer_->setSingleShot(true);
        connect(killTimer_.get(), &QTimer::timeout, this, [this] {
            if (running_ && proc_ && proc_->state() != QProcess::NotRunning) {
                proc_->kill();
            }
        });
        killTimer_->start(kStopGraceMs);
    }

    void cleanup(bool synchronous) {
        running_ = false;
        stopping_ = false;
        stdoutBuf_.clear();
        for (auto* tptr : {&timeoutTimer_, &killTimer_}) {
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
                    proc_->waitForFinished(1500);
                }
            }
            if (synchronous) proc_.reset();
            else proc_.release()->deleteLater();
        }
        tempDir_.reset();
    }
};
