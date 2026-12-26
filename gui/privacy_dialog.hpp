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
#include <QSet>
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

        auto* webRow = new QHBoxLayout();
        auto* webLabel = new QLabel(QStringLiteral("Test externe"), this);
        webRow->addWidget(webLabel);
        provider_ = new QComboBox(this);
        provider_->setObjectName("privacyProvider");
        provider_->addItem(QStringLiteral("BrowserLeaks  ·  24 pages"), "browserleaks");
        provider_->addItem(QStringLiteral("IPLeak  ·  ipleak.net"), "ipleak");
        provider_->addItem(QStringLiteral("BrowserScan  ·  www.browserscan.net"), "browserscan");
        provider_->addItem(QStringLiteral("Pixelscan  ·  pixelscan.net"), "pixelscan");
        provider_->addItem(QStringLiteral("Whoer  ·  whoer.net"), "whoer");
        webLabel->setBuddy(provider_);
        webRow->addWidget(provider_, 1);
        onlineBtn_ = new QPushButton(QStringLiteral("Vérifier en ligne…"), this);
        onlineBtn_->setObjectName(QStringLiteral("privacyOnlineBtn"));
        webRow->addWidget(onlineBtn_);
        root->addLayout(webRow);

        // Barre d'actions
        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(8);
        localBtn_ = new QPushButton(QStringLiteral("Relancer le scan local"), this);
        localBtn_->setObjectName(QStringLiteral("privacyLocalBtn"));
        auditBtn_ = new QPushButton(QStringLiteral("Centre d’audit"), this);
        auditBtn_->setObjectName(QStringLiteral("privacyAuditBtn"));
        auditBtn_->setVisible(static_cast<bool>(openAudit_));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("privacyStopBtn"));
        stopBtn_->setEnabled(false);
        closeBtn_ = new QPushButton(QStringLiteral("Fermer"), this);
        closeBtn_->setObjectName(QStringLiteral("privacyCloseBtn"));
        btnRow->addWidget(localBtn_);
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
        connect(onlineBtn_, &QPushButton::clicked, this, [this] { requestOnlineScan(); });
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
        QSet<QString> seen;
        for (const QJsonValue& item : arr) {
            if (!item.isObject()) return false;
            const QJsonObject obj = item.toObject();
            const QJsonValue nameV = obj.value(QStringLiteral("name"));
            const QJsonValue passV = obj.value(QStringLiteral("passed"));
            const QJsonValue advV = obj.value(QStringLiteral("advice"));
            if (!nameV.isString() || !passV.isBool() || !advV.isString()) return false;
            const QString name = nameV.toString().trimmed();
            const QString advice = advV.toString().trimmed();
            if (name.isEmpty() || seen.contains(name)) return false;
            seen.insert(name);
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
        if (code == "dimensions") return QStringLiteral("taille visible");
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
    static QStringList siteChecks(const QString& provider) {
        if (provider == "ipleak" || provider == "whoer") return {"ip", "webrtc", "dns", "screen"};
        if (provider == "browserscan") return {"ip", "webrtc", "canvas", "screen"};
        if (provider == "pixelscan") return {"ip", "canvas", "screen"};
        return {};
    }

    // Keep only fixed result codes and the current incomplete line. The launcher
    // also emits network events, which are not evidence about the web pages.
    struct OnlineResults {
        QString provider = "browserleaks";
        int denied = 0;
        int allowed = 0;
        int expected() const {
            return provider == "browserleaks" ? kBrowserLeaksPageCount : siteChecks(provider).size();
        }
        bool valid(const QString& slug, const QString& code) const {
            if (provider == "browserleaks") return !browserLeaksPageLabel(slug).isEmpty()
                && !verdictLabel(code).isEmpty() && code != "dimensions";
            if (!siteChecks(provider).contains(slug)) return false;
            if (code == "unknown" || code == "error") return true;
            if (slug == "screen") return code == "dimensions";
            if (slug == "canvas") return code == "signature";
            return code == "visible";
        }
        QByteArray partial;
        QMap<QString, QString> codes;
        int unknown = 0;
        int errors = 0;
        bool malformed = false;

        QStringList append(const QByteArray& chunk) {
            QStringList added;
            int pos = 0;
            while (!malformed && pos < chunk.size()) {
                const int end = chunk.indexOf('\n', pos);
                const int size = (end < 0 ? chunk.size() : end) - pos;
                if (size + partial.size() > 512) {
                    malformed = true;
                    break;
                }
                partial.append(chunk.constData() + pos, size);
                if (end < 0) break;
                pos = end + 1;
                QByteArray line;
                line.swap(partial);
                if (line.endsWith('\r')) line.chop(1);
                if (line.startsWith("EVENT DENY ")) ++denied;
                if (line.startsWith("EVENT ALLOW ")) ++allowed;
                if (line == "READY" || line.startsWith("EVENT ")) continue;
                const auto fields = line.split(' ');
                if (fields.size() != 3 || fields.at(0) != "CHECK") {
                    malformed = true;
                    break;
                }
                const auto slug = QString::fromLatin1(fields.at(1));
                const auto code = QString::fromLatin1(fields.at(2));
                if (!valid(slug, code) || codes.contains(slug)) {
                    malformed = true;
                    break;
                }
                codes.insert(slug, code);
                if (code == "unknown") ++unknown;
                if (code == "error") ++errors;
                added.append(slug);
            }
            return added;
        }

        int interpreted() const { return codes.size() - unknown - errors; }
        bool complete() const {
            return !malformed && partial.isEmpty() && expected() > 0 && codes.size() == expected();
        }
    };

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
        const bool interrupted = running_;
        cleanup(true);
        if (interrupted) {
            progressBar_->hide();
            setScoreError(QStringLiteral("Contrôle interrompu — résultat incomplet."));
            setState("stopped", QStringLiteral("Arrêté par l’utilisateur."));
            updateControls();
        }
        if (mode_ == Mode::Online) {
            applyModality(Qt::NonModal);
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
    QComboBox* provider_ = nullptr;
    QString siteName_;
    QPushButton* onlineBtn_ = nullptr;
    QPushButton* auditBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* closeBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    Mode mode_ = Mode::None;
    bool running_ = false;
    bool stopping_ = false;
    OnlineResults online_;
    QByteArray stdoutBuf_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> timeoutTimer_;
    std::unique_ptr<QTimer> killTimer_;

    void applyStyle() {
        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QFrame#privacyScoreCard { background: #162327; border: 1px solid #223338; border-radius: 6px; }"
            "QComboBox { background: #162327; color: #ece6d8; border: 1px solid #2c4147; padding: 5px 8px; border-radius: 4px; }"
            "QComboBox QAbstractItemView { background: #162327; color: #ece6d8; selection-background-color: #28444b; }"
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
        provider_->setEnabled(!running_);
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

    void applyModality(Qt::WindowModality modality) {
        if (windowModality() == modality) return;
        // Qt applies a modality change only on the next show.
        const bool visible = isVisible();
        if (visible) hide();
        setWindowModality(modality);
        if (visible) show();
    }

    void requestOnlineScan() {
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
        const auto provider = provider_->currentData().toString();
        const auto site = provider_->currentText().section(QStringLiteral("  ·  "), 0, 0);
        const auto scope = provider == "browserleaks"
            ? QStringLiteral("24 pages sur browserleaks.com et six sous-domaines de test (environ 2 min)")
            : provider == "pixelscan" ? QStringLiteral("https://pixelscan.net/fingerprint-check")
            : QStringLiteral("https://%1/").arg(provider_->currentText().section(QStringLiteral("  ·  "), 1, 1));
        const QString confirmMsg = QStringLiteral(
            "Firefox ouvrira %1 dans un profil temporaire, %2.\n\n"
            "%3 pourra mesurer votre empreinte et voir votre IP de sortie. "
            "Les domaines tiers resteront bloqués. Certains résultats peuvent manquer.\n\n"
            "Démarrer ce test unique ?").arg(scope, routeDesc, site);
        const auto reply = QMessageBox::question(
            this, QStringLiteral("Vérification externe · %1").arg(site),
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
        applyModality(Qt::ApplicationModal);

        mode_ = Mode::Online;
        running_ = true;
        stopping_ = false;
        online_ = {};
        online_.provider = provider;
        siteName_ = site;
        stdoutBuf_.clear();
        resultsTree_->clear();
        scoreLabel_->setText(QStringLiteral("%1 · Mesure en cours…").arg(site));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        progressBar_->setRange(0, online_.expected());
        progressBar_->setValue(0);
        progressBar_->setVisible(true);
        setState("running_online", QStringLiteral("Profil temporaire · %1").arg(routeDesc));
        updateControls();

        launchProcess(python, {
            QStringLiteral("-I"),
            QStringLiteral("-B"),
            QDir(tempDir_->path()).filePath(QStringLiteral("online_check.py")),
            QStringLiteral("--") + provider
        }, cleanAntyxEnv(useSocks5 ? socks5Val : QString()), (provider == "browserleaks" ? kOnlineTimeoutMs : 55000) + relayCount * 3000);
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
            if (prevMode == Mode::Online) applyModality(Qt::NonModal);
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
            if (prevMode == Mode::Online) applyModality(Qt::NonModal);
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
            if (finishedMode == Mode::Online) applyModality(Qt::NonModal);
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
        if (exitStatus != QProcess::NormalExit || exitCode != 0 || !parseLocalJson(raw, checks) || checks.size() != 10) {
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
        const auto added = online_.append(chunk);
        for (const auto& slug : added) {
            const auto code = online_.codes.value(slug);
            const auto surface = slug == "screen" ? QStringLiteral("Écran") : browserLeaksPageLabel(slug);
            QString advice = QStringLiteral("Signal lu sur la page du site.");
            if (code == "unknown") advice = QStringLiteral("Aucune valeur reconnue. Protection non vérifiée.");
            if (code == "error") advice = QStringLiteral("La mesure n’a pas abouti.");
            if (code == "visible") advice = slug == "ip" ? QStringLiteral("Une adresse de sortie est affichée.")
                : QStringLiteral("Adresse détectée. Origine non vérifiée.");
            if (code == "signature") advice = QStringLiteral("Signature lisible. Stabilité non vérifiée.");
            if (code == "dimensions") advice = QStringLiteral("Le site affiche des dimensions.");
            auto* item = new QTreeWidgetItem(resultsTree_, {surface, verdictLabel(code), advice});
            item->setToolTip(1, verdictLabel(code));
            item->setToolTip(2, advice);
            const bool good = code == "disabled" || code == "geo-off" || code == "denied"
                              || code == "gpc" || code == "unused";
            item->setForeground(1, QColor(good ? "#78d66b" : code == "unknown" ? "#9fb0b4" : "#efb16b"));
        }
        if (!added.isEmpty()) {
            progressBar_->setValue(online_.codes.size());
            scoreLabel_->setText(QStringLiteral("%1 · %2/%3 contrôles · %4 interprétables")
                .arg(siteName_).arg(online_.codes.size()).arg(online_.expected()).arg(online_.interpreted()));
        }
    }

    void finalizeOnline(int exitCode, QProcess::ExitStatus exitStatus) {
        if (exitStatus != QProcess::NormalExit || exitCode || !online_.complete() || !online_.allowed) {
            setScoreError(QStringLiteral("%1 · Vérification incomplète (%2/%3 contrôles).")
                .arg(siteName_).arg(online_.codes.size()).arg(online_.expected()));
            setState("error", QStringLiteral("Connexion absente, parcours incomplet ou résultats invalides."));
            return;
        }
        const bool partial = online_.errors || online_.unknown;
        scoreLabel_->setText(QStringLiteral("%1 · %2/%3 résultats interprétables")
            .arg(siteName_).arg(online_.interpreted()).arg(online_.expected()));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: %1;")
            .arg(partial ? "#efb16b" : "#ece6d8"));
        setState(partial ? "partial" : "done", QStringLiteral(
            "Non concluants %1  ·  Erreurs %2  ·  Connexions autorisées %3  ·  Tentatives bloquées %4\n"
            "Les ressources bloquées peuvent limiter les mesures. Aucun point ajouté au score local.")
            .arg(online_.unknown).arg(online_.errors).arg(online_.allowed).arg(online_.denied));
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
