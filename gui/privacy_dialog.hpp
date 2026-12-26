#pragma once
#include <optional>
#include "comparison.hpp"
#include <algorithm>

#include <QByteArray>
#include <QCloseEvent>
#include <QMenu>
#include <QAction>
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
                                OpenAuditFn openAudit = {}, RouteFn route = {}, OpenAuditFn isolation = {})
        : QDialog(parent), isSessionActive_(std::move(isSessionActive)), openAudit_(std::move(openAudit)), route_(std::move(route)) {
        setObjectName(QStringLiteral("privacyDialog"));
        setWindowTitle(QStringLiteral("Avant et après isolation — Antyx"));
        setModal(false);
        resize(800, 680);
        setMinimumSize(580, 465);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);

        auto* header = new QLabel(QStringLiteral("Ce que la protection change"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);

        disclaimer_ = new QLabel(
            QStringLiteral("Comparaison locale hors ligne. Votre profil personnel reste fermé."),
            this);
        disclaimer_->setWordWrap(true);
        disclaimer_->setTextFormat(Qt::PlainText);
        disclaimer_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(disclaimer_);

        // Bandeau de score & progression
        auto* scoreCard = new QFrame(this);
        scoreCard->setObjectName(QStringLiteral("privacyScoreCard"));
        auto* scoreCol = new QVBoxLayout(scoreCard);
        scoreCol->setContentsMargins(12, 10, 12, 10);
        scoreCol->setSpacing(6);

        scoreLabel_ = new QLabel(QStringLiteral("Prêt — aucun résultat encore calculé."), scoreCard);
        scoreLabel_->setWordWrap(true);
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

        detail_ = new QLabel(this);
        detail_->setObjectName("privacyDetail");
        detail_->setWordWrap(true);
        detail_->setTextFormat(Qt::PlainText);
        detail_->setStyleSheet("background: #162327; color: #c8d6d7; padding: 9px;");
        detail_->hide();
        root->addWidget(detail_);
        connect(resultsTree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) {
            const auto text = item ? item->data(0, Qt::UserRole).toString() : QString();
            detail_->setText(text);
            detail_->setVisible(!text.isEmpty());
        });

        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(8);
        localBtn_ = new QPushButton(QStringLiteral("Comparer à nouveau"), this);
        localBtn_->setObjectName("privacyLocalBtn");
        more_ = new QPushButton(QStringLiteral("Autres contrôles"), this);
        more_->setObjectName("privacyMore");
        auto* menu = new QMenu(more_);
        more_->setMenu(menu);
        if (openAudit_) {
            auto* action = menu->addAction(QStringLiteral("Audit approfondi et rapports"), this, [this] {
                openAudit_();
            });
            action->setObjectName("openAudit");
        }
        if (isolation) {
            menu->addAction(QStringLiteral("Diagnostic Linux dans le journal"), this, isolation)
                ->setObjectName("openIsolation");
        }
        auto* sites = menu->addMenu(QStringLiteral("Vérifier sur Internet"));
        sites->setObjectName("privacySites");
        auto addSite = [this,sites](const QString& name, const QString& id, const QString& target) {
            auto* action = sites->addAction(name + QStringLiteral("…"), this, [this, name, id, target] {
                requestOnlineScan(id, name, target);
            });
            action->setObjectName("site_" + id);
        };
        addSite("BrowserLeaks", "browserleaks", QStringLiteral("24 pages sur browserleaks.com et six sous-domaines de test (environ 2 min)"));
        addSite("IPLeak", "ipleak", "https://ipleak.net/");
        addSite("BrowserScan", "browserscan", "https://www.browserscan.net/");
        addSite("Pixelscan", "pixelscan", "https://pixelscan.net/fingerprint-check");
        addSite("Whoer", "whoer", "https://whoer.net/");
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("privacyStopBtn"));
        stopBtn_->hide();
        closeBtn_ = new QPushButton(QStringLiteral("Fermer"), this);
        closeBtn_->setObjectName(QStringLiteral("privacyCloseBtn"));
        btnRow->addWidget(localBtn_);
        btnRow->addWidget(more_);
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
        if (code == "unreported") return QStringLiteral("Aucune IP signalée");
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
                && !verdictLabel(code).isEmpty() && code != "dimensions" && code != "unreported";
            if (!siteChecks(provider).contains(slug)) return false;
            if (code == "unknown" || code == "error") return true;
            if (slug == "webrtc" && code == "unreported") return true;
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
        disclaimer_->setText(QStringLiteral("Même page hors ligne dans deux Firefox neufs. Votre profil personnel reste fermé."));
        detail_->hide();
        resultsTree_->hide();
        scoreLabel_->setText(QStringLiteral("1 sur 2   ·   Vérification des accès du PC et de Firefox standard…"));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        progressBar_->setRange(0, 0);
        progressBar_->setVisible(true);
        setState("running_local", QStringLiteral("Mesure en cours. Les deux fenêtres de test se fermeront automatiquement."));
        updateControls();

        launchProcess(python, {
            QStringLiteral("-I"),
            QStringLiteral("-B"),
            QDir(tempDir_->path()).filePath(QStringLiteral("privacy_check.py")), QStringLiteral("--report")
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
        resultsTree_->clear();
        detail_->hide();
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
    static constexpr int kLocalTimeoutMs = 85000;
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
    QLabel* detail_ = nullptr;
    QLabel* disclaimer_ = nullptr;
    QPushButton* more_ = nullptr;
    QString siteName_;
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
            "QMenu { background: #162327; color: #ece6d8; border: 1px solid #2c4147; padding: 4px; }"
            "QMenu::item { padding: 7px 25px 7px 10px; } QMenu::item:selected { background: #28444b; }"
            "QTreeWidget::item:selected { background: #244346; }"
            "QPushButton#privacyLocalBtn { background: #efb16b; color: #10191c; font-weight: 600; }"
            "QTreeWidget { background: #10191c; color: #ece6d8; border: 1px solid #223338; border-radius: 4px; }"
            "QTreeWidget::item { height: 24px; padding: 1px 6px; border-bottom: 1px solid #1b2a2e; }"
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
        localBtn_->setVisible(!running_);
        more_->setEnabled(!running_);
        stopBtn_->setVisible(running_);
        stopBtn_->setEnabled(!stopping_);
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
            "launcher.py", "gateway.py", "bridge.py", "privacy_check.py", "online_check.py", "surface.py"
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

    void requestOnlineScan(const QString& provider, const QString& site, const QString& scope) {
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
        disclaimer_->setText(QStringLiteral("Observation externe sur %1. Une page incomplète ne permet pas de conclure.").arg(site));
        resultsTree_->setColumnCount(3);
        resultsTree_->header()->setStretchLastSection(true);
        resultsTree_->setHeaderLabels({"Signal", QStringLiteral("Résultat"), QStringLiteral("Interprétation")});
        resultsTree_->header()->setSectionResizeMode(0, QHeaderView::Interactive);
        resultsTree_->setColumnWidth(0, 170);
        resultsTree_->setColumnWidth(1, 180);
        resultsTree_->show();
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
                if (stdoutBuf_.size() <= kMaxStdoutBuf) {
                    stdoutBuf_.append(chunk.left(kMaxStdoutBuf + 1 - stdoutBuf_.size()));
                }
            } else if (mode_ == Mode::Online) {
                processOnlineStdout(chunk);
            }
        });

        connect(proc_.get(), &QProcess::readyReadStandardError, this, [this] {
            if (!proc_) return;
            const auto stage = proc_->readAllStandardError();
            if (mode_ == Mode::Local && stage.contains("HARDENED")) {
                scoreLabel_->setText(QStringLiteral("2 sur 2   ·   Vérification du profil Antyx…"));
                progressBar_->setRange(0, 2);
                progressBar_->setValue(1);
            }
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
                if (mode_ == Mode::Local && stdoutBuf_.size() <= kMaxStdoutBuf) {
                    stdoutBuf_.append(rem.left(kMaxStdoutBuf + 1 - stdoutBuf_.size()));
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

    void finalizeLocal(int exitCode, QProcess::ExitStatus exitStatus, const QByteArray& raw) {
        auto comparison = antyx::Comparison::parse(raw);
        if (exitStatus != QProcess::NormalExit || exitCode || raw.size() > kMaxStdoutBuf || !comparison) {
            setScoreError(QStringLiteral("Comparaison incomplète. Aucun score calculé."));
            setState("error", QStringLiteral("Vérifiez Firefox natif, Bubblewrap et Xephyr. Les deux mesures sont nécessaires."));
            return;
        }
        auto& report = *comparison;
        disclaimer_->setText(QStringLiteral("Accès du PC avant et après isolation. Firefox standard puis durci, sur la même page hors ligne."));
        resultsTree_->setColumnCount(4);
        resultsTree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        resultsTree_->setHeaderLabels({"Signal", "Avant", QStringLiteral("Après"), QStringLiteral("Évolution")});
        resultsTree_->header()->setStretchLastSection(false);
        resultsTree_->setColumnWidth(3, 125);
        resultsTree_->setColumnWidth(1, 132);
        resultsTree_->setColumnWidth(2, 132);
        resultsTree_->header()->setMinimumSectionSize(95);
        std::stable_sort(report.rows.begin(), report.rows.end(), [](const auto& a, const auto& b) {
            return a.state < b.state;
        });
        using Row = antyx::ComparisonRow;
        for (const auto& row : report.rows) {
            auto* item = new QTreeWidgetItem(resultsTree_, {row.name, row.before, row.after, row.change});
            item->setData(0, Qt::UserRole, row.detail);
            const auto ink = row.state == Row::Risk ? "#f28a76" : row.state == Row::Review ? "#efb16b"
                : row.state == Row::Improved ? "#8bd5ae" : "#b4c6ca";
            item->setForeground(3, QColor(ink));
            for (int i = 0; i < 4; ++i) item->setToolTip(i, item->text(i));
        }
        resultsTree_->show();
        resultsTree_->setCurrentItem(resultsTree_->topLevelItem(0));
        resultsTree_->scrollToTop();
        if (report.exposed) {
            setScoreError(QStringLiteral("Alerte · %1 accès du PC encore possible(s) dans la boîte").arg(report.exposed));
            setState("error", QStringLiteral("Suspendez le lancement. Sélectionnez les lignes en rouge pour examiner les accès."));
            return;
        }
        scoreLabel_->setText(QStringLiteral("Accès bloqués  %1/5     ·     Protections Firefox  %2/10  →  %3/10")
            .arg(report.blocked).arg(report.before).arg(report.after));
        scoreLabel_->setStyleSheet("font-size: 15px; font-weight: 600; color: #ece6d8;");
        const bool regression = report.rows.first().state == Row::Risk;
        setState(regression || report.unavailable ? "partial" : "done",
            QStringLiteral("Sélectionnez une ligne pour le détail. L’IP publique et les fuites DNS sur Internet ne sont pas mesurées ici."));
    }

    void processOnlineStdout(const QByteArray& chunk) {
        const auto added = online_.append(chunk);
        for (const auto& slug : added) {
            const auto code = online_.codes.value(slug);
            const auto surface = slug == "screen" ? QStringLiteral("Écran") : browserLeaksPageLabel(slug);
            QString advice = QStringLiteral("Signal lu sur la page du site.");
            if (code == "unknown") advice = QStringLiteral("Champ absent ou illisible. Protection non vérifiée.");
            if (code == "error") advice = QStringLiteral("Page indisponible ou adresse inattendue. Vérification impossible.");
            if (code == "unreported") advice = QStringLiteral("Le site ne signale pas d’adresse WebRTC. Cela ne prouve pas que l’API est désactivée.");
            if (code == "visible") advice = slug == "ip" ? QStringLiteral("Une adresse de sortie est affichée.")
                : QStringLiteral("Adresse détectée. Origine non vérifiée.");
            if (code == "signature") advice = QStringLiteral("Signature lisible. Stabilité non vérifiée.");
            if (code == "dimensions") advice = QStringLiteral("Le site affiche des dimensions.");
            auto* item = new QTreeWidgetItem(resultsTree_, {surface, verdictLabel(code), advice});
            item->setData(0, Qt::UserRole, siteName_ + "   ·   " + advice);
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
