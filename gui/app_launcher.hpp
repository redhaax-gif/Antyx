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
#include <QLineEdit>
#include <QListWidget>
#include <QMap>
#include <QPainter>
#include <QPaintEvent>
#include <QPen>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>
#include <QVector>
#include <algorithm>
#include <functional>
#include <memory>

#if defined(Q_OS_LINUX)
#include <pwd.h>
#include <unistd.h>
#endif

class TrafficGraphWidget : public QWidget {
public:
    static constexpr int kWindowSec = 30;

    explicit TrafficGraphWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setObjectName(QStringLiteral("appNetGraph"));
        setFixedHeight(64);
        setMinimumWidth(240);
        reset();
    }

    void reset() {
        sentBuckets_.fill(0, kWindowSec);
        recvBuckets_.fill(0, kWindowSec);
        update();
    }

    void addDelta(quint64 dSent, quint64 dRecv) {
        if (sentBuckets_.isEmpty()) reset();
        sentBuckets_.last() += dSent;
        recvBuckets_.last() += dRecv;
        update();
    }

    void advanceSecond() {
        if (sentBuckets_.size() != kWindowSec) {
            reset();
            return;
        }
        sentBuckets_.removeFirst();
        sentBuckets_.append(0);
        recvBuckets_.removeFirst();
        recvBuckets_.append(0);
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);
        const QRect r = rect().adjusted(0, 0, -1, -1);
        p.fillRect(r, QColor(QStringLiteral("#10191c")));
        p.setPen(QPen(QColor(QStringLiteral("#223338")), 1));
        p.drawRect(r);

        const int padL = 6, padR = 6, padT = 18, padB = 6;
        const int gw = (std::max)(1, r.width() - padL - padR);
        const int gh = (std::max)(1, r.height() - padT - padB);

        quint64 peak = 1;
        for (int i = 0; i < kWindowSec; ++i) {
            peak = (std::max)(peak, (std::max)(sentBuckets_[i], recvBuckets_[i]));
        }

        p.setPen(QPen(QColor(QStringLiteral("#1b2a2e")), 1, Qt::DashLine));
        p.drawLine(padL, padT + gh / 2, padL + gw, padT + gh / 2);

        QFont f = font();
        f.setPointSize(8);
        p.setFont(f);
        p.setPen(QColor(QStringLiteral("#efb16b")));
        p.drawText(padL, 12, QStringLiteral("↑ Montant"));
        p.setPen(QColor(QStringLiteral("#78d66b")));
        p.drawText(padL + 66, 12, QStringLiteral("↓ Descendant"));
        p.setPen(QColor(QStringLiteral("#9fb0b4")));
        const QString scaleTxt = QStringLiteral("30 s  •  max %1/s").arg(formatBytes(peak));
        p.drawText(QRect(padL, 1, gw, 14), Qt::AlignRight | Qt::AlignVCenter, scaleTxt);

        auto drawSeries = [&](const QVector<quint64>& vals, const QColor& col) {
            QPolygonF poly;
            poly.reserve(kWindowSec);
            for (int i = 0; i < kWindowSec; ++i) {
                const double x = padL + (static_cast<double>(i) / (kWindowSec - 1)) * gw;
                const double ratio = static_cast<double>(vals[i]) / static_cast<double>(peak);
                const double y = padT + gh - ratio * gh;
                poly.append(QPointF(x, y));
            }
            p.setPen(QPen(col, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawPolyline(poly);
        };
        drawSeries(recvBuckets_, QColor(QStringLiteral("#78d66b")));
        drawSeries(sentBuckets_, QColor(QStringLiteral("#efb16b")));
    }

private:
    QVector<quint64> sentBuckets_;
    QVector<quint64> recvBuckets_;

    static QString formatBytes(quint64 b) {
        if (b >= 1024ULL * 1024ULL) {
            return QStringLiteral("%1 Mio").arg(static_cast<double>(b) / (1024.0 * 1024.0), 0, 'f', 1);
        }
        if (b >= 1024ULL) {
            return QStringLiteral("%1 Kio").arg(static_cast<double>(b) / 1024.0, 0, 'f', 1);
        }
        return QStringLiteral("%1 o").arg(b);
    }
};

class AppLauncherDialog : public QDialog {
public:
    using StateCallback = std::function<void(const QString& appKey, const QString& state, int allowedDomains)>;
    static constexpr const char* kCustomAppKey = "__custom__";
    static constexpr const char* kFirefoxAppKey = "firefox";
    static constexpr const char* kFirefoxElfPath = "/usr/lib/firefox/firefox";
    static constexpr int kMaxAllowedDomains = 16;
    static constexpr int kMaxTrackedDomains = 64;
    static constexpr int kMaxDeniedDomains = 256;

    explicit AppLauncherDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setObjectName(QStringLiteral("appDialog"));
        setWindowTitle(QStringLiteral("Lancer en boîte — Antyx"));
        setModal(false);
        resize(560, 340);
        setMinimumSize(500, 270);
        setMaximumHeight(QWIDGETSIZE_MAX);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);

        // En-tête sobre
        auto* header = new QLabel(QStringLiteral("Lancer une application isolée"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);
        root->setAlignment(Qt::AlignTop);

        auto* badge = new QLabel(
            QStringLiteral("Session temporaire. Les fichiers créés dans la boîte sont perdus à la fermeture."), this);
        badge->setTextFormat(Qt::PlainText);
        badge->setWordWrap(true);
        badge->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(badge);

        // Carte 1 : Choix d'application & réglages de session
        auto* configCard = new QFrame(this);
        configCard->setObjectName(QStringLiteral("appConfigCard"));
        auto* configCol = new QVBoxLayout(configCard);
        configCol->setContentsMargins(12, 10, 12, 10);
        configCol->setSpacing(8);

        auto* choiceRow = new QHBoxLayout();
        choiceRow->setSpacing(8);
        auto* lbl = new QLabel(QStringLiteral("Application :"), configCard);
        lbl->setStyleSheet(QStringLiteral("color: #c8c2b4;"));
        appChoice_ = new QComboBox(configCard);
        appChoice_->setObjectName(QStringLiteral("appChoice"));
        appChoice_->setPlaceholderText(QStringLiteral("Aucune application détectée — utilisez Parcourir…"));
        populateApps();
        browseBtn_ = new QPushButton(QStringLiteral("Parcourir…"), configCard);
        browseBtn_->setObjectName(QStringLiteral("appBrowse"));
        browseBtn_->setToolTip(QStringLiteral(
            "Choisir un exécutable ELF Linux (/usr, /opt ou dossier personnel) sans aperçu ni exécution sur l'hôte."));
        choiceRow->addWidget(lbl);
        choiceRow->addWidget(appChoice_, 1);
        choiceRow->addWidget(browseBtn_);
        configCol->addLayout(choiceRow);

        auto* optRow = new QHBoxLayout();
        optRow->setSpacing(8);
        auto* screenLbl = new QLabel(QStringLiteral("Écran :"), configCard);
        screenLbl->setStyleSheet(QStringLiteral("color: #c8c2b4;"));
        screenCombo_ = new QComboBox(configCard);
        screenCombo_->setObjectName(QStringLiteral("appScreen"));
        screenCombo_->addItem(QStringLiteral("1024 × 700"), QStringLiteral("1024x700"));
        screenCombo_->addItem(QStringLiteral("1280 × 800"), QStringLiteral("1280x800"));
        screenCombo_->addItem(QStringLiteral("1600 × 900"), QStringLiteral("1600x900"));

        auto* netLbl = new QLabel(QStringLiteral("Réseau :"), configCard);
        netLbl->setStyleSheet(QStringLiteral("color: #c8c2b4;"));
        netModeCombo_ = new QComboBox(configCard);
        netModeCombo_->setObjectName(QStringLiteral("appNetworkMode"));
        netModeCombo_->addItem(QStringLiteral("Réseau coupé"), QStringLiteral("offline"));
        netModeCombo_->addItem(QStringLiteral("Domaines HTTPS autorisés (443)"), QStringLiteral("allowlist"));
        optRow->addWidget(screenLbl);
        optRow->addWidget(screenCombo_);
        optRow->addWidget(netLbl);
        optRow->addWidget(netModeCombo_, 1);
        configCol->addLayout(optRow);

        netSummary_ = new QLabel(configCard);
        netSummary_->setObjectName(QStringLiteral("appNetSummary"));
        netSummary_->setTextFormat(Qt::PlainText);
        netSummary_->setWordWrap(true);
        netSummary_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        configCol->addWidget(netSummary_);

        // Options progressives : liste blanche de domaines (visible uniquement en mode filtré)
        allowBox_ = new QWidget(configCard);
        allowBox_->setObjectName(QStringLiteral("appAllowSection"));
        auto* allowCol = new QVBoxLayout(allowBox_);
        allowCol->setContentsMargins(0, 4, 0, 0);
        allowCol->setSpacing(6);

        auto* routeRow = new QHBoxLayout();
        routeRow->addWidget(new QLabel(QStringLiteral("Sortie"), allowBox_));
        route_ = new QComboBox(allowBox_);
        route_->setObjectName("appRoute");
        route_->addItem(QStringLiteral("Connexion du PC"), "host");
        route_->addItem(QStringLiteral("Proxy SOCKS5 obligatoire"), "socks5");
        routeRow->addWidget(route_, 1);
        proxy_ = new QLineEdit(allowBox_);
        proxy_->setObjectName("appProxy");
        proxy_->setPlaceholderText(QStringLiteral("IPv4:port • sans identifiants"));
        proxy_->setMaxLength(21);
        routeRow->addWidget(proxy_, 1);
        allowCol->addLayout(routeRow);
        connect(route_, &QComboBox::currentIndexChanged, this, [this](int) {
            if (!active_) updateControls();
        });

        auto* domRow = new QHBoxLayout();
        domRow->setSpacing(6);
        domainInput_ = new QLineEdit(allowBox_);
        domainInput_->setObjectName(QStringLiteral("appDomainInput"));
        domainInput_->setMaxLength(253);
        domainInput_->setPlaceholderText(QStringLiteral("Domaine public exact (ex. example.org)"));
        domainAddBtn_ = new QPushButton(QStringLiteral("Ajouter"), allowBox_);
        domainAddBtn_->setObjectName(QStringLiteral("appDomainAdd"));
        domainEditBtn_ = new QPushButton(QStringLiteral("Modifier"), allowBox_);
        domainEditBtn_->setObjectName(QStringLiteral("appDomainEdit"));
        domainRemoveBtn_ = new QPushButton(QStringLiteral("Retirer"), allowBox_);
        domainRemoveBtn_->setObjectName(QStringLiteral("appDomainRemove"));
        domainClearBtn_ = new QPushButton(QStringLiteral("Vider"), allowBox_);
        domainClearBtn_->setObjectName(QStringLiteral("appDomainClear"));
        domRow->addWidget(domainInput_, 1);
        domRow->addWidget(domainAddBtn_);
        domRow->addWidget(domainEditBtn_);
        domRow->addWidget(domainRemoveBtn_);
        domRow->addWidget(domainClearBtn_);
        allowCol->addLayout(domRow);

        allowList_ = new QListWidget(allowBox_);
        allowList_->setObjectName(QStringLiteral("appAllowList"));
        allowList_->setMaximumHeight(68);
        allowCol->addWidget(allowList_);
        configCol->addWidget(allowBox_);

        root->addWidget(configCard);
        privacyNote_ = new QLabel(this);
        privacyNote_->setWordWrap(true);
        privacyNote_->setTextFormat(Qt::PlainText);
        privacyNote_->setStyleSheet("color: #a9c5be; padding: 6px 0;");
        root->addWidget(privacyNote_);

        // Barre d'actions principale
        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(8);
        startBtn_ = new QPushButton(QStringLiteral("Démarrer"), this);
        startBtn_->setObjectName(QStringLiteral("appStart"));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("appStop"));
        stopBtn_->setEnabled(false);
        reviewRulesBtn_ = new QPushButton(QStringLiteral("Configurer les accès"), this);
        reviewRulesBtn_->setObjectName(QStringLiteral("appReviewRules"));
        btnRow->addWidget(startBtn_);
        btnRow->addWidget(stopBtn_);
        btnRow->addWidget(reviewRulesBtn_);
        btnRow->addStretch();
        root->addLayout(btnRow);

        // Panneau d'activité réseau (visible uniquement en session réseau active ou si événements observés)
        netPanel_ = new QFrame(this);
        netPanel_->setObjectName(QStringLiteral("appNetSection"));
        auto* netCol = new QVBoxLayout(netPanel_);
        netCol->setContentsMargins(10, 8, 10, 8);
        netCol->setSpacing(6);

        auto* logLbl = new QLabel(QStringLiteral("Activité réseau observée (par domaine)"), netPanel_);
        logLbl->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px; font-weight: 600;"));
        netCol->addWidget(logLbl);

        netStatsLabel_ = new QLabel(netPanel_);
        netStatsLabel_->setObjectName(QStringLiteral("appNetStats"));
        netStatsLabel_->setTextFormat(Qt::PlainText);
        netStatsLabel_->setStyleSheet(QStringLiteral("color: #ece6d8; font-size: 12px;"));
        netCol->addWidget(netStatsLabel_);

        netGraph_ = new TrafficGraphWidget(netPanel_);
        netCol->addWidget(netGraph_);

        netLog_ = new QPlainTextEdit(netPanel_);
        netLog_->setObjectName(QStringLiteral("appNetLog"));
        netLog_->setReadOnly(true);
        netLog_->setMinimumHeight(88);
        netLog_->setMaximumHeight(130);
        netLog_->setPlaceholderText(QStringLiteral("Aucune activité réseau observée."));
        netCol->addWidget(netLog_, 1);

        root->addWidget(netPanel_, 1);
        updateNetStatsHeader();

        auto* divider = new QFrame(this);
        divider->setFrameShape(QFrame::HLine);
        divider->setStyleSheet(QStringLiteral("color: #223338;"));
        root->addWidget(divider);

        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("appStatus"));
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setWordWrap(true);
        statusLabel_->setStyleSheet(QStringLiteral("color: #efb16b; font-size: 12px;"));
        root->addWidget(statusLabel_);
        root->addStretch(1);

        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QFrame#appConfigCard, QFrame#appNetSection { background: #162327; border: 1px solid #223338; border-radius: 6px; }"
            "QComboBox, QPushButton, QLineEdit, QListWidget { background: #10191c; color: #ece6d8; border: 1px solid #2c4147; border-radius: 4px; padding: 5px 8px; }"
            "QPushButton { background: #1a2a2f; padding: 5px 12px; }"
            "QPushButton#appStart:enabled { color: #141d20; background: #eab679; border-color: #efb16b; font-weight: 600; }"
            "QComboBox:focus, QPushButton:hover, QLineEdit:focus { border-color: #efb16b; }"
            "QPushButton:disabled, QComboBox:disabled, QLineEdit:disabled { color: #6e7f83; border-color: #223338; background: #131e21; }"
            "QPlainTextEdit { background: #10191c; color: #ece6d8; border: 1px solid #223338; border-radius: 4px; padding: 4px 6px; font-family: monospace; font-size: 12px; }"));

        resetIdleState();

        connect(browseBtn_, &QPushButton::clicked, this, [this] { browseCustomBinary(); });
        connect(startBtn_, &QPushButton::clicked, this, [this] { startApp(); });
        connect(stopBtn_, &QPushButton::clicked, this, [this] { requestStop(); });
        connect(domainAddBtn_, &QPushButton::clicked, this, [this] { addAllowedDomain(domainInput_->text()); });
        connect(domainInput_, &QLineEdit::returnPressed, this, [this] { addAllowedDomain(domainInput_->text()); });
        connect(domainEditBtn_, &QPushButton::clicked, this, [this] { editSelectedDomain(domainInput_->text()); });
        connect(domainRemoveBtn_, &QPushButton::clicked, this, [this] { removeSelectedDomain(); });
        connect(domainClearBtn_, &QPushButton::clicked, this, [this] {
            if (active_) return;
            allowList_->clear();
            domainInput_->clear();
            updateControls();
        });
        connect(allowList_, &QListWidget::currentTextChanged, this, [this](const QString& txt) {
            if (!active_ && !txt.isEmpty()) domainInput_->setText(txt);
            updateControls();
        });
        connect(reviewRulesBtn_, &QPushButton::clicked, this, [this] {
            if (active_ || !isNetworkCapableSelected()) return;
            const int allowIdx = netModeCombo_->findData(QStringLiteral("allowlist"));
            if (allowIdx >= 0 && netModeCombo_->currentIndex() != allowIdx) {
                netModeCombo_->setCurrentIndex(allowIdx);
            }
            updateControls();
            domainInput_->setFocus();
            domainInput_->selectAll();
        });
        connect(appChoice_, &QComboBox::currentIndexChanged, this, [this](int) {
            if (!active_) {
                clearSessionAuthorizations();
                clearNetLog();
                updateControls();
            }
        });
        connect(netModeCombo_, &QComboBox::currentIndexChanged, this, [this](int) {
            if (!active_) {
                if (netModeCombo_->currentData().toString() != QStringLiteral("allowlist")) {
                    proxy_->clear();
                    route_->setCurrentIndex(0);
                    allowList_->clear();
                    domainInput_->clear();
                }
                updateControls();
            }
        });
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

    void preselectApp(const QString& appKeyOrData) {
        if (active_ || appKeyOrData.isEmpty() || !appChoice_) return;
        int idx = appChoice_->findData(appKeyOrData);
        if (idx < 0 && appKeyOrData == QString::fromLatin1(kFirefoxAppKey)) {
            QString ff;
            if (detectFirefoxElf(ff)) idx = appChoice_->findData(ff);
        }
        if (idx >= 0) appChoice_->setCurrentIndex(idx);
    }

    static bool detectFirefoxElf(QString& canonicalOut) {
        return validateCustomElfPath(QString::fromLatin1(kFirefoxElfPath), canonicalOut);
    }

    static bool isValidPublicDomain(const QString& raw, QString& normalizedOut) {
        normalizedOut.clear();
        const QString s = raw.trimmed().toLower();
        if (s.isEmpty() || s.size() > 253 || s.startsWith(QLatin1Char('.')) || s.endsWith(QLatin1Char('.'))) {
            return false;
        }
        for (const QChar ch : s) {
            const ushort u = ch.unicode();
            const bool ok = (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || u == '.' || u == '-';
            if (!ok) return false;
        }
        const QStringList labels = s.split(QLatin1Char('.'));
        if (labels.size() < 2) return false;
        for (const QString& lab : labels) {
            if (lab.isEmpty() || lab.size() > 63 || lab.startsWith(QLatin1Char('-')) || lab.endsWith(QLatin1Char('-'))) {
                return false;
            }
        }
        const QString& tld = labels.last();
        if (tld.size() < 2) return false;
        for (const QChar ch : tld) {
            if (ch.unicode() < 'a' || ch.unicode() > 'z') return false;
        }
        if (s == QStringLiteral("localhost") || s.endsWith(QStringLiteral(".localhost")) ||
            s.endsWith(QStringLiteral(".local")) || s.endsWith(QStringLiteral(".internal")) ||
            s.endsWith(QStringLiteral(".lan")) || s.endsWith(QStringLiteral(".arpa")) ||
            s.endsWith(QStringLiteral(".invalid")) || s.endsWith(QStringLiteral(".test"))) {
            return false;
        }
        normalizedOut = s;
        return true;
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
        QString effectivePath = rawPath;
#if defined(Q_OS_LINUX)
        const QString rawNorm = QFileInfo(rawPath).absoluteFilePath();
        const QString rawCanon = QFileInfo(rawPath).canonicalFilePath();
        if (rawNorm == QStringLiteral("/usr/bin/firefox") || rawCanon == QStringLiteral("/usr/bin/firefox") ||
            rawCanon == QStringLiteral("/usr/lib/firefox/firefox.sh")) {
            QString ffElf;
            if (detectFirefoxElf(ffElf)) {
                effectivePath = ffElf;
            }
        }
#endif
        QString canon;
        if (!validateCustomElfPath(effectivePath, canon)) {
            setStatus("error", QStringLiteral(
                "Exécutable refusé : fichier ELF exécutable requis sous /usr, /opt ou dossier personnel."));
            updateControls();
            return false;
        }
        if (const int existing = appChoice_->findData(canon); existing >= 0) {
            clearSessionAuthorizations();
            clearNetLog();
            appChoice_->setCurrentIndex(existing);
            setStatus("idle", QStringLiteral("Réglez les permissions avant de démarrer."));
            updateControls();
            return true;
        }
        const QString label = QStringLiteral("Exécutable choisi : %1").arg(QFileInfo(canon).fileName());
        int customIdx = -1;
        for (int i = 0; i < appChoice_->count(); ++i) {
            if (appChoice_->itemData(i, Qt::UserRole + 1).toBool()) {
                customIdx = i;
                break;
            }
        }
        clearSessionAuthorizations();
        clearNetLog();
        if (customIdx >= 0) {
            appChoice_->setItemText(customIdx, label);
            appChoice_->setItemData(customIdx, canon, Qt::UserRole);
        } else {
            customIdx = appChoice_->count();
            appChoice_->addItem(label, canon);
            appChoice_->setItemData(customIdx, true, Qt::UserRole + 1);
        }
        appChoice_->setCurrentIndex(customIdx);
        setStatus("idle", QStringLiteral("Prêt — exécutable sélectionné (réseau coupé par défaut, session temporaire)."));
        updateControls();
        return true;
    }

    bool addAllowedDomain(const QString& rawDomain) {
        if (active_ || !isNetworkCapableSelected() || netModeCombo_->currentData().toString() != QStringLiteral("allowlist")) {
            return false;
        }
        QString norm;
        if (!isValidPublicDomain(rawDomain, norm)) {
            setStatus("error", QStringLiteral("Domaine refusé : nom DNS public exact requis (ex. example.org)."));
            return false;
        }
        for (int i = 0; i < allowList_->count(); ++i) {
            if (allowList_->item(i)->text() == norm) {
                domainInput_->clear();
                return true;
            }
        }
        if (allowList_->count() >= kMaxAllowedDomains) {
            setStatus("error", QStringLiteral("Limite atteinte : maximum 16 domaines autorisés par session."));
            return false;
        }
        allowList_->addItem(norm);
        domainInput_->clear();
        setStatus("idle", QStringLiteral("Domaine ajouté pour cette session uniquement (non connecté avant démarrage)."));
        updateControls();
        return true;
    }

    bool editSelectedDomain(const QString& rawDomain) {
        if (active_ || !isNetworkCapableSelected() || netModeCombo_->currentData().toString() != QStringLiteral("allowlist")) {
            return false;
        }
        const int row = allowList_->currentRow();
        if (row < 0) return false;
        QString norm;
        if (!isValidPublicDomain(rawDomain, norm)) {
            setStatus("error", QStringLiteral("Domaine refusé : nom DNS public exact requis (ex. example.org)."));
            return false;
        }
        for (int i = 0; i < allowList_->count(); ++i) {
            if (i != row && allowList_->item(i)->text() == norm) {
                setStatus("error", QStringLiteral("Ce domaine figure déjà dans la liste."));
                return false;
            }
        }
        allowList_->item(row)->setText(norm);
        domainInput_->clear();
        setStatus("idle", QStringLiteral("Règle modifiée pour cette session uniquement (non connecté avant démarrage)."));
        updateControls();
        return true;
    }

    void removeSelectedDomain() {
        if (active_) return;
        delete allowList_->takeItem(allowList_->currentRow());
        updateControls();
    }

    bool handleLauncherEventLine(const QByteArray& line) {
        const bool ok = parseNetworkEventLine(line);
        if (ok) updateControls();
        return ok;
    }

    void stopAndCleanupSync() {
        cleanup(true);
        clearSessionAuthorizations();
        clearNetLog();
        resetIdleState();
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        stopAndCleanupSync();
        if (!isWindow()) { e->accept(); return; }
        QDialog::closeEvent(e);
    }

    void reject() override {
        if (!isWindow()) return;
        stopAndCleanupSync();
        QDialog::reject();
    }

private:
    static constexpr int kStartTimeoutMs = 20000;
    static constexpr int kStopGraceMs = 4000;
    static constexpr int kMaxStdoutBuf = 16384;

    struct DomainStats {
        QString lastDecision;
        quint64 sent = 0;
        quint64 recv = 0;
        bool isAllowed = false;
    };

    QComboBox* appChoice_ = nullptr;
    QComboBox* screenCombo_ = nullptr;
    QComboBox* route_ = nullptr;
    QLineEdit* proxy_ = nullptr;
    QComboBox* netModeCombo_ = nullptr;
    QWidget* allowBox_ = nullptr;
    QLineEdit* domainInput_ = nullptr;
    QPushButton* domainAddBtn_ = nullptr;
    QPushButton* domainEditBtn_ = nullptr;
    QPushButton* domainRemoveBtn_ = nullptr;
    QPushButton* domainClearBtn_ = nullptr;
    QListWidget* allowList_ = nullptr;
    QLabel* privacyNote_ = nullptr;
    QLabel* netSummary_ = nullptr;
    QFrame* netPanel_ = nullptr;
    QLabel* netStatsLabel_ = nullptr;
    TrafficGraphWidget* netGraph_ = nullptr;
    QPlainTextEdit* netLog_ = nullptr;
    QPushButton* browseBtn_ = nullptr;
    QPushButton* startBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* reviewRulesBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    bool active_ = false;
    bool stopping_ = false;
    bool ready_ = false;
    bool deniedCapReached_ = false;
    int activeAllowedCount_ = 0;
    quint64 allowedConnCount_ = 0;
    quint64 lastTotalSent_ = 0;
    quint64 lastTotalRecv_ = 0;
    QString activeAppKey_;
    StateCallback stateObserver_;
    QByteArray stdoutBuf_;
    QMap<QString, DomainStats> domainStats_;
    QSet<QString> deniedDomains_;
    QStringList domainOrder_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> startTimer_;
    std::unique_ptr<QTimer> killTimer_;
    std::unique_ptr<QTimer> graphTimer_;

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
        QString ffElf;
        if (detectFirefoxElf(ffElf)) {
            appChoice_->addItem(QStringLiteral("Firefox"), ffElf);
            appChoice_->setCurrentIndex(0);
        }
#endif
    }

    static bool isFirefoxCanonical(const QString& target) {
        return target == QString::fromLatin1(kFirefoxElfPath);
    }

    bool isFirefoxSelected() const {
        return appChoice_ && appChoice_->currentIndex() >= 0
            && isFirefoxCanonical(appChoice_->currentData().toString());
    }

    bool isCustomElfSelected() const {
        if (!appChoice_ || appChoice_->currentIndex() < 0) return false;
        const QString data = appChoice_->currentData().toString();
        return data.startsWith(QLatin1Char('/')) && !isFirefoxCanonical(data);
    }

    bool isNetworkCapableSelected() const {
        return isFirefoxSelected() || isCustomElfSelected();
    }

    void clearSessionAuthorizations() {
        proxy_->clear();
        route_->setCurrentIndex(0);
        if (allowList_) allowList_->clear();
        if (domainInput_) domainInput_->clear();
        if (netModeCombo_ && netModeCombo_->currentIndex() != 0) {
            netModeCombo_->setCurrentIndex(0);
        }
    }

    void clearNetLog() {
        domainStats_.clear();
        deniedDomains_.clear();
        domainOrder_.clear();
        deniedCapReached_ = false;
        allowedConnCount_ = 0;
        lastTotalSent_ = 0;
        lastTotalRecv_ = 0;
        if (netLog_) netLog_->clear();
        if (netGraph_) netGraph_->reset();
        updateNetStatsHeader();
    }

    void updateNetStatsHeader() {
        if (!netStatsLabel_) return;
        quint64 totalSent = 0, totalRecv = 0;
        for (auto it = domainStats_.cbegin(); it != domainStats_.cend(); ++it) {
            totalSent += it.value().sent;
            totalRecv += it.value().recv;
        }
        const QString deniedTxt = deniedCapReached_
            ? QStringLiteral("≥ %1").arg(kMaxDeniedDomains)
            : QString::number(deniedDomains_.size());
        netStatsLabel_->setText(
            QStringLiteral("Bloqués : %1  •  Autorisés : %2  •  Cumul ↑ %3 o / ↓ %4 o")
                .arg(deniedTxt)
                .arg(allowedConnCount_)
                .arg(totalSent)
                .arg(totalRecv));
    }

    void notifyState() {
        if (stateObserver_ && statusLabel_) {
            stateObserver_(activeAppKey_, statusLabel_->property("state").toString(), activeAllowedCount_);
        }
    }

    void setStatus(const char* state, const QString& text) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(text);
        notifyState();
    }

    void updateControls() {
#if defined(Q_OS_LINUX)
        const bool hasChoice = appChoice_->count() > 0 && appChoice_->currentIndex() >= 0;
        const bool isFf = isFirefoxSelected();
        const bool isCustom = isCustomElfSelected();
        const bool netCapable = isFf || isCustom;
        privacyNote_->setVisible(!active_ && netCapable);
        privacyNote_->setText(isFf
            ? QStringLiteral("Firefox utilise un profil neuf. WebRTC, WebGL, géolocalisation, caméra et micro sont désactivés. Certains sites peuvent fonctionner différemment.")
            : QStringLiteral("L’application doit prendre en charge le proxy HTTPS pour accéder aux sites autorisés."));
        if (!netCapable && !active_ && netModeCombo_->currentIndex() != 0) {
            netModeCombo_->setCurrentIndex(0);
        }
        const bool allowMode = netCapable && (netModeCombo_->currentData().toString() == QStringLiteral("allowlist"));

        appChoice_->setEnabled(hasChoice && !active_);
        browseBtn_->setEnabled(!active_);
        screenCombo_->setEnabled(!active_);
        netModeCombo_->setEnabled(netCapable && !active_);
        const bool socks = allowMode && route_->currentData() == QStringLiteral("socks5");
        route_->setEnabled(!active_);
        proxy_->setVisible(socks);
        proxy_->setEnabled(!active_);
        allowBox_->setVisible(allowMode && !active_);
        const bool hasRow = allowList_->currentRow() >= 0;
        domainInput_->setEnabled(allowMode && !active_);
        domainAddBtn_->setEnabled(allowMode && !active_ && allowList_->count() < kMaxAllowedDomains);
        domainEditBtn_->setEnabled(allowMode && !active_ && hasRow);
        domainRemoveBtn_->setEnabled(allowMode && !active_ && hasRow);
        domainClearBtn_->setEnabled(allowMode && !active_ && allowList_->count() > 0);
        allowList_->setEnabled(allowMode && !active_);
        reviewRulesBtn_->setVisible(netCapable && !active_ && !allowMode);
        reviewRulesBtn_->setEnabled(netCapable && !active_);

        startBtn_->setEnabled(hasChoice && !active_);
        stopBtn_->setVisible(active_);
        startBtn_->setVisible(!active_);
        stopBtn_->setEnabled(active_ && !stopping_);

        // Journal et graphique réseau visibles uniquement en session réseau active ou si des événements sont présents.
        const bool showNetPanel = (active_ && activeAllowedCount_ > 0) || !domainOrder_.isEmpty();
        if (netPanel_) netPanel_->setVisible(showNetPanel);

        if (!hasChoice) {
            netSummary_->setText(QStringLiteral(
                "Sélectionnez une application avec Parcourir… (réseau coupé par défaut, sans paramètres libres)."));
        } else if (socks) {
            netSummary_->setText(QStringLiteral(
                "SOCKS5 obligatoire • DNS via le proxy • %1 domaine(s) sur le port 443. "
                "La session se ferme si le proxy devient indisponible.").arg(allowList_->count()));
        } else if (allowMode && isCustom) {
            netSummary_->setText(QStringLiteral(
                "Proxy HTTPS compatible requis • aucun accès direct • DNS hôte et IP publique visibles • "
                "TCP 443 filtré par nom CONNECT (%1/%2). Réinitialisé après arrêt.")
                .arg(allowList_->count()).arg(kMaxAllowedDomains));
        } else if (allowMode) {
            netSummary_->setText(QStringLiteral(
                "DNS hôte et IP publique visibles • TCP 443 filtré par nom CONNECT, sans inspection de contenu (%1/%2). "
                "Réinitialisé après arrêt.")
                .arg(allowList_->count()).arg(kMaxAllowedDomains));
        } else {
            netSummary_->setText(QStringLiteral(
                "Réseau coupé. Seules les communications internes à la boîte restent possibles."));
        }
#else
        appChoice_->setEnabled(false);
        browseBtn_->setEnabled(false);
        screenCombo_->setEnabled(false);
        netModeCombo_->setEnabled(false);
        allowBox_->setVisible(false);
        if (netPanel_) netPanel_->setVisible(false);
        reviewRulesBtn_->setVisible(false);
        reviewRulesBtn_->setEnabled(false);
        startBtn_->setEnabled(false);
        stopBtn_->setEnabled(false);
        netSummary_->setText(QStringLiteral("Indisponible hors Linux."));
#endif
    }

    void resetIdleState() {
#if defined(Q_OS_LINUX)
        if (appChoice_->count() > 0) {
            setStatus("idle", QStringLiteral("Réglez les permissions avant de démarrer."));
        } else {
            setStatus("idle", QStringLiteral(
                "Aucune application détectée — utilisez Parcourir… pour choisir un exécutable ELF."));
        }
#else
        setStatus("error", QStringLiteral("Indisponible : le lancement graphique en boîte requiert Linux."));
#endif
        updateControls();
    }

    void browseCustomBinary() {
        if (active_) return;
#if defined(Q_OS_LINUX)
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

    static bool extractResourceFile(const QString& resPath, const QString& rootDir,
                                    const QString& fileName, QString& outPath) {
        QFile in(resPath);
        if (!in.exists() || !in.open(QIODevice::ReadOnly)) return false;
        const QByteArray data = in.readAll();
        if (data.isEmpty()) return false;
        outPath = QDir(rootDir).filePath(fileName);
        QFile out(outPath);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        return out.write(data) == data.size() && out.flush();
    }

    static bool extractLauncher(const QString& rootDir, QString& outPath) {
        QString gwPath, brPath;
        return extractResourceFile(QStringLiteral(":/launcher.py"), rootDir, QStringLiteral("launcher.py"), outPath)
            && extractResourceFile(QStringLiteral(":/gateway.py"), rootDir, QStringLiteral("gateway.py"), gwPath)
            && extractResourceFile(QStringLiteral(":/bridge.py"), rootDir, QStringLiteral("bridge.py"), brPath);
    }

    bool parseNetworkEventLine(const QByteArray& line) {
        if (!line.startsWith("EVENT ")) return false;
        const QList<QByteArray> parts = line.split(' ');
        if (parts.size() != 5) return false;
        const QByteArray& kind = parts[1];
        QString label;
        if (kind == "ALLOW") label = QStringLiteral("Autorisé");
        else if (kind == "DENY") label = QStringLiteral("Bloqué  ");
        else if (kind == "FLOW") label = QStringLiteral("Trafic  ");
        else return false;

        const QString rawDom = QString::fromLatin1(parts[2]).trimmed().toLower();
        if (rawDom.isEmpty() || rawDom.size() > 253) return false;
        for (const QChar ch : rawDom) {
            const ushort u = ch.unicode();
            if (u < 0x21 || u > 0x7e) return false;
        }
        const QString& domain = rawDom;

        bool okSent = false, okRecv = false;
        const quint64 sent = parts[3].toULongLong(&okSent, 10);
        const quint64 recv = parts[4].toULongLong(&okRecv, 10);
        if (!okSent || !okRecv) return false;

        const bool isAllowedEvent = (kind == "ALLOW" || kind == "FLOW");
        if (kind == "ALLOW") {
            ++allowedConnCount_;
        } else if (kind == "DENY") {
            if (!deniedDomains_.contains(domain)) {
                if (deniedDomains_.size() < kMaxDeniedDomains) {
                    deniedDomains_.insert(domain);
                } else {
                    deniedCapReached_ = true;
                }
            }
        }

        if (!domainStats_.contains(domain)) {
            if (domainOrder_.size() >= kMaxTrackedDomains) {
                int evictIdx = -1;
                for (int i = 0; i < domainOrder_.size(); ++i) {
                    if (!domainStats_.value(domainOrder_[i]).isAllowed) {
                        evictIdx = i;
                        break;
                    }
                }
                if (evictIdx < 0 && !isAllowedEvent) {
                    updateNetStatsHeader();
                    return true;
                }
                if (evictIdx < 0) evictIdx = 0;
                const QString evicted = domainOrder_.takeAt(evictIdx);
                domainStats_.remove(evicted);
            }
            domainOrder_.append(domain);
        }
        // ALLOW et FLOW sont cumulatifs par domaine : conserver la dernière valeur sans sommer les doublons.
        const auto prev = domainStats_.value(domain);
        const quint64 newSent = (std::max)(prev.sent, sent);
        const quint64 newRecv = (std::max)(prev.recv, recv);
        domainStats_[domain] = DomainStats{label, newSent, newRecv, prev.isAllowed || isAllowedEvent};

        quint64 totalSent = 0, totalRecv = 0;
        for (auto it = domainStats_.cbegin(); it != domainStats_.cend(); ++it) {
            totalSent += it.value().sent;
            totalRecv += it.value().recv;
        }
        if (netGraph_) {
            const quint64 dSent = (totalSent >= lastTotalSent_) ? (totalSent - lastTotalSent_) : 0;
            const quint64 dRecv = (totalRecv >= lastTotalRecv_) ? (totalRecv - lastTotalRecv_) : 0;
            if (dSent > 0 || dRecv > 0) netGraph_->addDelta(dSent, dRecv);
        }
        lastTotalSent_ = totalSent;
        lastTotalRecv_ = totalRecv;
        updateNetStatsHeader();
        renderNetLog();
        return true;
    }

    void renderNetLog() {
        QStringList lines;
        lines.reserve(domainOrder_.size());
        for (const QString& dom : domainOrder_) {
            const auto& st = domainStats_[dom];
            lines.append(QStringLiteral("%1  %2  —  %3 o envoyés / %4 o reçus")
                .arg(st.lastDecision, dom).arg(st.sent).arg(st.recv));
        }
        netLog_->setPlainText(lines.join(QLatin1Char('\n')));
    }

    void handleStdoutLine(const QByteArray& line) {
        if (line == "READY") {
            if (!ready_) {
                ready_ = true;
                if (startTimer_) startTimer_->stop();
                if (!stopping_) {
                    setStatus("running", activeAllowedCount_ > 0
                        ? QStringLiteral("Session active (écran privé, HTTPS 443 limité à %1 domaine(s)).").arg(activeAllowedCount_)
                        : QStringLiteral("Application active dans l'écran privé (réseau coupé, session temporaire)."));
                }
            }
        } else {
            parseNetworkEventLine(line);
        }
    }

    void processStdoutChunk(const QByteArray& chunk) {
        if (chunk.isEmpty()) return;
        int pos = 0;
        while (pos < chunk.size()) {
            const int nl = chunk.indexOf('\n', pos);
            if (nl < 0) {
                const QByteArray tail = chunk.mid(pos);
                if (stdoutBuf_.size() < kMaxStdoutBuf) {
                    stdoutBuf_.append(tail.left(kMaxStdoutBuf - stdoutBuf_.size()));
                }
                break;
            }
            QByteArray line;
            if (!stdoutBuf_.isEmpty()) {
                line = stdoutBuf_;
                stdoutBuf_.clear();
                if (line.size() < kMaxStdoutBuf) {
                    line.append(chunk.mid(pos, nl - pos).left(kMaxStdoutBuf - line.size()));
                }
            } else {
                line = chunk.mid(pos, nl - pos);
            }
            pos = nl + 1;
            if (!line.isEmpty() && line.endsWith('\r')) {
                line.chop(1);
            }
            handleStdoutLine(line);
        }
    }

    void startApp() {
        if (active_) return;
#if !defined(Q_OS_LINUX)
        setStatus("error", QStringLiteral("Indisponible hors Linux."));
        updateControls();
        return;
#else
        if (appChoice_->count() <= 0 || appChoice_->currentIndex() < 0) {
            setStatus("error", QStringLiteral("Choisissez d'abord une application via Parcourir…"));
            updateControls();
            return;
        }
        const QString selected = appChoice_->currentData().toString();
        QString canon;
        if (!validateCustomElfPath(selected, canon)) {
            setStatus("error", QStringLiteral(
                "Exécutable refusé : fichier ELF exécutable requis sous /usr, /opt ou dossier personnel."));
            updateControls();
            return;
        }
        const QString launchArg = canon;
        const QString appKey = isFirefoxCanonical(canon)
            ? QString::fromLatin1(kFirefoxAppKey)
            : QString::fromLatin1(kCustomAppKey);

        const QString screenVal = screenCombo_->currentData().toString();
        if (screenVal != QStringLiteral("1024x700") &&
            screenVal != QStringLiteral("1280x800") &&
            screenVal != QStringLiteral("1600x900")) {
            setStatus("error", QStringLiteral("Taille d'écran non autorisée."));
            updateControls();
            return;
        }

        const bool useProxy = route_->currentData().toString() == QStringLiteral("socks5");
        if (useProxy && (proxy_->text().trimmed().isEmpty() ||
                         netModeCombo_->currentData().toString() != QStringLiteral("allowlist"))) {
            setStatus("error", QStringLiteral("Indiquez le proxy au format IPv4:port. Aucun lancement direct."));
            return;
        }
        QStringList allowDomains;
        const bool isCustomProxyTarget = !isFirefoxCanonical(launchArg);
        const bool allowMode = (netModeCombo_->currentData().toString() == QStringLiteral("allowlist"));
        if (allowMode) {
            if (allowList_->count() < 1 || allowList_->count() > kMaxAllowedDomains) {
                setStatus("error", QStringLiteral("Ajoutez entre 1 et 16 domaines publics ou utilisez le mode réseau coupé."));
                updateControls();
                return;
            }
            for (int i = 0; i < allowList_->count(); ++i) {
                QString norm;
                if (!isValidPublicDomain(allowList_->item(i)->text(), norm)) {
                    setStatus("error", QStringLiteral("Liste de domaines invalide : lancement refusé."));
                    updateControls();
                    return;
                }
                allowDomains.append(norm);
            }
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

        clearNetLog();
        active_ = true;
        stopping_ = false;
        ready_ = false;
        activeAppKey_ = appKey;
        activeAllowedCount_ = allowDomains.size();
        stdoutBuf_.clear();
        tempDir_ = std::move(tmp);
        proc_ = std::make_unique<QProcess>();
        proc_->setWorkingDirectory(tempDir_->path());

        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.remove(QStringLiteral("ANTYX_SOCKS5"));
        if (useProxy) env.insert(QStringLiteral("ANTYX_SOCKS5"), proxy_->text().trimmed());
        env.remove(QStringLiteral("ANTYX_ALLOW"));
        env.remove(QStringLiteral("ANTYX_PROXY_APP"));
        env.insert(QStringLiteral("ANTYX_SCREEN"), screenVal);
        if (!allowDomains.isEmpty()) {
            env.insert(QStringLiteral("ANTYX_ALLOW"), allowDomains.join(QLatin1Char(',')));
            if (isCustomProxyTarget) {
                env.insert(QStringLiteral("ANTYX_PROXY_APP"), launchArg);
            }
        }
        proc_->setProcessEnvironment(env);
        proc_->setStandardInputFile(QProcess::nullDevice());

        startTimer_ = std::make_unique<QTimer>();
        startTimer_->setSingleShot(true);
        connect(startTimer_.get(), &QTimer::timeout, this, [this] {
            if (!active_ || ready_) return;
            cleanup(false);
            clearSessionAuthorizations();
            setStatus("error", QStringLiteral("Échec du démarrage dans la boîte (délai dépassé)."));
            updateControls();
        });

        if (activeAllowedCount_ > 0) {
            graphTimer_ = std::make_unique<QTimer>();
            connect(graphTimer_.get(), &QTimer::timeout, this, [this] {
                if (active_ && netGraph_) netGraph_->advanceSecond();
            });
            graphTimer_->start(1000);
        }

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
                clearSessionAuthorizations();
                setStatus("error", QStringLiteral("Impossible de démarrer le moteur graphique."));
                updateControls();
            }
        });

        connect(proc_.get(), &QProcess::finished, this, [this, useProxy](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!active_) return;
            if (proc_) {
                processStdoutChunk(proc_->readAllStandardOutput());
            }
            const bool userStopped = stopping_;
            cleanup(false);
            clearSessionAuthorizations();
            if (userStopped) {
                setStatus("stopped", QStringLiteral("Application arrêtée (session temporaire et autorisations effacées)."));
            } else if (exitStatus == QProcess::NormalExit && exitCode == 0) {
                setStatus("stopped", QStringLiteral("Application fermée normalement (session temporaire et autorisations effacées)."));
            } else {
                setStatus("error", useProxy
                    ? QStringLiteral("Session refusée ou interrompue. Vérifiez le proxy SOCKS5. Aucun repli direct.")
                    : QStringLiteral("Lancement refusé ou interrompu."));
            }
            updateControls();
        });

        setStatus("starting", activeAllowedCount_ > 0
            ? QStringLiteral("Démarrage dans l'écran privé (HTTPS 443 limité à %1 domaine(s))...").arg(activeAllowedCount_)
            : QStringLiteral("Démarrage dans l'écran privé (réseau coupé, session temporaire)..."));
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
        activeAllowedCount_ = 0;
        activeAppKey_.clear();
        stdoutBuf_.clear();
        for (auto* tptr : {&startTimer_, &killTimer_, &graphTimer_}) {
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
