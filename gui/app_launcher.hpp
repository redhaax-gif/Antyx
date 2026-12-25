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
        setFixedHeight(68);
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

        // Ligne médiane de grille.
        p.setPen(QPen(QColor(QStringLiteral("#1b2a2e")), 1, Qt::DashLine));
        p.drawLine(padL, padT + gh / 2, padL + gw, padT + gh / 2);

        // Légende et échelle compacte.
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
        if (b >= 1024ULL * 1024ULL) return QStringLiteral("%1 Mio").arg(static_cast<double>(b) / (1024.0 * 1024.0), 0, 'f', 1);
        if (b >= 1024ULL) return QStringLiteral("%1 Kio").arg(static_cast<double>(b) / 1024.0, 0, 'f', 1);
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
        resize(620, 620);
        setMinimumSize(520, 420);
        setMaximumHeight(680);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(14, 12, 14, 12);
        root->setSpacing(7);

        auto* header = new QLabel(QStringLiteral("Application graphique isolée"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);

        auto* badge = new QLabel(
            QStringLiteral("Écran privé  •  Réseau coupé par défaut  •  Session temporaire  •  Dossier personnel bloqué"), this);
        badge->setTextFormat(Qt::PlainText);
        badge->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(badge);

        auto* notice = new QLabel(
            QStringLiteral("Aucun paramètre libre. Les fichiers créés disparaissent à la fermeture."), this);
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

        auto* optRow = new QHBoxLayout();
        optRow->setSpacing(8);
        auto* screenLbl = new QLabel(QStringLiteral("Écran :"), this);
        screenCombo_ = new QComboBox(this);
        screenCombo_->setObjectName(QStringLiteral("appScreen"));
        screenCombo_->addItem(QStringLiteral("1024 × 700"), QStringLiteral("1024x700"));
        screenCombo_->addItem(QStringLiteral("1280 × 800"), QStringLiteral("1280x800"));
        screenCombo_->addItem(QStringLiteral("1600 × 900"), QStringLiteral("1600x900"));

        auto* netLbl = new QLabel(QStringLiteral("Réseau :"), this);
        netModeCombo_ = new QComboBox(this);
        netModeCombo_->setObjectName(QStringLiteral("appNetworkMode"));
        netModeCombo_->addItem(QStringLiteral("Réseau coupé"), QStringLiteral("offline"));
        netModeCombo_->addItem(QStringLiteral("Domaines HTTPS autorisés (443)"), QStringLiteral("allowlist"));
        optRow->addWidget(screenLbl);
        optRow->addWidget(screenCombo_);
        optRow->addWidget(netLbl);
        optRow->addWidget(netModeCombo_, 1);
        root->addLayout(optRow);

        netSummary_ = new QLabel(this);
        netSummary_->setObjectName(QStringLiteral("appNetSummary"));
        netSummary_->setTextFormat(Qt::PlainText);
        netSummary_->setWordWrap(true);
        netSummary_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(netSummary_);

        allowBox_ = new QWidget(this);
        allowBox_->setObjectName(QStringLiteral("appAllowSection"));
        auto* allowCol = new QVBoxLayout(allowBox_);
        allowCol->setContentsMargins(0, 0, 0, 0);
        allowCol->setSpacing(6);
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
        root->addWidget(allowBox_);

        auto* btnRow = new QHBoxLayout();
        btnRow->setSpacing(10);
        startBtn_ = new QPushButton(QStringLiteral("Démarrer"), this);
        startBtn_->setObjectName(QStringLiteral("appStart"));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("appStop"));
        stopBtn_->setEnabled(false);
        reviewRulesBtn_ = new QPushButton(QStringLiteral("Revoir les règles"), this);
        reviewRulesBtn_->setObjectName(QStringLiteral("appReviewRules"));
        btnRow->addWidget(startBtn_);
        btnRow->addWidget(stopBtn_);
        btnRow->addWidget(reviewRulesBtn_);
        btnRow->addStretch();
        root->addLayout(btnRow);

        auto* logLbl = new QLabel(QStringLiteral("Activité réseau observée (par domaine) :"), this);
        logLbl->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(logLbl);

        netStatsLabel_ = new QLabel(this);
        netStatsLabel_->setObjectName(QStringLiteral("appNetStats"));
        netStatsLabel_->setTextFormat(Qt::PlainText);
        netStatsLabel_->setStyleSheet(QStringLiteral("color: #ece6d8; font-size: 12px; font-weight: 600;"));
        root->addWidget(netStatsLabel_);

        netGraph_ = new TrafficGraphWidget(this);
        root->addWidget(netGraph_);
        updateNetStatsHeader();

        netLog_ = new QPlainTextEdit(this);
        netLog_->setObjectName(QStringLiteral("appNetLog"));
        netLog_->setReadOnly(true);
        netLog_->setMinimumHeight(105);
        netLog_->setPlaceholderText(QStringLiteral("Aucune activité réseau observée."));
        root->addWidget(netLog_, 1);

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

        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QComboBox, QPushButton, QLineEdit, QListWidget, QPlainTextEdit { background: #162327; color: #ece6d8; border: 1px solid #2c4147; padding: 4px 8px; }"
            "QComboBox:focus, QPushButton:hover, QLineEdit:focus { border-color: #efb16b; }"
            "QPushButton:disabled, QComboBox:disabled, QLineEdit:disabled { color: #6e7f83; border-color: #223338; }"
            "QPlainTextEdit { background: #10191c; font-family: monospace; font-size: 12px; }"));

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
            setStatus("idle", QStringLiteral("Prêt — réseau coupé par défaut, session temporaire."));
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
        return parseNetworkEventLine(line);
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
        QDialog::closeEvent(e);
    }

    void reject() override {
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
    QComboBox* netModeCombo_ = nullptr;
    QWidget* allowBox_ = nullptr;
    QLineEdit* domainInput_ = nullptr;
    QPushButton* domainAddBtn_ = nullptr;
    QPushButton* domainEditBtn_ = nullptr;
    QPushButton* domainRemoveBtn_ = nullptr;
    QPushButton* domainClearBtn_ = nullptr;
    QListWidget* allowList_ = nullptr;
    QLabel* netSummary_ = nullptr;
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
        QString ffElf;
        if (detectFirefoxElf(ffElf)) {
            appChoice_->addItem(QStringLiteral("Firefox (navigateur)"), ffElf);
        }
#endif
    }

    static bool isSupportedAppId(const QString& id) {
        return id == QStringLiteral("xclock") || id == QStringLiteral("xcalc") ||
               id == QStringLiteral("xeyes") || id == QStringLiteral("xedit");
    }

    static bool isFirefoxCanonical(const QString& target) {
        return target == QString::fromLatin1(kFirefoxElfPath);
    }

    bool isFirefoxSelected() const {
        return appChoice_ && isFirefoxCanonical(appChoice_->currentData().toString());
    }

    bool isCustomElfSelected() const {
        if (!appChoice_) return false;
        const QString data = appChoice_->currentData().toString();
        return data.startsWith(QLatin1Char('/')) && !isFirefoxCanonical(data);
    }

    bool isNetworkCapableSelected() const {
        return isFirefoxSelected() || isCustomElfSelected();
    }

    void clearSessionAuthorizations() {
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
            QStringLiteral("Domaines bloqués : %1  •  Connexions autorisées : %2  •  Cumul ↑ %3 o / ↓ %4 o")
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
        const bool hasChoice = appChoice_->count() > 0;
        const bool isFf = isFirefoxSelected();
        const bool isCustom = isCustomElfSelected();
        const bool netCapable = isFf || isCustom;
        if (!netCapable && !active_ && netModeCombo_->currentIndex() != 0) {
            netModeCombo_->setCurrentIndex(0);
        }
        const bool allowMode = netCapable && (netModeCombo_->currentData().toString() == QStringLiteral("allowlist"));

        appChoice_->setEnabled(hasChoice && !active_);
        browseBtn_->setEnabled(!active_);
        screenCombo_->setEnabled(!active_);
        netModeCombo_->setEnabled(netCapable && !active_);
        allowBox_->setVisible(allowMode);
        const bool hasRow = allowList_->currentRow() >= 0;
        domainInput_->setEnabled(allowMode && !active_);
        domainAddBtn_->setEnabled(allowMode && !active_ && allowList_->count() < kMaxAllowedDomains);
        domainEditBtn_->setEnabled(allowMode && !active_ && hasRow);
        domainRemoveBtn_->setEnabled(allowMode && !active_ && hasRow);
        domainClearBtn_->setEnabled(allowMode && !active_ && allowList_->count() > 0);
        allowList_->setEnabled(allowMode && !active_);
        reviewRulesBtn_->setVisible(netCapable);
        reviewRulesBtn_->setEnabled(netCapable && !active_);

        startBtn_->setEnabled(hasChoice && !active_);
        stopBtn_->setEnabled(active_ && !stopping_);

        const bool showNetViz = allowMode || (active_ && activeAllowedCount_ > 0);
        if (netStatsLabel_) netStatsLabel_->setVisible(showNetViz);
        if (netGraph_) netGraph_->setVisible(showNetViz);

        if (allowMode && isCustom) {
            netSummary_->setText(QStringLiteral(
                "Proxy HTTPS compatible requis • aucun accès direct • DNS hôte et IP publique visibles • "
                "TCP 443 filtré par nom CONNECT, sans inspection de contenu • Entrées externes bloquées, réponses permises (%1/%2). Réinitialisé après arrêt.")
                .arg(allowList_->count()).arg(kMaxAllowedDomains));
        } else if (allowMode) {
            netSummary_->setText(QStringLiteral(
                "DNS hôte et IP publique visibles • TCP 443 filtré par nom CONNECT, sans inspection de contenu • "
                "Entrées externes bloquées, réponses permises (%1/%2). Réinitialisé après arrêt.")
                .arg(allowList_->count()).arg(kMaxAllowedDomains));
        } else {
            netSummary_->setText(QStringLiteral(
                "Réseau coupé : aucune connexion sortante ni entrante. Les autorisations ne persistent pas entre sessions."));
        }
#else
        appChoice_->setEnabled(false);
        browseBtn_->setEnabled(false);
        screenCombo_->setEnabled(false);
        netModeCombo_->setEnabled(false);
        allowBox_->setVisible(false);
        if (netStatsLabel_) netStatsLabel_->setVisible(false);
        if (netGraph_) netGraph_->setVisible(false);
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
            setStatus("idle", QStringLiteral("Prêt — réseau coupé par défaut, session temporaire."));
        } else {
            setStatus("error", QStringLiteral(
                "Aucune application par défaut détectée. Utilisez Parcourir… pour choisir un exécutable ELF."));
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

        QString domain;
        const QString rawDom = QString::fromLatin1(parts[2]).trimmed().toLower();
        if (rawDom.isEmpty() || rawDom.size() > 253) return false;
        for (const QChar ch : rawDom) {
            const ushort u = ch.unicode();
            if (u < 0x21 || u > 0x7e) return false;
        }
        domain = rawDom;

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
        // ALLOW et FLOW sont cumulatifs par domaine : conserver la derniere valeur sans sommer les doublons.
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
            appKey = isFirefoxCanonical(canon)
                ? QString::fromLatin1(kFirefoxAppKey)
                : QString::fromLatin1(kCustomAppKey);
        }

        const QString screenVal = screenCombo_->currentData().toString();
        if (screenVal != QStringLiteral("1024x700") &&
            screenVal != QStringLiteral("1280x800") &&
            screenVal != QStringLiteral("1600x900")) {
            setStatus("error", QStringLiteral("Taille d'écran non autorisée."));
            updateControls();
            return;
        }

        QStringList allowDomains;
        const bool isCustomProxyTarget = !isSupportedAppId(selected) && !isFirefoxCanonical(launchArg);
        const bool allowMode = !isSupportedAppId(selected)
            && netModeCombo_->currentData().toString() == QStringLiteral("allowlist");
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

        connect(proc_.get(), &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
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
                setStatus("error", QStringLiteral("Lancement refusé ou interrompu."));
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
