#pragma once

#include <QSysInfo>
#include <QtWidgets>

#include "app_launcher.hpp"
#include "audit_dialog.hpp"
#include "diagnostic.hpp"
#include "privacy_dialog.hpp"
#include "sandboxie_diag.hpp"
#if defined(Q_OS_WIN)
#include "sandboxie_launch.hpp"
#endif

class AntyxWindow : public QMainWindow {
public:
    explicit AntyxWindow(QWidget* parent = nullptr) : QMainWindow(parent) {
        setWindowTitle(QStringLiteral("Antyx"));
        setWindowIcon(QIcon(QStringLiteral(":/shield.png")));
#if defined(Q_OS_LINUX)
        resize(780, 570);
        setMinimumSize(620, 520);
#else
        resize(1100, 740);
        setMinimumSize(780, 520);
#endif
        buildIcons();
        applyStyle();
        setupChrome();
        setupCentralUi();
        connectSignals();
        refreshRealState();
    }

    ~AntyxWindow() override {
        if (appDialog_) appDialog_->setStateObserver({});
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        diag_.stop();
        if (appDialog_) {
            appDialog_->stopAndCleanupSync();
            appDialog_->close();
        }
        if (privacyDialog_) {
            privacyDialog_->stopSync();
            privacyDialog_->close();
        }
        if (auditDialog_) {
            auditDialog_->stopSync();
            auditDialog_->close();
        }
#if defined(Q_OS_WIN)
        if (auto* sbieDlg = findChild<QDialog*>(QStringLiteral("sandboxieLauncher"))) {
            sbieDlg->close();
        }
#endif
        QMainWindow::closeEvent(e);
    }

private:
    QTabWidget* mainTabs_ = nullptr;
    QTreeWidget* boxes_ = nullptr;
    QLineEdit* search_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QPlainTextEdit* journal_ = nullptr;
    QLabel *sessionBadge_ = nullptr, *permissionsSummary_ = nullptr;
    QPushButton* primaryLaunchBtn_ = nullptr;
    QLabel *detailTitle_ = nullptr, *detailType_ = nullptr, *detailState_ = nullptr;
    QLabel *detailNet_ = nullptr, *detailInfo_ = nullptr, *statusSummary_ = nullptr;
    QAction *launchBoxAct_ = nullptr, *refreshAct_ = nullptr;
    QAction *isolationCheckAct_ = nullptr, *privacyCheckAct_ = nullptr, *auditCenterAct_ = nullptr, *sandboxieStatusAct_ = nullptr;
    AppLauncherDialog* appDialog_ = nullptr;
    PrivacyCheckDialog* privacyDialog_ = nullptr;
    AuditCenterDialog* auditDialog_ = nullptr;
    QIcon cubeIcon_, winIcon_, greenDot_, grayDot_;
    LinuxIsolationDiagnostic diag_{this};
    QString liveAppId_;
    QString liveSessionState_ = QStringLiteral("idle");
    int liveAllowedDomains_ = 0;

    template <typename Fn>
    static QIcon paintIcon(int size, Fn&& draw) {
        QPixmap pm(size, size);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing, true);
        draw(p);
        return QIcon(pm);
    }

    void buildIcons() {
        cubeIcon_ = paintIcon(20, [](QPainter& p) {
            p.setPen(QPen(QColor(QStringLiteral("#efb16b")), 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            const QPolygonF hex({{10, 2.5}, {17, 6.2}, {17, 13.8}, {10, 17.5}, {3, 13.8}, {3, 6.2}});
            p.drawPolygon(hex);
            p.drawLine(QPointF(3, 6.2), QPointF(10, 10));
            p.drawLine(QPointF(17, 6.2), QPointF(10, 10));
            p.drawLine(QPointF(10, 10), QPointF(10, 17.5));
        });
        winIcon_ = paintIcon(20, [](QPainter& p) {
            p.setPen(QPen(QColor(QStringLiteral("#efb16b")), 1.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawRoundedRect(QRectF(3, 4, 14, 12), 2.0, 2.0);
            p.drawLine(QPointF(3, 7.5), QPointF(17, 7.5));
        });
        auto makeDot = [](const char* colorHex) {
            return paintIcon(16, [colorHex](QPainter& p) {
                p.setPen(Qt::NoPen);
                p.setBrush(QColor(QString::fromLatin1(colorHex)));
                p.drawEllipse(QRectF(3.5, 3.5, 9.0, 9.0));
            });
        };
        greenDot_ = makeDot("#78d66b");
        grayDot_ = makeDot("#9b988e");
    }

    void applyStyle() {
        setStyleSheet(QStringLiteral(
            "QMainWindow, QWidget { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QMenuBar, QStatusBar { background: #10191c; color: #b7c2c4; }"
            "QMenuBar { border-bottom: 1px solid #223338; padding: 2px 6px; color: #ece6d8; }"
            "QMenuBar::item { padding: 4px 10px; background: transparent; }"
            "QMenuBar::item:selected, QMenu::item:selected, QTreeWidget::item:selected { background: #204945; color: #ece6d8; }"
            "QMenu { background: #162327; border: 1px solid #293d42; } QMenu::item { padding: 5px 22px; }"
            "QMenu::item:disabled, QPushButton:disabled { color: #6e7f83; border-color: #223338; }"
            "QWidget#homeBanner { background: #162327; border-bottom: 1px solid #223338; }"
            "QWidget#homeBanner QLabel { background: transparent; }"
            "QPushButton { background: #1a2a2f; color: #ece6d8; border: 1px solid #2c4147; padding: 6px 12px; font-weight: 500; }"
            "QPushButton:hover { background: #20343a; border-color: #efb16b; }"
            "QPushButton#primaryLaunch { background: #204945; color: #ece6d8; border: 1px solid #efb16b; font-weight: 600; padding: 7px 16px; }"
            "QPushButton#primaryLaunch:hover { background: #285c57; }"
            "QLineEdit { background: #10191c; color: #ece6d8; border: 1px solid #2c4147; padding: 5px 8px; }"
            "QLineEdit:focus { border-color: #efb16b; }"
            "QTreeWidget { background: #131e21; border: 1px solid #1e2e33; outline: 0; }"
            "QTreeWidget::item { height: 32px; padding: 0px 8px; border-bottom: 1px solid #1b2a2e; }"
            "QHeaderView::section { background: #162327; color: #c8c2b4; border: none; border-bottom: 1px solid #26383d; border-right: 1px solid #1d2d31; padding: 5px 8px; font-weight: 600; }"
            "QTabWidget::pane { border: none; border-top: 1px solid #223338; background: #131e21; }"
            "QTabBar::tab { background: transparent; color: #9fb0b4; padding: 7px 16px; border-bottom: 2px solid transparent; }"
            "QTabBar::tab:selected { color: #ece6d8; border-bottom: 2px solid #efb16b; font-weight: 600; }"
            "QTabBar::tab:hover { color: #ece6d8; }"
            "QScrollArea { background: #131e21; border: none; }"
            "QPlainTextEdit { background: #10191c; color: #d8d2c4; border: 1px solid #1e2e33; padding: 8px; font-family: monospace; font-size: 12px; }"
            "QSplitter::handle { background: #223338; height: 2px; }"
            "QStatusBar { border-top: 1px solid #223338; } QStatusBar::item { border: none; }"
            "QStatusBar QLabel { background: transparent; }"));
    }

    void setupChrome() {
        auto mkAct = [this](const char* id, const QString& label, const QString& tip, bool on) {
            auto* a = new QAction(label, this);
            a->setObjectName(QString::fromLatin1(id));
            a->setToolTip(tip);
            a->setEnabled(on);
            return a;
        };

#if defined(Q_OS_LINUX)
        const bool launchAvail = true;
        const QString launchTip = QStringLiteral("Afficher le lanceur isolé (Firefox détecté ou exécutable ELF via Parcourir).");
        const bool linuxDiagAvail = true;
        const QString diagTip = QStringLiteral("Exécuter le diagnostic d'isolation Linux en arrière-plan.");
#elif defined(Q_OS_WIN)
        const bool launchAvail = true;
        const QString launchTip = QStringLiteral("Ouvrir le lanceur Sandboxie Windows (boîte existante, VPN RAS, Sandboxie-Plus).");
        const bool linuxDiagAvail = false;
        const QString diagTip = QStringLiteral("Disponible uniquement sous Linux.");
#else
        const bool launchAvail = false;
        const QString launchTip = QStringLiteral("Disponible uniquement sous Linux ou Windows.");
        const bool linuxDiagAvail = false;
        const QString diagTip = QStringLiteral("Disponible uniquement sous Linux.");
#endif

#if defined(Q_OS_WIN)
        const bool winDiagAvail = true;
        const QString sbieTip = QStringLiteral("Vérifier en lecture seule l'état des services Sandboxie (SbieSvc / SbieDrv).");
#else
        const bool winDiagAvail = false;
        const QString sbieTip = QStringLiteral("Disponible uniquement sous Windows.");
#endif

        launchBoxAct_ = mkAct("launchBox", QStringLiteral("Lancer en boîte"), launchTip, launchAvail);
        refreshAct_ = mkAct("refreshState", QStringLiteral("Actualiser"),
            QStringLiteral("Actualiser l'état réel détecté sur la machine."), true);
        isolationCheckAct_ = mkAct("isolationCheck", QStringLiteral("Tester l’isolation Linux"), diagTip, linuxDiagAvail);
        privacyCheckAct_ = mkAct("privacyCheck", QStringLiteral("Tester la confidentialité"),
            linuxDiagAvail
                ? QStringLiteral("Exécuter le contrôle local hors ligne de confidentialité Firefox et choisir un test externe facultatif.")
                : QStringLiteral("Disponible uniquement sous Linux."),
            linuxDiagAvail);
        auditCenterAct_ = mkAct("auditCenter", QStringLiteral("Centre d’audit"),
            linuxDiagAvail
                ? QStringLiteral("Ouvrir le centre d’audit Linux (rapide, complet, approfondi, comparaison et export).")
                : QStringLiteral("Disponible uniquement sous Linux."),
            linuxDiagAvail);
        sandboxieStatusAct_ = mkAct("sandboxieStatus", QStringLiteral("Diagnostic Sandboxie"), sbieTip, winDiagAvail);

        menuBar()->addMenu(QStringLiteral("Fichier"))->addAction(QStringLiteral("Quitter"), this, &QWidget::close);
        menuBar()->addMenu(QStringLiteral("Affichage"))->addAction(refreshAct_);

        auto* toolsMenu = menuBar()->addMenu(QStringLiteral("Outils"));
        toolsMenu->addAction(launchBoxAct_);
        toolsMenu->addSeparator();
        toolsMenu->addAction(auditCenterAct_);
        toolsMenu->addAction(isolationCheckAct_);
        toolsMenu->addAction(privacyCheckAct_);
        toolsMenu->addAction(sandboxieStatusAct_);
        toolsMenu->addSeparator();
        toolsMenu->addAction(QStringLiteral("Effacer le journal"), this, [this] { journal_->clear(); });

        menuBar()->addMenu(QStringLiteral("Aide"))->addAction(QStringLiteral("À propos d'Antyx"), this, [this] {
            QMessageBox::information(this, QStringLiteral("À propos d'Antyx"),
                QStringLiteral("Antyx — Lancement isolé et diagnostic.\n"
                               "Linux : confinement Bubblewrap + Xephyr (Firefox ou exécutable ELF choisi).\n"
                               "Windows : lancement via Sandboxie-Plus et diagnostic lecture seule."));
        });

        statusSummary_ = new QLabel(this);
        statusSummary_->setTextFormat(Qt::PlainText);
        statusSummary_->setContentsMargins(6, 0, 6, 0);
        statusBar()->addWidget(statusSummary_);
        const QString osName = QSysInfo::prettyProductName().trimmed();
        auto* plat = new QLabel(osName.isEmpty() ? QStringLiteral("Antyx") : osName, this);
        plat->setObjectName(QStringLiteral("platformLabel"));
        plat->setTextFormat(Qt::PlainText);
        plat->setStyleSheet(QStringLiteral("color: #efb16b; padding: 0 8px;"));
        statusBar()->addPermanentWidget(plat);
    }

    QWidget* createDetailsPage(QWidget* parent) {
        auto* details = new QWidget(parent);
        details->setObjectName(QStringLiteral("detailsPage"));
        auto* info = new QVBoxLayout(details);
        info->setContentsMargins(16, 10, 16, 10);
        info->setSpacing(8);

        detailTitle_ = new QLabel(details);
        detailTitle_->setObjectName(QStringLiteral("detailTitle"));
        detailTitle_->setTextFormat(Qt::PlainText);
        detailTitle_->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        detailTitle_->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        info->addWidget(detailTitle_);

        auto* grid = new QGridLayout();
        grid->setContentsMargins(0, 0, 0, 0);
        grid->setHorizontalSpacing(22);
        grid->setVerticalSpacing(5);
        auto addPair = [details, grid](int r, int c, const QString& k) {
            auto* kl = new QLabel(k, details);
            kl->setStyleSheet(QStringLiteral("color: #9fb0b4;"));
            auto* vl = new QLabel(QStringLiteral("—"), details);
            vl->setTextFormat(Qt::PlainText);
            grid->addWidget(kl, r, c);
            grid->addWidget(vl, r, c + 1);
            return vl;
        };
        detailType_ = addPair(0, 0, QStringLiteral("Type"));
        detailState_ = addPair(1, 0, QStringLiteral("État"));
        detailNet_ = addPair(0, 2, QStringLiteral("Réseau"));
        detailInfo_ = addPair(1, 2, QStringLiteral("Périmètre"));
        grid->setColumnMinimumWidth(1, 150);
        grid->setColumnStretch(4, 1);
        info->addLayout(grid);
        info->addStretch();
        return details;
    }

    void setupCentralUi() {
        auto* rootWidget = new QWidget(this);
        auto* rootLayout = new QVBoxLayout(rootWidget);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);

        // Petit bandeau Antyx avec icône et statut réel.
        auto* banner = new QWidget(rootWidget);
        banner->setObjectName(QStringLiteral("homeBanner"));
        auto* bannerRow = new QHBoxLayout(banner);
        bannerRow->setContentsMargins(14, 10, 14, 10);
        bannerRow->setSpacing(12);

        auto* shieldLbl = new QLabel(banner);
        shieldLbl->setFixedSize(28, 28);
        if (QPixmap px(QStringLiteral(":/shield.png")); !px.isNull()) {
            shieldLbl->setPixmap(px.scaled(26, 26, Qt::KeepAspectRatio, Qt::SmoothTransformation));
        }
        bannerRow->addWidget(shieldLbl);

        auto* statusCol = new QVBoxLayout();
        statusCol->setSpacing(2);
        sessionBadge_ = new QLabel(banner);
        sessionBadge_->setObjectName(QStringLiteral("sessionBadge"));
        sessionBadge_->setTextFormat(Qt::PlainText);
        sessionBadge_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #ece6d8;"));
        permissionsSummary_ = new QLabel(banner);
        permissionsSummary_->setObjectName(QStringLiteral("permissionsSummary"));
        permissionsSummary_->setTextFormat(Qt::PlainText);
        permissionsSummary_->setStyleSheet(QStringLiteral("font-size: 12px; color: #9fb0b4;"));
        statusCol->addWidget(sessionBadge_);
        statusCol->addWidget(permissionsSummary_);
        bannerRow->addLayout(statusCol, 1);

#if defined(Q_OS_LINUX)
        rootLayout->addWidget(banner);

        mainTabs_ = new QTabWidget(rootWidget);
        mainTabs_->setObjectName(QStringLiteral("mainTabs"));

        // Onglet 1 : Lancer (AppLauncherDialog intégré directement en Qt::Widget avec scroll).
        auto* launchScroll = new QScrollArea(mainTabs_);
        launchScroll->setWidgetResizable(true);
        launchScroll->setFrameShape(QFrame::NoFrame);
        appDialog_ = new AppLauncherDialog(launchScroll);
        appDialog_->setWindowFlags(Qt::Widget);
        appDialog_->setMaximumHeight(QWIDGETSIZE_MAX);
        appDialog_->setStateObserver([this](const QString& appId, const QString& state, int allowedDomains) {
            if (liveAppId_ == appId && liveSessionState_ == state && liveAllowedDomains_ == allowedDomains) {
                return;
            }
            liveAppId_ = appId;
            liveSessionState_ = state;
            liveAllowedDomains_ = allowedDomains;
            if (boxes_) refreshRealState();
        });
        launchScroll->setWidget(appDialog_);
        appDialog_->show();

        // Onglet 2 : Journal et diagnostic (vue compacte sans tableau vide géant).
        auto* activityPage = new QWidget(mainTabs_);
        auto* actLayout = new QVBoxLayout(activityPage);
        actLayout->setContentsMargins(14, 12, 14, 12);
        actLayout->setSpacing(8);

        auto* actTop = new QHBoxLayout();
        actTop->setSpacing(8);
        search_ = new QLineEdit(activityPage);
        search_->setObjectName(QStringLiteral("search"));
        search_->setPlaceholderText(QStringLiteral("Filtrer l'état…"));
        search_->setClearButtonEnabled(true);
        auto* auditBtn = new QPushButton(QStringLiteral("Centre d’audit"), activityPage);
        auditBtn->setObjectName(QStringLiteral("runAuditBtn"));
        connect(auditBtn, &QPushButton::clicked, this, [this] { auditCenterAct_->trigger(); });
        auto* diagBtn = new QPushButton(QStringLiteral("Tester l’isolation"), activityPage);
        diagBtn->setObjectName(QStringLiteral("runDiagBtn"));
        connect(diagBtn, &QPushButton::clicked, this, [this] { isolationCheckAct_->trigger(); });
        auto* privBtn = new QPushButton(QStringLiteral("Tester la confidentialité"), activityPage);
        privBtn->setObjectName(QStringLiteral("runPrivacyBtn"));
        connect(privBtn, &QPushButton::clicked, this, [this] { privacyCheckAct_->trigger(); });
        auto* refBtn = new QPushButton(QStringLiteral("Actualiser"), activityPage);
        connect(refBtn, &QPushButton::clicked, this, [this] { refreshRealState(); });
        actTop->addWidget(search_, 1);
        actTop->addWidget(auditBtn);
        actTop->addWidget(diagBtn);
        actTop->addWidget(privBtn);
        actTop->addWidget(refBtn);
        actLayout->addLayout(actTop);

        boxes_ = new QTreeWidget(activityPage);
        boxes_->setObjectName(QStringLiteral("boxes"));
        boxes_->setColumnCount(5);
        boxes_->setHeaderLabels({QStringLiteral("Session / Composant"), QStringLiteral("Type"),
            QStringLiteral("État"), QStringLiteral("Réseau"), QStringLiteral("Périmètre")});
        boxes_->setUniformRowHeights(true);
        boxes_->setIconSize(QSize(16, 16));
        boxes_->setSelectionMode(QAbstractItemView::SingleSelection);
        boxes_->setMaximumHeight(110);
        boxes_->header()->setStretchLastSection(false);
        boxes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        for (int c = 1; c < 5; ++c) {
            boxes_->header()->setSectionResizeMode(c, QHeaderView::Interactive);
            boxes_->setColumnWidth(c, c == 4 ? 220 : 105);
        }
        actLayout->addWidget(boxes_);

        auto* details = createDetailsPage(activityPage);
        details->setMaximumHeight(105);
        actLayout->addWidget(details);

        journal_ = new QPlainTextEdit(activityPage);
        journal_->setObjectName(QStringLiteral("journal"));
        journal_->setReadOnly(true);
        journal_->appendPlainText(QStringLiteral("Antyx prêt — état réel détecté."));
        actLayout->addWidget(journal_, 1);

        mainTabs_->addTab(launchScroll, QStringLiteral("Lancer"));
        mainTabs_->addTab(activityPage, QStringLiteral("Journal et diagnostic"));
        rootLayout->addWidget(mainTabs_, 1);
#else
        primaryLaunchBtn_ = new QPushButton(QStringLiteral("Lancer en boîte"), banner);
        primaryLaunchBtn_->setObjectName(QStringLiteral("primaryLaunch"));
        primaryLaunchBtn_->setEnabled(launchBoxAct_->isEnabled());
        primaryLaunchBtn_->setToolTip(launchBoxAct_->toolTip());
        bannerRow->addWidget(primaryLaunchBtn_);

        search_ = new QLineEdit(banner);
        search_->setObjectName(QStringLiteral("search"));
        search_->setPlaceholderText(QStringLiteral("Filtrer…"));
        search_->setClearButtonEnabled(true);
        search_->setFixedWidth(200);
        bannerRow->addWidget(search_);
        rootLayout->addWidget(banner);

        auto* splitter = new QSplitter(Qt::Vertical, rootWidget);
        boxes_ = new QTreeWidget(splitter);
        boxes_->setObjectName(QStringLiteral("boxes"));
        boxes_->setColumnCount(5);
        boxes_->setHeaderLabels({QStringLiteral("Composant"), QStringLiteral("Type"),
            QStringLiteral("État"), QStringLiteral("Réseau"), QStringLiteral("Périmètre")});
        boxes_->setUniformRowHeights(true);
        boxes_->setIconSize(QSize(18, 18));
        boxes_->setSelectionMode(QAbstractItemView::SingleSelection);
        boxes_->header()->setStretchLastSection(false);
        boxes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        for (int c = 1; c < 5; ++c) {
            boxes_->header()->setSectionResizeMode(c, QHeaderView::Interactive);
            boxes_->setColumnWidth(c, c == 4 ? 260 : 130);
        }

        tabs_ = new QTabWidget(splitter);
        auto* details = createDetailsPage(tabs_);
        journal_ = new QPlainTextEdit(tabs_);
        journal_->setObjectName(QStringLiteral("journal"));
        journal_->setReadOnly(true);
        journal_->appendPlainText(QStringLiteral("Antyx prêt — état réel détecté."));

        tabs_->addTab(details, QStringLiteral("Détails"));
        tabs_->addTab(journal_, QStringLiteral("Journal"));
        splitter->addWidget(boxes_);
        splitter->addWidget(tabs_);
        splitter->setSizes({440, 145});
        rootLayout->addWidget(splitter, 1);
#endif
        setCentralWidget(rootWidget);
    }

    QTreeWidgetItem* addTopItem(const QString& name, const QString& type, const QString& state,
                                const QString& net, const QString& detail, bool activeDot) {
        auto* item = new QTreeWidgetItem(boxes_, {name, type, state, net, detail});
        item->setIcon(0, cubeIcon_);
        item->setIcon(2, activeDot ? greenDot_ : grayDot_);
        auto f = item->font(0);
        f.setBold(true);
        item->setFont(0, f);
        return item;
    }

    static QString humanSessionState(const QString& state) {
        if (state == QStringLiteral("running")) return QStringLiteral("En cours");
        if (state == QStringLiteral("starting")) return QStringLiteral("Démarrage");
        if (state == QStringLiteral("stopped")) return QStringLiteral("Arrêté");
        if (state == QStringLiteral("error")) return QStringLiteral("Erreur");
        return QStringLiteral("Aucune session active");
    }

    void refreshRealState() {
        const QString prevName = boxes_->currentItem() ? boxes_->currentItem()->text(0) : QString();
        boxes_->clear();

#if defined(Q_OS_LINUX)
        const bool hasBwrap = QFileInfo(QStringLiteral("/usr/bin/bwrap")).isExecutable();
        const bool hasPy = QFileInfo(QStringLiteral("/usr/bin/python3")).isExecutable();
        const bool hasXephyr = QFileInfo(QStringLiteral("/usr/bin/Xephyr")).isExecutable();
        const bool hasXwininfo = QFileInfo(QStringLiteral("/usr/bin/xwininfo")).isExecutable();
        const bool engineReady = hasBwrap && hasPy && hasXephyr && hasXwininfo;
        const bool sessionRunning = (liveSessionState_ == QStringLiteral("running"));
        const bool sessionStarting = (liveSessionState_ == QStringLiteral("starting"));
        const QString sessionHuman = humanSessionState(liveSessionState_);

        if (!engineReady) {
            sessionBadge_->setText(QStringLiteral("Antyx — Prérequis manquants"));
            sessionBadge_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
            permissionsSummary_->setText(QStringLiteral(
                "Requis : Bubblewrap, Python 3, Xephyr, xwininfo. Aucun repli hors confinement."));
        } else if (sessionRunning) {
            sessionBadge_->setText(QStringLiteral("Antyx — Session en cours"));
            sessionBadge_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #78d66b;"));
            const QString netTxt = liveAllowedDomains_ > 0
                ? QStringLiteral("HTTPS 443 (%1 dom.)").arg(liveAllowedDomains_)
                : QStringLiteral("Réseau coupé");
            permissionsSummary_->setText(QStringLiteral(
                "Écran privé  •  %1  •  Dossier personnel isolé  •  Temporaire").arg(netTxt));
        } else {
            sessionBadge_->setText(QStringLiteral("Antyx — %1").arg(sessionHuman));
            sessionBadge_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #ece6d8;"));
            permissionsSummary_->setText(QStringLiteral(
                "Écran privé  •  Dossier personnel isolé  •  Réseau coupé par défaut"));
        }

        const QString sessionNet = !sessionRunning
            ? QStringLiteral("Hors ligne")
            : (liveAllowedDomains_ > 0
                ? QStringLiteral("HTTPS 443 (%1 dom.)").arg(liveAllowedDomains_)
                : QStringLiteral("Coupé"));
        const QString activeLabel = (sessionRunning || sessionStarting)
            ? (liveAppId_ == QString::fromLatin1(AppLauncherDialog::kFirefoxAppKey)
                ? QStringLiteral("Firefox en boîte")
                : QStringLiteral("Exécutable externe"))
            : QStringLiteral("Session Linux");
        addTopItem(activeLabel, QStringLiteral("Confinement"),
            engineReady ? sessionHuman : QStringLiteral("Prérequis manquants"),
            sessionNet,
            engineReady ? QStringLiteral("Écran privé • temporaire") : QStringLiteral("bwrap/python3/Xephyr/xwininfo"),
            sessionRunning);

        QString ffElf;
        const bool hasFirefox = AppLauncherDialog::detectFirefoxElf(ffElf);
        statusSummary_->setText(hasFirefox
            ? QStringLiteral("Firefox disponible  •  %1").arg(sessionHuman)
            : QStringLiteral("%1  •  Choisissez une application avec Parcourir…").arg(sessionHuman));
#elif defined(Q_OS_WIN)
        QString svcState = QStringLiteral("indisponible");
        QString drvState = QStringLiteral("indisponible");
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (scm) {
            svcState = antyx::queryWinServiceState(scm, L"SbieSvc");
            drvState = antyx::queryWinServiceState(scm, L"SbieDrv");
            CloseServiceHandle(scm);
        }
        const bool bothActive = (svcState == QStringLiteral("actif") && drvState == QStringLiteral("actif"));
        const QString engineState = bothActive ? QStringLiteral("Services actifs") : QStringLiteral("Lecture seule");
        sessionBadge_->setText(QStringLiteral("Antyx — Sandboxie (%1)").arg(engineState));
        sessionBadge_->setStyleSheet(bothActive
            ? QStringLiteral("font-size: 15px; font-weight: 600; color: #78d66b;")
            : QStringLiteral("font-size: 15px; font-weight: 600; color: #ece6d8;"));
        permissionsSummary_->setText(QStringLiteral(
            "Diagnostic SCM lecture seule (SbieSvc / SbieDrv)  •  Lancement via boîte Sandboxie existante"));

        auto* engine = addTopItem(QStringLiteral("Sandboxie (Windows)"), QStringLiteral("Moteur"),
            engineState, QStringLiteral("Selon boîte"),
            QStringLiteral("Diagnostic lecture seule (sans contrôle direct)"), bothActive);
        auto addWinComp = [this, engine](const QString& name, const QString& type, const QString& st) {
            const bool active = (st == QStringLiteral("actif"));
            auto* child = new QTreeWidgetItem(engine, {name, type, st, QStringLiteral("—"),
                QStringLiteral("État SCM lecture seule")});
            child->setIcon(0, winIcon_);
            child->setIcon(2, active ? greenDot_ : grayDot_);
        };
        addWinComp(QStringLiteral("Service SbieSvc"), QStringLiteral("Service"), svcState);
        addWinComp(QStringLiteral("Pilote SbieDrv"), QStringLiteral("Pilote"), drvState);
        engine->setExpanded(true);

        statusSummary_->setText(QStringLiteral("Sandboxie — SbieSvc : %1, SbieDrv : %2").arg(svcState, drvState));
#else
        sessionBadge_->setText(QStringLiteral("Antyx — Plateforme non prise en charge"));
        permissionsSummary_->setText(QStringLiteral("Antyx requiert Linux ou Windows."));
        addTopItem(QStringLiteral("Moteur d'isolation"), QStringLiteral("Système"),
            QStringLiteral("Indisponible"), QStringLiteral("—"),
            QStringLiteral("Plateforme non prise en charge"), false);
        statusSummary_->setText(QStringLiteral("Plateforme non prise en charge"));
#endif

        QTreeWidgetItem* toSelect = boxes_->topLevelItem(0);
        if (!prevName.isEmpty()) {
            for (int i = 0; i < boxes_->topLevelItemCount(); ++i) {
                auto* top = boxes_->topLevelItem(i);
                if (top->text(0) == prevName) { toSelect = top; break; }
                for (int j = 0; j < top->childCount(); ++j) {
                    if (top->child(j)->text(0) == prevName) { toSelect = top->child(j); break; }
                }
            }
        }
        if (toSelect) boxes_->setCurrentItem(toSelect);
        applyFilter(search_->text());
    }

    void connectSignals() {
        connect(boxes_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem*, QTreeWidgetItem*) {
            updateSelectionUi();
        });
        connect(search_, &QLineEdit::textChanged, this, [this](const QString& t) { applyFilter(t); });
        connect(refreshAct_, &QAction::triggered, this, [this] { refreshRealState(); });
        if (primaryLaunchBtn_) {
            connect(primaryLaunchBtn_, &QPushButton::clicked, this, [this] { launchBoxAct_->trigger(); });
        }

        connect(launchBoxAct_, &QAction::triggered, this, [this] {
#if defined(Q_OS_LINUX)
            if (mainTabs_) mainTabs_->setCurrentIndex(0);
            if (appDialog_) {
                appDialog_->show();
                appDialog_->setFocus();
            }
#elif defined(Q_OS_WIN)
            antyx::openSandboxieLauncher(this, journal_);
#endif
        });

        connect(sandboxieStatusAct_, &QAction::triggered, this, [this] {
            if (tabs_) tabs_->setCurrentWidget(journal_);
            journal_->appendPlainText(antyx::querySandboxieReadOnlyStatus());
            refreshRealState();
        });

        connect(auditCenterAct_, &QAction::triggered, this, [this] {
#if defined(Q_OS_LINUX)
            if (!auditDialog_) {
                auditDialog_ = new AuditCenterDialog(this);
            }
            auditDialog_->show();
            auditDialog_->raise();
            auditDialog_->activateWindow();
#endif
        });

        connect(privacyCheckAct_, &QAction::triggered, this, [this] {
#if defined(Q_OS_LINUX)
            if (!privacyDialog_) {
                privacyDialog_ = new PrivacyCheckDialog(this,
                    [this] {
                        return liveSessionState_ == QStringLiteral("running")
                            || liveSessionState_ == QStringLiteral("starting");
                    },
                    [this] { auditCenterAct_->trigger(); },
                    [this]() -> std::optional<QString> {
                        return appDialog_ ? appDialog_->selectedAuditRoute() : std::nullopt;
                    });
            }
            privacyDialog_->show();
            privacyDialog_->raise();
            privacyDialog_->activateWindow();
            privacyDialog_->startLocalScan();
#endif
        });

        connect(isolationCheckAct_, &QAction::triggered, this, [this] {
            if (diag_.isRunning()) return;
            isolationCheckAct_->setEnabled(false);
            if (mainTabs_) mainTabs_->setCurrentIndex(1);
            if (tabs_) tabs_->setCurrentWidget(journal_);
            journal_->appendPlainText(QStringLiteral("Vérification de l’isolation Linux en cours..."));
            diag_.start([this](const QString& summary) {
                journal_->appendPlainText(summary);
#if defined(Q_OS_LINUX)
                isolationCheckAct_->setEnabled(true);
#endif
            });
        });
    }

    void applyFilter(const QString& query) {
        const QString term = query.trimmed();
        QTreeWidgetItem* firstVisible = nullptr;
        for (int i = 0; i < boxes_->topLevelItemCount(); ++i) {
            auto* top = boxes_->topLevelItem(i);
            const bool topMatch = term.isEmpty() || top->text(0).contains(term, Qt::CaseInsensitive);
            bool childMatch = false;
            for (int j = 0; j < top->childCount(); ++j) {
                auto* ch = top->child(j);
                const bool self = ch->text(0).contains(term, Qt::CaseInsensitive);
                ch->setHidden(!(term.isEmpty() || topMatch || self));
                childMatch = childMatch || self;
            }
            const bool vis = topMatch || childMatch;
            top->setHidden(!vis);
            if (vis && !firstVisible) firstVisible = top;
            if (!term.isEmpty() && childMatch) top->setExpanded(true);
        }
        auto* cur = boxes_->currentItem();
        if (!cur || cur->isHidden() || (cur->parent() && cur->parent()->isHidden()))
            boxes_->setCurrentItem(firstVisible);
        updateSelectionUi();
    }

    void updateSelectionUi() {
        auto* cur = boxes_->currentItem();
        if (!cur || cur->isHidden() || (cur->parent() && cur->parent()->isHidden())) {
            detailTitle_->setText(QStringLiteral("Aucune sélection"));
            for (auto* l : {detailType_, detailState_, detailNet_, detailInfo_})
                l->setText(QStringLiteral("—"));
            return;
        }
        detailTitle_->setText(cur->text(0));
        detailType_->setText(cur->text(1));
        detailState_->setText(cur->text(2));
        detailNet_->setText(cur->text(3));
        detailInfo_->setText(cur->text(4));
    }
};
