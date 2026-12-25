#pragma once

#include <QSysInfo>
#include <QtWidgets>

#include "app_launcher.hpp"
#include "diagnostic.hpp"
#include "sandboxie_diag.hpp"
#if defined(Q_OS_WIN)
#include "sandboxie_launch.hpp"
#endif

class AntyxWindow : public QMainWindow {
public:
    explicit AntyxWindow(QWidget* parent = nullptr) : QMainWindow(parent) {
        setWindowTitle(QStringLiteral("Antyx"));
        setWindowIcon(QIcon(QStringLiteral(":/shield.png")));
        resize(1100, 740);
        setMinimumSize(780, 520);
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
#if defined(Q_OS_WIN)
        if (auto* sbieDlg = findChild<QDialog*>(QStringLiteral("sandboxieLauncher"))) {
            sbieDlg->close();
        }
#endif
        QMainWindow::closeEvent(e);
    }

private:
    QTreeWidget* boxes_ = nullptr;
    QLineEdit* search_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QPlainTextEdit* journal_ = nullptr;
    QLabel *detailTitle_ = nullptr, *detailType_ = nullptr, *detailState_ = nullptr;
    QLabel *detailNet_ = nullptr, *detailInfo_ = nullptr, *statusSummary_ = nullptr;
    QAction *launchBoxAct_ = nullptr, *refreshAct_ = nullptr;
    QAction *isolationCheckAct_ = nullptr, *sandboxieStatusAct_ = nullptr;
    AppLauncherDialog* appDialog_ = nullptr;
    QIcon cubeIcon_, winIcon_, clockIcon_, greenDot_, grayDot_;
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
        clockIcon_ = paintIcon(20, [](QPainter& p) {
            p.setPen(QPen(QColor(QStringLiteral("#efb16b")), 1.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            p.drawEllipse(QRectF(3.2, 3.2, 13.6, 13.6));
            p.drawLine(QPointF(10, 10), QPointF(10, 6.2));
            p.drawLine(QPointF(10, 10), QPointF(13.2, 11.4));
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
            "QMainWindow, QWidget { background: #131e21; color: #ece6d8; font-size: 14px; }"
            "QMenuBar, QStatusBar { background: #10191c; color: #b7c2c4; }"
            "QMenuBar { border-bottom: 1px solid #223338; padding: 2px 6px; color: #ece6d8; }"
            "QMenuBar::item { padding: 4px 10px; background: transparent; }"
            "QMenuBar::item:selected, QMenu::item:selected, QTreeWidget::item:selected { background: #204945; color: #ece6d8; }"
            "QMenu { background: #162327; border: 1px solid #293d42; } QMenu::item { padding: 5px 22px; }"
            "QMenu::item:disabled, QToolButton:disabled { color: #6e7f83; }"
            "QToolBar { background: #152125; border-bottom: 1px solid #223338; spacing: 6px; padding: 4px 8px; }"
            "QToolButton { background: transparent; color: #ece6d8; border: 1px solid transparent; padding: 4px 10px; }"
            "QToolButton:hover { background: #1c2d31; border-color: #2c4349; }"
            "QLineEdit { background: #10191c; color: #ece6d8; border: 1px solid #2c4147; padding: 4px 8px; }"
            "QLineEdit:focus { border-color: #efb16b; }"
            "QTreeWidget { background: #131e21; border: none; outline: 0; }"
            "QTreeWidget::item { height: 34px; padding: 0px 6px; border-bottom: 1px solid #1b2a2e; }"
            "QHeaderView::section { background: #162327; color: #c8c2b4; border: none; border-bottom: 1px solid #26383d; border-right: 1px solid #1d2d31; padding: 6px 8px; font-weight: 600; }"
            "QTabWidget::pane { border: none; border-top: 1px solid #223338; background: #131e21; }"
            "QTabBar::tab { background: transparent; color: #9fb0b4; padding: 7px 16px; border-bottom: 2px solid transparent; }"
            "QTabBar::tab:selected { color: #ece6d8; border-bottom: 2px solid #efb16b; font-weight: 600; }"
            "QTabBar::tab:hover { color: #ece6d8; }"
            "QPlainTextEdit { background: #10191c; color: #d8d2c4; border: none; padding: 8px; font-family: monospace; font-size: 13px; }"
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
        const QString launchTip = QStringLiteral("Lancer une application graphique dans un écran privé sans réseau.");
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
        sandboxieStatusAct_ = mkAct("sandboxieStatus", QStringLiteral("Diagnostic Sandboxie"), sbieTip, winDiagAvail);

        menuBar()->addMenu(QStringLiteral("Fichier"))->addAction(QStringLiteral("Quitter"), this, &QWidget::close);
        auto* viewMenu = menuBar()->addMenu(QStringLiteral("Affichage"));
        viewMenu->addAction(refreshAct_);
        viewMenu->addSeparator();
        viewMenu->addAction(QStringLiteral("Tout déplier"), this, [this] { boxes_->expandAll(); });
        viewMenu->addAction(QStringLiteral("Tout replier"), this, [this] { boxes_->collapseAll(); });

        auto* toolsMenu = menuBar()->addMenu(QStringLiteral("Outils"));
        toolsMenu->addAction(launchBoxAct_);
        toolsMenu->addSeparator();
        toolsMenu->addAction(isolationCheckAct_);
        toolsMenu->addAction(sandboxieStatusAct_);
        toolsMenu->addSeparator();
        toolsMenu->addAction(QStringLiteral("Effacer le journal"), this, [this] { journal_->clear(); });

        menuBar()->addMenu(QStringLiteral("Aide"))->addAction(QStringLiteral("À propos d'Antyx"), this, [this] {
            QMessageBox::information(this, QStringLiteral("À propos d'Antyx"),
                QStringLiteral("Antyx — Lanceur et diagnostic d'isolation.\n"
                               "Linux : lancement graphique isolé (Bubblewrap + Xephyr) et sonde 7 contrôles.\n"
                               "Windows : lancement via Sandboxie-Plus et diagnostic lecture seule."));
        });

        auto* tb = addToolBar(QStringLiteral("Actions"));
        tb->setMovable(false);
        tb->setToolButtonStyle(Qt::ToolButtonTextOnly);
        tb->addAction(launchBoxAct_);
        tb->addSeparator();
        tb->addAction(refreshAct_);
        auto* spacer = new QWidget(tb);
        spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        spacer->setStyleSheet(QStringLiteral("background: transparent;"));
        tb->addWidget(spacer);
        search_ = new QLineEdit(tb);
        search_->setObjectName(QStringLiteral("search"));
        search_->setPlaceholderText(QStringLiteral("Rechercher"));
        search_->setClearButtonEnabled(true);
        search_->setFixedWidth(250);
        tb->addWidget(search_);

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

    void setupCentralUi() {
        auto* splitter = new QSplitter(Qt::Vertical, this);
        boxes_ = new QTreeWidget(splitter);
        boxes_->setObjectName(QStringLiteral("boxes"));
        boxes_->setColumnCount(5);
        boxes_->setHeaderLabels({QStringLiteral("Composant / Application"), QStringLiteral("Type"),
            QStringLiteral("État"), QStringLiteral("Réseau"), QStringLiteral("Détail")});
        boxes_->setUniformRowHeights(true);
        boxes_->setIconSize(QSize(18, 18));
        boxes_->setSelectionMode(QAbstractItemView::SingleSelection);
        boxes_->header()->setStretchLastSection(false);
        boxes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        for (int c = 1; c < 5; ++c) {
            boxes_->header()->setSectionResizeMode(c, QHeaderView::Interactive);
            boxes_->setColumnWidth(c, c == 4 ? 210 : 135);
        }

        tabs_ = new QTabWidget(splitter);
        auto* details = new QWidget(tabs_);
        details->setObjectName(QStringLiteral("detailsPage"));
        auto* info = new QVBoxLayout(details);
        info->setContentsMargins(20, 12, 20, 12);
        info->setSpacing(10);

        detailTitle_ = new QLabel(details);
        detailTitle_->setObjectName(QStringLiteral("detailTitle"));
        detailTitle_->setTextFormat(Qt::PlainText);
        detailTitle_->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        detailTitle_->setStyleSheet(QStringLiteral("font-size: 18px; font-weight: 600; color: #ece6d8;"));
        info->addWidget(detailTitle_);

        auto* grid = new QGridLayout();
        grid->setContentsMargins(0, 0, 0, 0);
        grid->setHorizontalSpacing(24);
        grid->setVerticalSpacing(6);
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
        detailInfo_ = addPair(1, 2, QStringLiteral("Détail"));
        grid->setColumnMinimumWidth(1, 180);
        grid->setColumnStretch(4, 1);
        info->addLayout(grid);
        info->addStretch();

        journal_ = new QPlainTextEdit(tabs_);
        journal_->setObjectName(QStringLiteral("journal"));
        journal_->setReadOnly(true);
        journal_->appendPlainText(QStringLiteral("Antyx prêt — état réel de la machine affiché."));

        tabs_->addTab(details, QStringLiteral("Détails"));
        tabs_->addTab(journal_, QStringLiteral("Journal"));
        splitter->addWidget(boxes_);
        splitter->addWidget(tabs_);
        splitter->setSizes({520, 145});
        setCentralWidget(splitter);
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
        return QStringLiteral("Prêt");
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
        const QString engineState = engineReady ? sessionHuman : QStringLiteral("Prérequis manquants");
        const QString engineDetail = engineReady
            ? QStringLiteral("Session temporaire : %1 (écran privé)").arg(sessionHuman)
            : QStringLiteral("Bubblewrap, Python 3, Xephyr et xwininfo requis");
        const QString engineNet = !sessionRunning
            ? QStringLiteral("Hors ligne")
            : (liveAllowedDomains_ > 0
                ? QStringLiteral("HTTPS 443 (%1 dom.)").arg(liveAllowedDomains_)
                : QStringLiteral("Coupé"));
        auto* engine = addTopItem(QStringLiteral("Boîte graphique Linux"), QStringLiteral("Moteur"),
            engineState, engineNet, engineDetail, sessionRunning);

        struct AppDef {
            const char* id;
            const char* label;
            bool isClock;
        };
        static constexpr AppDef kApps[] = {
            {"xclock", "Horloge (xclock)", true},
            {"xcalc", "Calculatrice (xcalc)", false},
            {"xeyes", "Yeux suiveurs (xeyes)", false},
            {"xedit", "Éditeur simple (xedit)", false},
        };
        int installedCount = 0;
        for (const auto& app : kApps) {
            const QString id = QString::fromLatin1(app.id);
            const QString bin = QStringLiteral("/usr/bin/") + id;
            if (!QFileInfo(bin).isExecutable()) continue;
            ++installedCount;
            const bool isRunningThis = (liveAppId_ == id && sessionRunning);
            const bool isStartingThis = (liveAppId_ == id && sessionStarting);
            const QString st = isRunningThis ? QStringLiteral("En cours")
                : (isStartingThis ? QStringLiteral("Démarrage") : QStringLiteral("Installée"));
            auto* child = new QTreeWidgetItem(engine, {QString::fromUtf8(app.label),
                QStringLiteral("Application"), st,
                isRunningThis ? QStringLiteral("Coupé") : QStringLiteral("Hors ligne"),
                QStringLiteral("Écran privé (session temporaire)")});
            child->setData(0, Qt::UserRole, id);
            child->setIcon(0, app.isClock ? clockIcon_ : winIcon_);
            child->setIcon(2, isRunningThis ? greenDot_ : grayDot_);
        }
        QString ffElf;
        if (AppLauncherDialog::detectFirefoxElf(ffElf)) {
            ++installedCount;
            const QString ffKey = QString::fromLatin1(AppLauncherDialog::kFirefoxAppKey);
            const bool isRunningFf = (liveAppId_ == ffKey && sessionRunning);
            const bool isStartingFf = (liveAppId_ == ffKey && sessionStarting);
            const QString st = isRunningFf ? QStringLiteral("En cours")
                : (isStartingFf ? QStringLiteral("Démarrage") : QStringLiteral("Installée"));
            const QString ffNet = !isRunningFf
                ? QStringLiteral("Hors ligne")
                : (liveAllowedDomains_ > 0
                    ? QStringLiteral("HTTPS 443 (%1 dom.)").arg(liveAllowedDomains_)
                    : QStringLiteral("Coupé"));
            auto* ffChild = new QTreeWidgetItem(engine, {QStringLiteral("Firefox (navigateur)"),
                QStringLiteral("Application"), st, ffNet,
                QStringLiteral("Écran privé (réseau coupé par défaut)")});
            ffChild->setData(0, Qt::UserRole, ffKey);
            ffChild->setIcon(0, winIcon_);
            ffChild->setIcon(2, isRunningFf ? greenDot_ : grayDot_);
        }
        if (liveAppId_ == QString::fromLatin1(AppLauncherDialog::kCustomAppKey)
            && (sessionRunning || sessionStarting)) {
            const QString customNet = !sessionRunning
                ? QStringLiteral("Hors ligne")
                : (liveAllowedDomains_ > 0
                    ? QStringLiteral("HTTPS 443 (%1 dom.)").arg(liveAllowedDomains_)
                    : QStringLiteral("Coupé"));
            auto* customChild = new QTreeWidgetItem(engine, {
                QStringLiteral("Exécutable externe"),
                QStringLiteral("Application externe"),
                sessionRunning ? QStringLiteral("En cours") : QStringLiteral("Démarrage"),
                customNet,
                QStringLiteral("Montage lecture seule (session temporaire)")});
            customChild->setIcon(0, winIcon_);
            customChild->setIcon(2, sessionRunning ? greenDot_ : grayDot_);
        }
        engine->setExpanded(true);

        const bool diagReady = hasBwrap && hasPy;
        addTopItem(QStringLiteral("Diagnostic Linux"), QStringLiteral("Sonde"),
            diagReady ? QStringLiteral("Disponible") : QStringLiteral("Indisponible"),
            QStringLiteral("Boucle locale"), QStringLiteral("7 contrôles (bwrap)"), diagReady);

        const QString appWord = (installedCount > 1)
            ? QStringLiteral("applications compatibles")
            : QStringLiteral("application compatible");
        statusSummary_->setText(QStringLiteral("%1 %2  •  Session : %3")
            .arg(installedCount).arg(appWord, sessionHuman));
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

        connect(launchBoxAct_, &QAction::triggered, this, [this] {
#if defined(Q_OS_LINUX)
            QString selectedId;
            if (auto* cur = boxes_->currentItem(); cur && cur->parent() != nullptr) {
                selectedId = cur->data(0, Qt::UserRole).toString();
            }
            if (!appDialog_) {
                appDialog_ = new AppLauncherDialog(this);
                appDialog_->setStateObserver([this](const QString& appId, const QString& state, int allowedDomains) {
                    if (liveAppId_ == appId && liveSessionState_ == state && liveAllowedDomains_ == allowedDomains) {
                        return;
                    }
                    liveAppId_ = appId;
                    liveSessionState_ = state;
                    liveAllowedDomains_ = allowedDomains;
                    refreshRealState();
                });
            }
            if (!selectedId.isEmpty()) appDialog_->preselectApp(selectedId);
            appDialog_->show();
            appDialog_->raise();
            appDialog_->activateWindow();
#elif defined(Q_OS_WIN)
            antyx::openSandboxieLauncher(this, journal_);
#endif
        });

        connect(sandboxieStatusAct_, &QAction::triggered, this, [this] {
            tabs_->setCurrentWidget(journal_);
            journal_->appendPlainText(antyx::querySandboxieReadOnlyStatus());
            refreshRealState();
        });

        connect(isolationCheckAct_, &QAction::triggered, this, [this] {
            if (diag_.isRunning()) return;
            isolationCheckAct_->setEnabled(false);
            tabs_->setCurrentWidget(journal_);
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
