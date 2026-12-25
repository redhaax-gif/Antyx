#pragma once

#include <QSysInfo>
#include <QtWidgets>

#include "diagnostic.hpp"
#include "offline_box.hpp"
#include "sandboxie_diag.hpp"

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
        populateAndConnect();
        if (auto* lab = boxes_->topLevelItem(1)) boxes_->setCurrentItem(lab);
        updateSelectionUi();
        updateStatusCounts();
    }

protected:
    void closeEvent(QCloseEvent* e) override {
        diag_.stop();
        if (offlineDialog_) {
            offlineDialog_->stopExecution(false, true);
            offlineDialog_->close();
        }
        QMainWindow::closeEvent(e);
    }

private:
    QTreeWidget* boxes_ = nullptr;
    QLineEdit* search_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QPlainTextEdit* journal_ = nullptr;
    QLabel *detailTitle_ = nullptr, *detailProc_ = nullptr, *detailNet_ = nullptr;
    QLabel *detailDisplay_ = nullptr, *detailHome_ = nullptr, *countsLabel_ = nullptr;
    QAction *newBoxAct_ = nullptr, *deleteBoxAct_ = nullptr, *runAct_ = nullptr, *stopAct_ = nullptr;
    QAction* isolationCheckAct_ = nullptr;
    QAction* offlineBoxAct_ = nullptr;
    QAction* sandboxieStatusAct_ = nullptr;
    OfflineBoxDialog* offlineDialog_ = nullptr;
    QIcon cubeIcon_, winIcon_, clockIcon_, greenDot_, grayDot_;
    LinuxIsolationDiagnostic diag_{this};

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
        newBoxAct_ = mkAct("newBox", QStringLiteral("+ Nouvelle boîte"),
            QStringLiteral("Créer une boîte simulée en mémoire."), true);
        deleteBoxAct_ = mkAct("deleteBox", QStringLiteral("Supprimer"),
            QStringLiteral("Supprimer la boîte sélectionnée en mémoire uniquement."), true);
        runAct_ = mkAct("run", QStringLiteral("▷ Exécuter"),
            QStringLiteral("Désactivé en mode Simulation : aucune exécution réelle."), false);
        stopAct_ = mkAct("stop", QStringLiteral("□ Arrêter"),
            QStringLiteral("Désactivé en mode Simulation : aucun arrêt de processus réel."), false);
#if defined(Q_OS_LINUX)
        const bool linuxDiagAvail = true;
        const QString diagTip = QStringLiteral("Exécuter le diagnostic d'isolation Linux en arrière-plan.");
        const QString offlineTip = QStringLiteral("Ouvrir la boîte hors ligne confinée (sort, wc, uniq sur texte).");
#else
        const bool linuxDiagAvail = false;
        const QString diagTip = QStringLiteral("Disponible uniquement sous Linux.");
        const QString offlineTip = QStringLiteral("Disponible uniquement sous Linux.");
#endif
        isolationCheckAct_ = mkAct("isolationCheck", QStringLiteral("Tester l’isolation Linux"), diagTip, linuxDiagAvail);
        offlineBoxAct_ = mkAct("offlineBox", QStringLiteral("Boîte hors ligne"), offlineTip, linuxDiagAvail);
#if defined(Q_OS_WIN)
        const bool winDiagAvail = true;
        const QString sbieTip = QStringLiteral("Vérifier en lecture seule l'état des services Sandboxie (SbieSvc / SbieDrv).");
#else
        const bool winDiagAvail = false;
        const QString sbieTip = QStringLiteral("Disponible uniquement sous Windows.");
#endif
        sandboxieStatusAct_ = mkAct("sandboxieStatus", QStringLiteral("Diagnostic Sandboxie"), sbieTip, winDiagAvail);

        menuBar()->addMenu(QStringLiteral("Fichier"))->addAction(QStringLiteral("Quitter"), this, &QWidget::close);
        auto* boxMenu = menuBar()->addMenu(QStringLiteral("Boîtes"));
        boxMenu->addActions({newBoxAct_, deleteBoxAct_});
        boxMenu->addSeparator();
        boxMenu->addActions({runAct_, stopAct_});
        auto* viewMenu = menuBar()->addMenu(QStringLiteral("Affichage"));
        viewMenu->addAction(QStringLiteral("Tout déplier"), this, [this] { boxes_->expandAll(); });
        viewMenu->addAction(QStringLiteral("Tout replier"), this, [this] { boxes_->collapseAll(); });
        auto* toolsMenu = menuBar()->addMenu(QStringLiteral("Outils"));
        toolsMenu->addAction(offlineBoxAct_);
        toolsMenu->addAction(isolationCheckAct_);
        toolsMenu->addAction(sandboxieStatusAct_);
        toolsMenu->addSeparator();
        toolsMenu->addAction(QStringLiteral("Effacer le journal"), this, [this] { journal_->clear(); });
        menuBar()->addMenu(QStringLiteral("Aide"))->addAction(QStringLiteral("À propos d'Antyx"), this, [this] {
            QMessageBox::information(this, QStringLiteral("À propos d'Antyx"),
                QStringLiteral("Antyx — Aperçu d'interface en mode Simulation pour les boîtes.\nLe diagnostic Linux et la boîte hors ligne (sort, wc, uniq) utilisent un confinement bwrap fixe."));
        });

        auto* tb = addToolBar(QStringLiteral("Actions"));
        tb->setMovable(false);
        tb->setToolButtonStyle(Qt::ToolButtonTextOnly);
        tb->addActions({newBoxAct_, runAct_, stopAct_});
        tb->addSeparator();
        tb->addAction(deleteBoxAct_);
        tb->addSeparator();
        tb->addAction(offlineBoxAct_);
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

        countsLabel_ = new QLabel(this);
        countsLabel_->setContentsMargins(6, 0, 6, 0);
        statusBar()->addWidget(countsLabel_);
        const QString osName = QSysInfo::prettyProductName().trimmed();
        auto* sim = new QLabel(osName.isEmpty() ? QStringLiteral("Simulation")
            : QStringLiteral("%1  •  Simulation").arg(osName), this);
        sim->setObjectName(QStringLiteral("simulation"));
        sim->setTextFormat(Qt::PlainText);
        sim->setStyleSheet(QStringLiteral("color: #efb16b; padding: 0 8px;"));
        statusBar()->addPermanentWidget(sim);
    }

    void setupCentralUi() {
        auto* splitter = new QSplitter(Qt::Vertical, this);
        boxes_ = new QTreeWidget(splitter);
        boxes_->setObjectName(QStringLiteral("boxes"));
        boxes_->setColumnCount(5);
        boxes_->setHeaderLabels({QStringLiteral("Boîte / Processus"), QStringLiteral("PID"),
            QStringLiteral("État"), QStringLiteral("Réseau"), QStringLiteral("Mémoire")});
        boxes_->setUniformRowHeights(true);
        boxes_->setIconSize(QSize(18, 18));
        boxes_->setSelectionMode(QAbstractItemView::SingleSelection);
        boxes_->header()->setStretchLastSection(false);
        boxes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        for (int c = 1; c < 5; ++c) {
            boxes_->header()->setSectionResizeMode(c, QHeaderView::Interactive);
            boxes_->setColumnWidth(c, c == 1 ? 95 : 140);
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
        detailProc_ = addPair(0, 0, QStringLiteral("Processus"));
        detailNet_ = addPair(1, 0, QStringLiteral("Réseau"));
        detailDisplay_ = addPair(0, 2, QStringLiteral("Affichage"));
        detailHome_ = addPair(1, 2, QStringLiteral("Dossier personnel"));
        grid->setColumnMinimumWidth(1, 180);
        grid->setColumnStretch(4, 1);
        info->addLayout(grid);
        info->addStretch();

        journal_ = new QPlainTextEdit(tabs_);
        journal_->setObjectName(QStringLiteral("journal"));
        journal_->setReadOnly(true);
        journal_->appendPlainText(QStringLiteral("[Simulation] Interface Antyx initialisée (en mémoire uniquement)."));

        tabs_->addTab(details, QStringLiteral("Détails"));
        tabs_->addTab(journal_, QStringLiteral("Journal"));
        splitter->addWidget(boxes_);
        splitter->addWidget(tabs_);
        splitter->setSizes({520, 145});
        setCentralWidget(splitter);
    }

    QTreeWidgetItem* addBoxItem(const QString& name, const QString& state, const QString& net) {
        auto* item = new QTreeWidgetItem(boxes_, {name, QStringLiteral("—"), state, net, QStringLiteral("—")});
        item->setIcon(0, cubeIcon_);
        item->setIcon(2, state == QStringLiteral("En cours") ? greenDot_ : grayDot_);
        auto f = item->font(0);
        f.setBold(true);
        item->setFont(0, f);
        return item;
    }

    void populateAndConnect() {
        auto addP = [this](QTreeWidgetItem* b, const char* n, const char* p, const char* s, const char* net, const char* m, bool clock = false) {
            auto* it = new QTreeWidgetItem(b, {QString::fromUtf8(n), QString::fromUtf8(p), QString::fromUtf8(s),
                                               QString::fromUtf8(net), QString::fromUtf8(m)});
            it->setIcon(0, clock ? clockIcon_ : winIcon_);
            it->setIcon(2, QString::fromUtf8(s) == QStringLiteral("En cours") ? greenDot_ : grayDot_);
        };
        auto* nav = addBoxItem(QStringLiteral("Navigation"), QStringLiteral("En cours"), QStringLiteral("—"));
        addP(nav, "firefox", "16472", "En cours", "443, 80", "352,7 Mio");
        addP(nav, "Web Content", "16601", "En cours", "443", "237,4 Mio");
        addP(nav, "Web Content", "16637", "En cours", "443", "198,1 Mio");
        nav->setExpanded(true);
        auto* lab = addBoxItem(QStringLiteral("Laboratoire"), QStringLiteral("En cours"), QStringLiteral("Coupé"));
        addP(lab, "xclock", "17120", "En cours", "Hors ligne", "3,4 Mio", true);
        addP(lab, "Xvfb", "17121", "En cours", "Hors ligne", "14,8 Mio");
        lab->setExpanded(true);
        addBoxItem(QStringLiteral("Travail"), QStringLiteral("Hors ligne"), QStringLiteral("—"));
        addBoxItem(QStringLiteral("Téléchargements"), QStringLiteral("Hors ligne"), QStringLiteral("—"));

        connect(boxes_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem*, QTreeWidgetItem*) { updateSelectionUi(); });
        connect(search_, &QLineEdit::textChanged, this, [this](const QString& t) { applyFilter(t); });
        connect(newBoxAct_, &QAction::triggered, this, [this] {
            bool ok = false;
            const QString name = QInputDialog::getText(this, QStringLiteral("Nouvelle boîte"),
                QStringLiteral("Nom de la boîte (simulation en mémoire) :"), QLineEdit::Normal, {}, &ok).trimmed();
            if (!ok || name.isEmpty()) return;
            auto* item = addBoxItem(name, QStringLiteral("Hors ligne"), QStringLiteral("Coupé"));
            search_->clear();
            boxes_->setCurrentItem(item);
            journal_->appendPlainText(QStringLiteral("[Simulation] Boîte créée : ") + name);
            updateSelectionUi();
            updateStatusCounts();
        });
        connect(deleteBoxAct_, &QAction::triggered, this, [this] {
            auto* cur = boxes_->currentItem();
            if (!cur || cur->parent() != nullptr || cur->isHidden()) return;
            const QString name = cur->text(0);
            if (const int idx = boxes_->indexOfTopLevelItem(cur); idx >= 0) {
                delete boxes_->takeTopLevelItem(idx);
                journal_->appendPlainText(QStringLiteral("[Simulation] Boîte supprimée : ") + name);
                applyFilter(search_->text());
                updateStatusCounts();
            }
        });
        connect(offlineBoxAct_, &QAction::triggered, this, [this] {
            if (!offlineDialog_) {
                offlineDialog_ = new OfflineBoxDialog(this);
            }
            offlineDialog_->show();
            offlineDialog_->raise();
            offlineDialog_->activateWindow();
        });
        connect(sandboxieStatusAct_, &QAction::triggered, this, [this] {
            tabs_->setCurrentWidget(journal_);
            journal_->appendPlainText(antyx::querySandboxieReadOnlyStatus());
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
            auto* box = boxes_->topLevelItem(i);
            const bool boxMatch = term.isEmpty() || box->text(0).contains(term, Qt::CaseInsensitive);
            bool childMatch = false;
            for (int j = 0; j < box->childCount(); ++j) {
                auto* ch = box->child(j);
                const bool self = ch->text(0).contains(term, Qt::CaseInsensitive);
                ch->setHidden(!(term.isEmpty() || boxMatch || self));
                childMatch = childMatch || self;
            }
            const bool vis = boxMatch || childMatch;
            box->setHidden(!vis);
            if (vis && !firstVisible) firstVisible = box;
            if (!term.isEmpty() && childMatch) box->setExpanded(true);
        }
        auto* cur = boxes_->currentItem();
        if (!cur || cur->isHidden() || (cur->parent() && cur->parent()->isHidden()))
            boxes_->setCurrentItem(firstVisible);
        updateSelectionUi();
    }

    void updateSelectionUi() {
        auto* cur = boxes_->currentItem();
        if (!cur || cur->isHidden() || (cur->parent() && cur->parent()->isHidden())) {
            deleteBoxAct_->setEnabled(false);
            detailTitle_->setText(QStringLiteral("Aucune sélection"));
            detailProc_->setText(QStringLiteral("0"));
            for (auto* l : {detailNet_, detailDisplay_, detailHome_}) l->setText(QStringLiteral("—"));
            return;
        }
        const bool isBox = (cur->parent() == nullptr);
        deleteBoxAct_->setEnabled(isBox);
        detailTitle_->setText(cur->text(0));
        detailProc_->setText(isBox ? QString::number(cur->childCount())
            : QStringLiteral("PID %1 (%2)").arg(cur->text(1), cur->parent()->text(0)));
        detailNet_->setText(cur->text(3));
        detailDisplay_->setText((!isBox || cur->text(0) == QStringLiteral("Laboratoire"))
            ? QStringLiteral("Privé") : QStringLiteral("Isolé"));
        detailHome_->setText(QStringLiteral("Bloqué"));
    }

    void updateStatusCounts() {
        int active = 0, total = boxes_->topLevelItemCount();
        for (int i = 0; i < total; ++i)
            if (boxes_->topLevelItem(i)->text(2) == QStringLiteral("En cours")) ++active;
        countsLabel_->setText(QStringLiteral("%1 boîtes   %2 actives").arg(total).arg(active));
    }
};
