#pragma once

#include "audit_baseline.hpp"
#include <QInputDialog>
#include <QBuffer>
#include <QByteArray>
#include <QCloseEvent>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileDialog>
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
#include <QPageLayout>
#include <QPageSize>
#include <QPdfWriter>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProcessEnvironment>
#include <QProgressBar>
#include <QPushButton>
#include <QSet>
#include <QSplitter>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTextDocument>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <cmath>
#include <functional>
#include <memory>
#include <optional>

class AuditCenterDialog : public QDialog {
public:
    struct AuditCheck {
        QString id;
        QString category;
        QString name;
        QString status;  // pass | fail | unknown | na
        bool critical = false;
        QString method;
        QString expected;
        QString observed;
        QString advice;
        QString limits;
        int durationMs = 0;
    };

    struct AuditReport {
        QString version;
        QString mode;
        std::optional<int> score;
        int coverage = 0;
        QString confidence;
        QString verdict;
        bool critical = false;
        QList<AuditCheck> checks;

        bool hasCriticalIssue() const {
            if (critical) return true;
            for (const auto& c : checks) {
                if (c.critical && (c.status == QStringLiteral("fail") || c.status == QStringLiteral("unknown"))) {
                    return true;
                }
            }
            return false;
        }

        int measuredCount() const {
            int n = 0;
            for (const auto& c : checks) {
                if (c.status == QStringLiteral("pass") || c.status == QStringLiteral("fail")) ++n;
            }
            return n;
        }
    };

    explicit AuditCenterDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setObjectName(QStringLiteral("auditDialog"));
        setWindowTitle(QStringLiteral("Centre d’audit — Antyx"));
        setModal(false);
        resize(920, 660);
        setMinimumSize(700, 500);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);

        auto* header = new QLabel(QStringLiteral("Centre d’audit de sécurité et confidentialité"), this);
        header->setStyleSheet(QStringLiteral("font-size: 16px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(header);

        auto* disclaimer = new QLabel(
            QStringLiteral("Contrôles techniques locaux reproductibles. Cet audit ne garantit pas votre anonymat sur Internet."),
            this);
        disclaimer->setWordWrap(true);
        disclaimer->setTextFormat(Qt::PlainText);
        disclaimer->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(disclaimer);

        // Barre de lancement et d'export
        auto* topRow = new QHBoxLayout();
        topRow->setSpacing(8);
        auto* modeLbl = new QLabel(QStringLiteral("Profil :"), this);
        modeCombo_ = new QComboBox(this);
        modeCombo_->setObjectName(QStringLiteral("auditMode"));
        modeCombo_->addItem(QStringLiteral("Rapide"), QStringLiteral("quick"));
        modeCombo_->addItem(QStringLiteral("Complet"), QStringLiteral("full"));
        modeCombo_->addItem(QStringLiteral("Approfondi"), QStringLiteral("deep"));

        startBtn_ = new QPushButton(QStringLiteral("Lancer l’audit"), this);
        startBtn_->setObjectName(QStringLiteral("auditStart"));
        stopBtn_ = new QPushButton(QStringLiteral("Arrêter"), this);
        stopBtn_->setObjectName(QStringLiteral("auditStop"));
        stopBtn_->setEnabled(false);

        exportJsonBtn_ = new QPushButton(QStringLiteral("JSON"), this);
        exportJsonBtn_->setObjectName(QStringLiteral("auditExportJson"));
        exportJsonBtn_->setToolTip(QStringLiteral("Exporter le rapport complet en JSON (champs sûrs uniquement)."));
        exportHtmlBtn_ = new QPushButton(QStringLiteral("HTML"), this);
        exportHtmlBtn_->setObjectName(QStringLiteral("auditExportHtml"));
        exportHtmlBtn_->setToolTip(QStringLiteral("Exporter le rapport complet en HTML."));
        exportPdfBtn_ = new QPushButton(QStringLiteral("PDF"), this);
        exportPdfBtn_->setObjectName(QStringLiteral("auditExportPdf"));
        exportPdfBtn_->setToolTip(QStringLiteral("Exporter le rapport complet en PDF."));

        topRow->addWidget(modeLbl);
        topRow->addWidget(modeCombo_);
        topRow->addWidget(startBtn_);
        topRow->addWidget(stopBtn_);
        topRow->addStretch();
        topRow->addWidget(new QLabel(QStringLiteral("Exporter :"), this));
        topRow->addWidget(exportJsonBtn_);
        topRow->addWidget(exportHtmlBtn_);
        topRow->addWidget(exportPdfBtn_);
        root->addLayout(topRow);

        // Carte de synthèse
        auto* summaryCard = new QFrame(this);
        summaryCard->setObjectName(QStringLiteral("auditSummaryCard"));
        auto* sumCol = new QVBoxLayout(summaryCard);
        sumCol->setContentsMargins(12, 10, 12, 10);
        sumCol->setSpacing(4);

        scoreLabel_ = new QLabel(QStringLiteral("Aucun audit exécuté dans cette session."), summaryCard);
        scoreLabel_->setObjectName(QStringLiteral("auditScore"));
        scoreLabel_->setTextFormat(Qt::PlainText);
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        sumCol->addWidget(scoreLabel_);

        metaLabel_ = new QLabel(QStringLiteral("Couverture : —  •  Confiance : —  •  Verdict : —"), summaryCard);
        metaLabel_->setObjectName(QStringLiteral("auditMeta"));
        metaLabel_->setWordWrap(true);
        metaLabel_->setTextFormat(Qt::PlainText);
        metaLabel_->setStyleSheet(QStringLiteral("color: #ece6d8; font-size: 12px;"));
        sumCol->addWidget(metaLabel_);

        regressionLabel_ = new QLabel(
            QStringLiteral("Comparaison en mémoire : active dès le deuxième audit de cette session."), summaryCard);
        regressionLabel_->setObjectName(QStringLiteral("auditRegression"));
        regressionLabel_->setWordWrap(true);
        regressionLabel_->setTextFormat(Qt::PlainText);
        regressionLabel_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        sumCol->addWidget(regressionLabel_);

        progressBar_ = new QProgressBar(summaryCard);
        progressBar_->setObjectName(QStringLiteral("auditProgress"));
        progressBar_->setFixedHeight(12);
        progressBar_->setTextVisible(false);
        progressBar_->setRange(0, 0);
        progressBar_->setVisible(false);
        sumCol->addWidget(progressBar_);
        root->addWidget(summaryCard);

        // Barre de filtres et niveau de détail
        auto* filterRow = new QHBoxLayout();
        filterRow->setSpacing(8);
        searchEdit_ = new QLineEdit(this);
        searchEdit_->setObjectName(QStringLiteral("auditSearch"));
        searchEdit_->setPlaceholderText(QStringLiteral("Filtrer par nom, identifiant ou catégorie…"));
        searchEdit_->setClearButtonEnabled(true);

        statusFilter_ = new QComboBox(this);
        statusFilter_->setObjectName(QStringLiteral("auditStatusFilter"));
        statusFilter_->addItem(QStringLiteral("Tous les statuts"), QStringLiteral("all"));
        statusFilter_->addItem(QStringLiteral("Échecs"), QStringLiteral("fail"));
        statusFilter_->addItem(QStringLiteral("Critiques"), QStringLiteral("critical"));
        statusFilter_->addItem(QStringLiteral("Non concluants"), QStringLiteral("unknown"));
        statusFilter_->addItem(QStringLiteral("Réussis"), QStringLiteral("pass"));
        statusFilter_->addItem(QStringLiteral("Régressions"), QStringLiteral("regression"));

        categoryFilter_ = new QComboBox(this);
        categoryFilter_->setObjectName(QStringLiteral("auditCategoryFilter"));
        categoryFilter_->addItem(QStringLiteral("Toutes catégories"), QStringLiteral("all"));

        detailLevel_ = new QComboBox(this);
        detailLevel_->setObjectName(QStringLiteral("auditDetailLevel"));
        detailLevel_->addItem(QStringLiteral("Simple"), QStringLiteral("simple"));
        detailLevel_->addItem(QStringLiteral("Avancé"), QStringLiteral("advanced"));
        detailLevel_->addItem(QStringLiteral("Expert"), QStringLiteral("expert"));

        filterRow->addWidget(searchEdit_, 1);
        filterRow->addWidget(statusFilter_);
        filterRow->addWidget(categoryFilter_);
        filterRow->addWidget(new QLabel(QStringLiteral("Fiche :"), this));
        filterRow->addWidget(detailLevel_);
        root->addLayout(filterRow);

        // Vue principale : arborescence groupée + fiche détaillée
        auto* splitter = new QSplitter(Qt::Horizontal, this);
        tree_ = new QTreeWidget(splitter);
        tree_->setObjectName(QStringLiteral("auditTree"));
        tree_->setColumnCount(4);
        tree_->setHeaderLabels({
            QStringLiteral("Contrôle / Catégorie"),
            QStringLiteral("Statut"),
            QStringLiteral("Critique"),
            QStringLiteral("Évolution")
        });
        tree_->setUniformRowHeights(true);
        tree_->setSelectionMode(QAbstractItemView::SingleSelection);
        tree_->header()->setStretchLastSection(false);
        tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        tree_->setColumnWidth(1, 105);
        tree_->setColumnWidth(2, 75);
        tree_->setColumnWidth(3, 95);

        detailPane_ = new QPlainTextEdit(splitter);
        detailPane_->setObjectName(QStringLiteral("auditDetail"));
        detailPane_->setReadOnly(true);
        detailPane_->setPlaceholderText(QStringLiteral("Sélectionnez un contrôle pour afficher le détail, le pourquoi et la preuve."));

        splitter->addWidget(tree_);
        splitter->addWidget(detailPane_);
        splitter->setSizes({520, 360});
        root->addWidget(splitter, 1);

        // Pied de page
        auto* footer = new QHBoxLayout();
        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("auditStatus"));
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        auto* closeBtn = new QPushButton(QStringLiteral("Fermer"), this);
        closeBtn->setObjectName(QStringLiteral("auditClose"));
        footer->addWidget(statusLabel_, 1);
        saveRef_ = new QPushButton(QStringLiteral("Chiffrer une référence…"), this);
        openRef_ = new QPushButton(QStringLiteral("Charger une référence…"), this);
        footer->addWidget(saveRef_);
        footer->addWidget(openRef_);
        footer->addWidget(closeBtn);
        connect(saveRef_, &QPushButton::clicked, this, [this] { baseline(true); });
        connect(openRef_, &QPushButton::clicked, this, [this] { baseline(false); });
        root->addLayout(footer);

        applyStyle();
        setState("idle", QStringLiteral("Prêt."));
        updateControls();

        connect(startBtn_, &QPushButton::clicked, this, [this] { startAudit(); });
        connect(stopBtn_, &QPushButton::clicked, this, [this] { requestStop(); });
        connect(closeBtn, &QPushButton::clicked, this, &QDialog::close);
        connect(searchEdit_, &QLineEdit::textChanged, this, [this](const QString&) { rebuildTree(); });
        connect(statusFilter_, &QComboBox::currentIndexChanged, this, [this](int) { rebuildTree(); });
        connect(categoryFilter_, &QComboBox::currentIndexChanged, this, [this](int) { rebuildTree(); });
        connect(detailLevel_, &QComboBox::currentIndexChanged, this, [this](int) { updateDetailPane(); });
        connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem*, QTreeWidgetItem*) {
            updateDetailPane();
        });
        connect(exportJsonBtn_, &QPushButton::clicked, this, [this] { promptExport(QStringLiteral("json")); });
        connect(exportHtmlBtn_, &QPushButton::clicked, this, [this] { promptExport(QStringLiteral("html")); });
        connect(exportPdfBtn_, &QPushButton::clicked, this, [this] { promptExport(QStringLiteral("pdf")); });
    }

    ~AuditCenterDialog() override { stopSync(); }

    QString currentState() const {
        return statusLabel_ ? statusLabel_->property("state").toString() : QStringLiteral("idle");
    }

    static int timeoutForModeMs(const QString& mode) {
        if (mode == QStringLiteral("quick")) return 60000;
        if (mode == QStringLiteral("full")) return 150000;
        if (mode == QStringLiteral("deep")) return 300000;
        return 60000;
    }

    static bool isValidMode(const QString& mode) {
        return mode == QStringLiteral("quick") || mode == QStringLiteral("full") || mode == QStringLiteral("deep");
    }

    static bool isValidStatus(const QString& st) {
        return st == QStringLiteral("pass") || st == QStringLiteral("fail")
            || st == QStringLiteral("unknown") || st == QStringLiteral("na");
    }

    static bool parseStrictInt(const QJsonValue& v, int minV, int maxV, int& out) {
        if (!v.isDouble()) return false;
        const double d = v.toDouble();
        if (!std::isfinite(d) || std::floor(d) != d) return false;
        if (d < static_cast<double>(minV) || d > static_cast<double>(maxV)) return false;
        out = static_cast<int>(d);
        return true;
    }

    static bool readOptionalString(const QJsonObject& obj, const QString& key, QString& out) {
        const QJsonValue v = obj.value(key);
        if (v.isUndefined() || v.isNull()) {
            out.clear();
            return true;
        }
        if (!v.isString()) return false;
        out = v.toString().trimmed();
        return true;
    }

    static bool parseAuditJson(const QByteArray& raw, AuditReport& out) {
        out = AuditReport{};
        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(raw.trimmed(), &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        const QJsonObject obj = doc.object();

        const QJsonValue verV = obj.value(QStringLiteral("version"));
        const QJsonValue modeV = obj.value(QStringLiteral("mode"));
        const QJsonValue covV = obj.value(QStringLiteral("coverage"));
        const QJsonValue confV = obj.value(QStringLiteral("confidence"));
        const QJsonValue verdV = obj.value(QStringLiteral("verdict"));
        const QJsonValue critV = obj.value(QStringLiteral("critical"));
        const QJsonValue checksV = obj.value(QStringLiteral("checks"));
        const QJsonValue scoreV = obj.value(QStringLiteral("score"));

        if (verV.toString() != QStringLiteral("1.0") || !modeV.isString() || !isValidMode(modeV.toString())) return false;
        if (!confV.isString() || !verdV.isString() || !critV.isBool() || !checksV.isArray()) {
            return false;
        }
        const QString conf = confV.toString().trimmed();
        if (conf != QStringLiteral("faible") && conf != QStringLiteral("moyenne") && conf != QStringLiteral("élevée")) {
            return false;
        }

        out.version = verV.toString().trimmed();
        out.mode = modeV.toString();
        if (!parseStrictInt(covV, 0, 100, out.coverage)) return false;
        out.confidence = conf;
        out.verdict = verdV.toString().trimmed();
        if (out.verdict.isEmpty()) return false;
        out.critical = critV.toBool();
        if (!scoreV.isNull() && !scoreV.isUndefined()) {
            int sc = -1;
            if (!parseStrictInt(scoreV, 0, 100, sc)) return false;
            out.score = sc;
        }

        const QJsonArray arr = checksV.toArray();
        if (arr.isEmpty()) return false;
        QSet<QString> seenIds;
        bool hasPass = false;
        bool hasFail = false;
        for (const QJsonValue& item : arr) {
            if (!item.isObject()) return false;
            const QJsonObject co = item.toObject();
            AuditCheck c;
            c.id = co.value(QStringLiteral("id")).toString().trimmed();
            c.category = co.value(QStringLiteral("category")).toString().trimmed();
            c.name = co.value(QStringLiteral("name")).toString().trimmed();
            c.status = co.value(QStringLiteral("status")).toString().trimmed();
            const QJsonValue cCrit = co.value(QStringLiteral("critical"));
            if (c.id.isEmpty() || c.category.isEmpty() || c.name.isEmpty()
                || !isValidStatus(c.status) || !cCrit.isBool() || seenIds.contains(c.id)) {
                return false;
            }
            seenIds.insert(c.id);
            c.critical = cCrit.toBool();
            if (!readOptionalString(co, QStringLiteral("method"), c.method)
                || !readOptionalString(co, QStringLiteral("expected"), c.expected)
                || !readOptionalString(co, QStringLiteral("observed"), c.observed)
                || !readOptionalString(co, QStringLiteral("advice"), c.advice)
                || !readOptionalString(co, QStringLiteral("limits"), c.limits)) {
                return false;
            }
            const QJsonValue durV = co.value(QStringLiteral("duration_ms"));
            if (!durV.isUndefined() && !durV.isNull()) {
                if (!parseStrictInt(durV, 0, 3600000, c.durationMs)) return false;
            }
            if (c.status == QStringLiteral("pass")) hasPass = true;
            else if (c.status == QStringLiteral("fail")) hasFail = true;
            out.checks.append(c);
        }

        // Sécurité stricte : pas de note chiffrée si un contrôle critique échoue ou reste non concluant.
        if (out.hasCriticalIssue()) {
            out.critical = true;
            out.score.reset();
        } else if (out.score.has_value()) {
            // Rejeter une note chiffrée sans preuve mesurée ou contradictoire avec les statuts observés.
            if (!hasPass && !hasFail) return false;
            if (*out.score == 100 && hasFail) return false;
            if (*out.score == 0 && hasPass && !hasFail) return false;
        }
        return true;
    }

    bool loadReport(const AuditReport& report) {
        if (report.checks.isEmpty()) return false;
        const bool hadPrevious = !previousById_.isEmpty();
        const bool modeChanged = hadPrevious && !previousMode_.isEmpty() && previousMode_ != report.mode;
        QMap<QString, QString> nextMap;
        diffs_.clear();
        prevStatusForCurrent_.clear();
        int regressed = 0, fixed = 0, unchanged = 0, added = 0, removed = 0;

        for (const auto& c : report.checks) {
            nextMap.insert(c.id, c.status);
            if (!hadPrevious) {
                diffs_.insert(c.id, QStringLiteral("—"));
                continue;
            }
            if (!previousById_.contains(c.id)) {
                diffs_.insert(c.id, QStringLiteral("Nouveau"));
                ++added;
                continue;
            }
            const QString prev = previousById_.value(c.id);
            prevStatusForCurrent_.insert(c.id, prev);
            if (prev == c.status) {
                diffs_.insert(c.id, QStringLiteral("Inchangé"));
                ++unchanged;
            } else if (prev == QStringLiteral("pass")
                       && (c.status == QStringLiteral("fail") || c.status == QStringLiteral("unknown"))) {
                diffs_.insert(c.id, QStringLiteral("Régression"));
                ++regressed;
            } else if ((prev == QStringLiteral("fail") || prev == QStringLiteral("unknown"))
                       && c.status == QStringLiteral("pass")) {
                diffs_.insert(c.id, QStringLiteral("Corrigé"));
                ++fixed;
            } else {
                diffs_.insert(c.id, QStringLiteral("Modifié"));
            }
        }
        if (hadPrevious) {
            for (auto it = previousById_.begin(); it != previousById_.end(); ++it) {
                if (!nextMap.contains(it.key())) ++removed;
            }
        }

        const QString prevModeForLabel = previousMode_;
        previousById_ = nextMap;
        previousMode_ = report.mode;
        currentReport_ = report;
        const int measured = currentReport_->measuredCount();
        if (currentReport_->hasCriticalIssue()) {
            currentReport_->critical = true;
            currentReport_->score.reset();
        } else if (measured == 0) {
            currentReport_->score.reset();
        }

        if (currentReport_->hasCriticalIssue()) {
            scoreLabel_->setText(QStringLiteral("Score suspendu — contrôle critique en échec ou non concluant"));
            scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #e07a6b;"));
        } else if (!currentReport_->score.has_value()) {
            scoreLabel_->setText(QStringLiteral("Score non calculé — contrôles mesurés insuffisants"));
            scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        } else {
            const int sc = *currentReport_->score;
            bool warning = false;
            for (const auto& c : currentReport_->checks)
                if (c.status == "fail" || c.status == "unknown") warning = true;
            scoreLabel_->setText(QStringLiteral("Score technique : %1/100").arg(sc));
            scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: %1;")
                .arg(!warning && sc >= 80 ? QStringLiteral("#78d66b") : QStringLiteral("#efb16b")));
        }

        metaLabel_->setText(QStringLiteral("%1  •  %5/%6 mesurés  •  Couverture du profil %2%  •  Confiance %3\n%4")
            .arg(modeLabel(currentReport_->mode))
            .arg(currentReport_->coverage)
            .arg(currentReport_->confidence, currentReport_->verdict).arg(measured).arg(report.checks.size()));

        if (hadPrevious) {
            const QString prefix = modeChanged
                ? QStringLiteral("Comparaison partielle (%1 → %2, identifiants communs) : ")
                      .arg(modeLabel(prevModeForLabel), modeLabel(report.mode))
                : (prevModeForLabel.isEmpty()
                       ? QStringLiteral("Comparaison avec référence chargée : ")
                       : QStringLiteral("Comparaison en mémoire : "));
            regressionLabel_->setText(
                QStringLiteral("%1%2 régression(s)  •  %3 corrigé(s)  •  %4 inchangé(s)%5%6")
                    .arg(prefix)
                    .arg(regressed).arg(fixed).arg(unchanged)
                    .arg(added > 0 ? QStringLiteral("  •  %1 nouveau(x)").arg(added) : QString())
                    .arg(removed > 0 ? QStringLiteral("  •  %1 absent(s) de ce profil").arg(removed) : QString()));
        } else {
            regressionLabel_->setText(
                QStringLiteral("Premier audit de cette session (%1 contrôles). Le prochain comparera par identifiant.")
                    .arg(currentReport_->checks.size()));
        }

        // Mettre à jour la liste des catégories
        const QString prevCat = categoryFilter_->currentData().toString();
        categoryFilter_->blockSignals(true);
        categoryFilter_->clear();
        categoryFilter_->addItem(QStringLiteral("Toutes catégories"), QStringLiteral("all"));
        QStringList cats;
        for (const auto& c : currentReport_->checks) {
            if (!cats.contains(c.category)) cats.append(c.category);
        }
        for (const QString& cat : cats) {
            categoryFilter_->addItem(categoryName(cat), cat);
        }
        const int idx = categoryFilter_->findData(prevCat);
        categoryFilter_->setCurrentIndex(idx >= 0 ? idx : 0);
        categoryFilter_->blockSignals(false);

        rebuildTree(false);
        updateControls();
        return true;
    }

    bool exportJsonFile(const QString& filePath) const {
        if (!currentReport_.has_value() || filePath.isEmpty()) return false;
        const auto& r = *currentReport_;
        const int measured = r.measuredCount();
        const bool hasValidScore = !r.hasCriticalIssue() && measured > 0 && r.score.has_value();
        QJsonObject root;
        root.insert(QStringLiteral("version"), r.version);
        root.insert(QStringLiteral("mode"), r.mode);
        if (hasValidScore) {
            root.insert(QStringLiteral("score"), *r.score);
        } else {
            root.insert(QStringLiteral("score"), QJsonValue::Null);
        }
        root.insert(QStringLiteral("measured_checks"), measured);
        root.insert(QStringLiteral("total_checks"), r.checks.size());
        root.insert(QStringLiteral("coverage"), r.coverage);
        root.insert(QStringLiteral("confidence"), r.confidence);
        root.insert(QStringLiteral("verdict"), r.verdict);
        root.insert(QStringLiteral("critical"), r.hasCriticalIssue());
        root.insert(QStringLiteral("notice"),
            QStringLiteral("Contrôles techniques locaux uniquement. Ne garantit pas l'anonymat sur Internet."));

        QJsonArray checksArr;
        for (const auto& c : r.checks) {
            QJsonObject co;
            co.insert(QStringLiteral("id"), c.id);
            co.insert(QStringLiteral("category"), c.category);
            co.insert(QStringLiteral("name"), c.name);
            co.insert(QStringLiteral("status"), c.status);
            co.insert(QStringLiteral("critical"), c.critical);
            co.insert(QStringLiteral("method"), c.method);
            co.insert(QStringLiteral("expected"), c.expected);
            co.insert(QStringLiteral("observed"), c.observed);
            co.insert(QStringLiteral("advice"), c.advice);
            co.insert(QStringLiteral("limits"), c.limits);
            co.insert(QStringLiteral("duration_ms"), c.durationMs);
            checksArr.append(co);
        }
        root.insert(QStringLiteral("checks"), checksArr);

        const QByteArray payload = QJsonDocument(root).toJson(QJsonDocument::Indented);
        return AuditBaseline::writeFile(filePath, payload);
    }

    QString buildSafeHtmlReport() const {
        if (!currentReport_.has_value()) return {};
        const auto& r = *currentReport_;
        const int measured = r.measuredCount();
        QString scoreTxt;
        if (r.hasCriticalIssue()) {
            scoreTxt = QStringLiteral("Suspendu (contrôle critique en échec ou non concluant)");
        } else if (measured == 0 || !r.score.has_value()) {
            scoreTxt = QStringLiteral("Non calculé (contrôles mesurés insuffisants)");
        } else {
            scoreTxt = QStringLiteral("%1/100").arg(*r.score);
        }

        QString html;
        html += QStringLiteral(
            "<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
            "<title>Rapport d'audit Antyx</title>"
            "<style>body{font-family:sans-serif;background:#ffffff;color:#1b2629;margin:20px;}"
            "h1{font-size:18px;margin-bottom:4px;} .meta{color:#495a5e;font-size:12px;margin-bottom:14px;}"
            "h2{font-size:15px;margin-top:18px;margin-bottom:4px;color:#225354;}"
            "p{font-size:12px;line-height:135%;margin-top:4px;margin-bottom:6px;}"
            "section{border-top:1px solid #cfd8da;break-inside:avoid;}"
            "body{max-width:820px;overflow-wrap:anywhere;}"
            "</style></head><body>");
        html += QStringLiteral("<h1>Rapport d’audit Antyx (%1)</h1>").arg(modeLabel(r.mode).toHtmlEscaped());
        html += QStringLiteral(
            "<div class=\"meta\">Score : <b>%1</b> | Mesurés : %5/%6 | Couverture : %2% | Confiance : %3 | Verdict : %4<br>"
            "<i>Contrôles techniques locaux uniquement. Ne garantit pas l’anonymat sur Internet.</i></div>")
            .arg(scoreTxt.toHtmlEscaped())
            .arg(r.coverage)
            .arg(r.confidence.toHtmlEscaped(), r.verdict.toHtmlEscaped())
            .arg(measured)
            .arg(r.checks.size());
        // A wide table truncates technical identifiers on A4. Put the items
        // requiring attention first and keep each observation next to its limits.
        int index = 0;
        for (const bool priority : {true, false}) {
            for (const auto& c : r.checks) {
                if (priority != (c.status == "fail" || c.status == "unknown")) continue;
                const auto color = c.status == "fail" ? "#a43325" : c.status == "unknown" ? "#88530c" : "#225354";
                const auto pageBreak = index && index % 4 == 0 ? "page-break-before:always;" : "";
                ++index;
                html += QStringLiteral("<section><h2 style='color:%1;%2'>%3 · %4</h2>")
                    .arg(color, pageBreak, statusLabel(c.status).toHtmlEscaped(), c.name.toHtmlEscaped());
                html += QStringLiteral("<div class='meta'>%1 · %2 · %3 ms · %4</div>")
                    .arg(categoryName(c.category).toHtmlEscaped(), c.id.toHtmlEscaped(),
                         QString::number(c.durationMs), c.critical ? QStringLiteral("Critique") : QStringLiteral("Non critique"));
                const auto field = [&html](const QString& name, const QString& value) {
                    html += QStringLiteral("<b>%1</b> %2<br>").arg(name, value.isEmpty()
                        ? QStringLiteral("—") : value.toHtmlEscaped());
                };
                html += QStringLiteral("<p>");
                field(QStringLiteral("Observé"), c.observed);
                field(QStringLiteral("Attendu"), c.expected);
                field(QStringLiteral("Méthode"), c.method);
                field(QStringLiteral("Conseil"), c.advice);
                field(QStringLiteral("Limites"), c.limits);
                html += QStringLiteral("</p></section>");
            }
        }
        html += QStringLiteral("</body></html>");
        return html;
    }

    bool exportHtmlFile(const QString& filePath) const {
        if (!currentReport_.has_value() || filePath.isEmpty()) return false;
        const QByteArray bytes = buildSafeHtmlReport().toUtf8();
        return AuditBaseline::writeFile(filePath, bytes);
    }

    bool exportPdfFile(const QString& filePath) const {
        if (!currentReport_.has_value() || filePath.isEmpty()) return false;
        QBuffer buffer;
        if (!buffer.open(QIODevice::WriteOnly)) return false;
        {
        QPdfWriter writer(&buffer);
        writer.setPageSize(QPageSize(QPageSize::A4));
        writer.setResolution(96);
        writer.setTitle(QStringLiteral("Rapport d'audit Antyx"));
        QTextDocument doc;
        doc.setHtml(buildSafeHtmlReport());
        doc.print(&writer);
        }
        return buffer.data().startsWith("%PDF-") && AuditBaseline::writeFile(filePath, buffer.data());
    }

    void startAudit(const QString& overrideMode = QString()) {
        if (running_) return;
#if !defined(Q_OS_LINUX)
        Q_UNUSED(overrideMode);
        setState("error", QStringLiteral("Le centre d’audit requiert Linux."));
        updateControls();
        return;
#else
        const QString mode = overrideMode.isEmpty() ? modeCombo_->currentData().toString() : overrideMode;
        if (!isValidMode(mode)) {
            setState("error", QStringLiteral("Mode d’audit invalide."));
            return;
        }
        const int idx = modeCombo_->findData(mode);
        if (idx >= 0) modeCombo_->setCurrentIndex(idx);

        const QString python = QStringLiteral("/usr/bin/python3");
        if (!QFileInfo(python).isExecutable()) {
            setState("error", QStringLiteral("/usr/bin/python3 indisponible."));
            return;
        }
        if (!extractScripts()) {
            setState("error", QStringLiteral("Scripts d’audit indisponibles dans les ressources."));
            return;
        }

        currentReport_.reset();
        diffs_.clear();
        prevStatusForCurrent_.clear();
        tree_->clear();
        detailPane_->clear();
        metaLabel_->clear();
        regressionLabel_->clear();
        running_ = true;
        stopping_ = false;
        stdoutBuf_.clear();
        progressBar_->setVisible(true);
        scoreLabel_->setText(QStringLiteral("Audit %1 en cours…").arg(modeLabel(mode).toLower()));
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: #efb16b;"));
        setState("running", QStringLiteral("Exécution de l’audit %1 (délai max %2 s)…")
            .arg(modeLabel(mode).toLower()).arg(timeoutForModeMs(mode) / 1000));
        updateControls();

        proc_ = std::make_unique<QProcess>();
        proc_->setWorkingDirectory(tempDir_->path());
        proc_->setProcessEnvironment(cleanAntyxEnv());
        proc_->setStandardInputFile(QProcess::nullDevice());

        timeoutTimer_ = std::make_unique<QTimer>();
        timeoutTimer_->setSingleShot(true);
        connect(timeoutTimer_.get(), &QTimer::timeout, this, [this] {
            if (!running_) return;
            cleanup(false);
            progressBar_->setVisible(false);
            setHeadline(QStringLiteral("Audit interrompu — délai maximal dépassé"), QStringLiteral("#e07a6b"));
            setState("error", QStringLiteral("Audit interrompu : délai maximal dépassé."));
            updateControls();
        });

        connect(proc_.get(), &QProcess::readyReadStandardOutput, this, [this] {
            if (!running_ || !proc_) return;
            const QByteArray chunk = proc_->readAllStandardOutput();
            if (stdoutBuf_.size() < kMaxStdoutBuf) {
                stdoutBuf_.append(chunk.left(kMaxStdoutBuf - stdoutBuf_.size()));
            }
        });

        connect(proc_.get(), &QProcess::readyReadStandardError, this, [this] {
            if (proc_) proc_->readAllStandardError();
        });

        connect(proc_.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
            if (!running_ || err != QProcess::FailedToStart) return;
            cleanup(false);
            progressBar_->setVisible(false);
            setHeadline(QStringLiteral("Audit impossible — démarrage échoué"), QStringLiteral("#e07a6b"));
            setState("error", QStringLiteral("Impossible de démarrer audit.py."));
            updateControls();
        });

        connect(proc_.get(), &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!running_) return;
            if (proc_) {
                const QByteArray tail = proc_->readAllStandardOutput();
                if (stdoutBuf_.size() < kMaxStdoutBuf) {
                    stdoutBuf_.append(tail.left(kMaxStdoutBuf - stdoutBuf_.size()));
                }
            }
            const bool userStopped = stopping_;
            const QByteArray raw = stdoutBuf_;
            cleanup(false);
            progressBar_->setVisible(false);

            if (userStopped) {
                setHeadline(QStringLiteral("Audit annulé — aucun résultat chargé"), QStringLiteral("#9fb0b4"));
                setState("stopped", QStringLiteral("Audit annulé par l’utilisateur."));
            } else {
                AuditReport parsed;
                if (exitStatus == QProcess::NormalExit && exitCode == 0 && parseAuditJson(raw, parsed)) {
                    loadReport(parsed);
                    setState("done", QStringLiteral("Audit terminé (%1 contrôles analysés).").arg(parsed.checks.size()));
                } else {
                    setHeadline(QStringLiteral("Audit non concluant — aucun score calculé"), QStringLiteral("#e07a6b"));
                    setState("error", QStringLiteral("Audit non concluant ou interrompu (aucun score calculé)."));
                }
            }
            updateControls();
        });

        timeoutTimer_->start(timeoutForModeMs(mode));
        proc_->start(python, {
            QStringLiteral("-I"),
            QStringLiteral("-B"),
            QDir(tempDir_->path()).filePath(QStringLiteral("audit.py")),
            mode
        });
#endif
    }

    void stopSync() {
        const bool wasRunning = running_;
        cleanup(true);
        if (progressBar_) progressBar_->setVisible(false);
        if (wasRunning) {
            setHeadline(QStringLiteral("Audit annulé — aucun résultat chargé"), QStringLiteral("#9fb0b4"));
            setState("stopped", QStringLiteral("Audit annulé par l’utilisateur."));
        }
        updateControls();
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
    QPushButton* saveRef_ = nullptr;
    QPushButton* openRef_ = nullptr;

    void baseline(bool save) {
        if (running_) return;
        if (save && !currentReport_.has_value()) return;
        const auto filter = QStringLiteral("Référence chiffrée (*.antyx)");
        const auto path = save
            ? QFileDialog::getSaveFileName(this, QStringLiteral("Enregistrer les résultats"),
                                           QStringLiteral("audit.antyx"), filter, nullptr,
                                           QFileDialog::DontUseNativeDialog)
            : QFileDialog::getOpenFileName(this, QStringLiteral("Comparer au prochain audit"),
                                           {}, filter, nullptr,
                                           QFileDialog::DontUseNativeDialog);
        if (path.isEmpty()) return;
        bool ok = false;
        const auto password = QInputDialog::getText(this, QStringLiteral("Référence chiffrée"),
            QStringLiteral("Phrase secrète (12 caractères minimum)"), QLineEdit::Password, {}, &ok);
        if (!ok) return;
        QJsonObject states;
        if (save && currentReport_) {
            for (const auto& c : currentReport_->checks) states.insert(c.id, c.status);
        }
        if (!AuditBaseline::transfer(save, path, password, states)) {
            setState("error", QStringLiteral("Échec. Vérifiez le fichier, la phrase et python3-cryptography."));
            return;
        }
        if (!save) {
            previousById_.clear();
            previousMode_.clear();
            for (auto it = states.begin(); it != states.end(); ++it)
                previousById_.insert(it.key(), it.value().toString());
            regressionLabel_->setText(QStringLiteral("Référence chargée pour le prochain audit."));
        }
        setState("done", save ? QStringLiteral("Référence chiffrée enregistrée.") : QStringLiteral("Référence chargée."));
    }

    static QString categoryName(const QString& key) {
        static const QMap<QString, QString> names{
            {"isolation_systeme", "Isolation système"}, {"reseau", "Réseau"},
            {"navigateur", "Navigateur"}, {"donnees_personnelles", "Données personnelles"},
            {"materiel", "Matériel"}, {"persistance", "Persistance"},
            {"incidents", "Incidents"}, {"transparence", "Transparence"}};
        return names.value(key, key);
    }
    static constexpr int kStopGraceMs = 3500;
    static constexpr int kMaxStdoutBuf = 256 * 1024;

    QComboBox* modeCombo_ = nullptr;
    QPushButton* startBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* exportJsonBtn_ = nullptr;
    QPushButton* exportHtmlBtn_ = nullptr;
    QPushButton* exportPdfBtn_ = nullptr;
    QLabel* scoreLabel_ = nullptr;
    QLabel* metaLabel_ = nullptr;
    QLabel* regressionLabel_ = nullptr;
    QProgressBar* progressBar_ = nullptr;
    QLineEdit* searchEdit_ = nullptr;
    QComboBox* statusFilter_ = nullptr;
    QComboBox* categoryFilter_ = nullptr;
    QComboBox* detailLevel_ = nullptr;
    QTreeWidget* tree_ = nullptr;
    QPlainTextEdit* detailPane_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    bool running_ = false;
    bool stopping_ = false;
    QByteArray stdoutBuf_;
    std::optional<AuditReport> currentReport_;
    QMap<QString, QString> previousById_;
    QString previousMode_;
    QMap<QString, QString> diffs_;
    QMap<QString, QString> prevStatusForCurrent_;
    std::unique_ptr<QTemporaryDir> tempDir_;
    std::unique_ptr<QProcess> proc_;
    std::unique_ptr<QTimer> timeoutTimer_;
    std::unique_ptr<QTimer> killTimer_;

    void applyStyle() {
        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QFrame#auditSummaryCard { background: #162327; border: 1px solid #223338; border-radius: 6px; }"
            "QComboBox, QLineEdit, QPushButton { background: #162327; color: #ece6d8; border: 1px solid #2c4147; border-radius: 4px; padding: 5px 10px; }"
            "QPushButton#auditStart { background: #204945; border-color: #efb16b; font-weight: 600; }"
            "QPushButton#auditStart:hover { background: #285c57; }"
            "QPushButton:hover, QComboBox:focus, QLineEdit:focus { border-color: #efb16b; }"
            "QPushButton:disabled, QComboBox:disabled { color: #6e7f83; border-color: #223338; background: #131e21; }"
            "QTreeWidget, QPlainTextEdit { background: #10191c; color: #ece6d8; border: 1px solid #223338; border-radius: 4px; }"
            "QTreeWidget::item { height: 28px; padding: 0px 6px; border-bottom: 1px solid #1b2a2e; }"
            "QTreeWidget::item:selected { background: #204945; color: #ece6d8; }"
            "QHeaderView::section { background: #162327; color: #c8c2b4; border: none; border-bottom: 1px solid #26383d; padding: 5px 8px; font-weight: 600; }"
            "QProgressBar { background: #10191c; border: 1px solid #223338; border-radius: 4px; }"
            "QProgressBar::chunk { background: #efb16b; border-radius: 3px; }"));
    }

    static QString modeLabel(const QString& mode) {
        if (mode == QStringLiteral("quick")) return QStringLiteral("Rapide");
        if (mode == QStringLiteral("full")) return QStringLiteral("Complet");
        if (mode == QStringLiteral("deep")) return QStringLiteral("Approfondi");
        return mode;
    }

    static QString statusLabel(const QString& st) {
        if (st == QStringLiteral("pass")) return QStringLiteral("Réussi");
        if (st == QStringLiteral("fail")) return QStringLiteral("Échec");
        if (st == QStringLiteral("unknown")) return QStringLiteral("Non concluant");
        if (st == QStringLiteral("na")) return QStringLiteral("Non applicable");
        return st;
    }

    static QColor statusColor(const QString& st) {
        if (st == QStringLiteral("pass")) return QColor(QStringLiteral("#78d66b"));
        if (st == QStringLiteral("fail")) return QColor(QStringLiteral("#e07a6b"));
        if (st == QStringLiteral("unknown")) return QColor(QStringLiteral("#efb16b"));
        return QColor(QStringLiteral("#9fb0b4"));
    }

    void setHeadline(const QString& text, const QString& color) {
        if (!scoreLabel_) return;
        scoreLabel_->setText(text);
        scoreLabel_->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: 600; color: %1;").arg(color));
    }

    void setState(const char* state, const QString& text) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(text);
    }

    void updateControls() {
        const bool hasReport = currentReport_.has_value();
#if defined(Q_OS_LINUX)
        modeCombo_->setEnabled(!running_);
        startBtn_->setEnabled(!running_);
        stopBtn_->setEnabled(running_ && !stopping_);
#else
        modeCombo_->setEnabled(false);
        startBtn_->setEnabled(false);
        stopBtn_->setEnabled(false);
#endif
        saveRef_->setEnabled(hasReport && !running_);
        openRef_->setEnabled(!running_);
        exportJsonBtn_->setEnabled(hasReport && !running_);
        exportHtmlBtn_->setEnabled(hasReport && !running_);
        exportPdfBtn_->setEnabled(hasReport && !running_);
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
            "audit.py", "launcher.py", "gateway.py", "bridge.py", "privacy_check.py", "online_check.py"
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

    static QProcessEnvironment cleanAntyxEnv() {
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        const QStringList keys = env.keys();
        for (const QString& k : keys) {
            if (k.startsWith(QStringLiteral("ANTYX_"))) {
                env.remove(k);
            }
        }
        return env;
    }

    bool matchesFilters(const AuditCheck& c) const {
        const QString stFilter = statusFilter_->currentData().toString();
        if (stFilter == QStringLiteral("fail") && c.status != QStringLiteral("fail")) return false;
        if (stFilter == QStringLiteral("critical") && !c.critical) return false;
        if (stFilter == QStringLiteral("unknown") && c.status != QStringLiteral("unknown")) return false;
        if (stFilter == QStringLiteral("pass") && c.status != QStringLiteral("pass")) return false;
        if (stFilter == QStringLiteral("regression") && diffs_.value(c.id) != QStringLiteral("Régression")) return false;

        const QString catFilter = categoryFilter_->currentData().toString();
        if (catFilter != QStringLiteral("all") && c.category != catFilter) return false;

        const QString q = searchEdit_->text().trimmed();
        if (!q.isEmpty()) {
            const bool hit = c.name.contains(q, Qt::CaseInsensitive)
                || c.id.contains(q, Qt::CaseInsensitive)
                || categoryName(c.category).contains(q, Qt::CaseInsensitive);
            if (!hit) return false;
        }
        return true;
    }

    void rebuildTree(bool preserveSelection = true) {
        QString prevSelectedId;
        if (preserveSelection && currentReport_.has_value()) {
            if (auto* cur = tree_->currentItem()) {
                const int curIdx = cur->data(0, Qt::UserRole).toInt();
                if (curIdx >= 0 && curIdx < currentReport_->checks.size()) {
                    prevSelectedId = currentReport_->checks[curIdx].id;
                }
            }
        }
        tree_->clear();
        if (!currentReport_.has_value()) {
            updateDetailPane();
            return;
        }
        QList<int> priorityIdx;
        QMap<QString, QList<int>> byCat;
        QStringList catOrder;

        for (int i = 0; i < currentReport_->checks.size(); ++i) {
            const auto& c = currentReport_->checks[i];
            if (!matchesFilters(c)) continue;
            if (c.status == QStringLiteral("fail") || (c.critical && c.status == QStringLiteral("unknown"))) {
                priorityIdx.append(i);
            }
            if (!byCat.contains(c.category)) catOrder.append(c.category);
            byCat[c.category].append(i);
        }

        auto addCheckRow = [this](QTreeWidgetItem* parent, int idx) {
            const auto& c = currentReport_->checks[idx];
            const QString diffTxt = diffs_.value(c.id, QStringLiteral("—"));
            auto* row = new QTreeWidgetItem(parent, {
                c.name,
                statusLabel(c.status),
                c.critical ? QStringLiteral("Oui") : QStringLiteral("—"),
                diffTxt
            });
            row->setData(0, Qt::UserRole, idx);
            row->setToolTip(0, c.name);
            row->setForeground(1, statusColor(c.status));
            if (diffTxt == QStringLiteral("Régression")) {
                row->setForeground(3, QColor(QStringLiteral("#e07a6b")));
            } else if (diffTxt == QStringLiteral("Corrigé")) {
                row->setForeground(3, QColor(QStringLiteral("#78d66b")));
            }
            return row;
        };

        QTreeWidgetItem* firstCheck = nullptr;
        QTreeWidgetItem* restoredCheck = nullptr;
        if (!priorityIdx.isEmpty()) {
            auto* prioGroup = new QTreeWidgetItem(tree_, {
                QStringLiteral("Échecs prioritaires (%1)").arg(priorityIdx.size()),
                QStringLiteral("Action requise"), QString(), QString()
            });
            prioGroup->setData(0, Qt::UserRole, -1);
            prioGroup->setForeground(0, QColor(QStringLiteral("#e07a6b")));
            auto f = prioGroup->font(0);
            f.setBold(true);
            prioGroup->setFont(0, f);
            for (int idx : priorityIdx) {
                auto* r = addCheckRow(prioGroup, idx);
                if (!firstCheck) firstCheck = r;
                if (!restoredCheck && !prevSelectedId.isEmpty() && currentReport_->checks[idx].id == prevSelectedId) {
                    restoredCheck = r;
                }
            }
            prioGroup->setExpanded(true);
        }

        for (const QString& cat : catOrder) {
            const auto& indices = byCat[cat];
            auto* group = new QTreeWidgetItem(tree_, {
                QStringLiteral("%1 (%2)").arg(categoryName(cat)).arg(indices.size()),
                QString(), QString(), QString()
            });
            group->setData(0, Qt::UserRole, -1);
            auto f = group->font(0);
            f.setBold(true);
            group->setFont(0, f);
            for (int idx : indices) {
                auto* r = addCheckRow(group, idx);
                if (!firstCheck) firstCheck = r;
                if (!restoredCheck && !prevSelectedId.isEmpty() && currentReport_->checks[idx].id == prevSelectedId) {
                    restoredCheck = r;
                }
            }
            group->setExpanded(true);
        }

        if (restoredCheck) tree_->setCurrentItem(restoredCheck);
        else if (firstCheck) tree_->setCurrentItem(firstCheck);
        updateDetailPane();
    }

    void updateDetailPane() {
        auto* cur = tree_->currentItem();
        if (!cur || !currentReport_.has_value()) {
            detailPane_->clear();
            return;
        }
        const int idx = cur->data(0, Qt::UserRole).toInt();
        if (idx < 0 || idx >= currentReport_->checks.size()) {
            detailPane_->setPlainText(
                QStringLiteral("%1\nSélectionnez un contrôle dans ce groupe pour afficher son détail.")
                    .arg(cur->text(0)));
            return;
        }
        const auto& c = currentReport_->checks[idx];
        const QString lvl = detailLevel_->currentData().toString();
        QString diffLine = diffs_.value(c.id, QStringLiteral("—"));
        if (prevStatusForCurrent_.contains(c.id)) {
            diffLine += QStringLiteral(" (avant : %1)").arg(statusLabel(prevStatusForCurrent_.value(c.id)));
        }
        QStringList lines;
        lines << QStringLiteral("%1").arg(c.name)
              << QStringLiteral("Statut : %1%2")
                     .arg(statusLabel(c.status), c.critical ? QStringLiteral(" (critique)") : QString())
              << QStringLiteral("Évolution : %1").arg(diffLine)
              << QString()
              << QStringLiteral("Pourquoi / Conseil :")
              << (c.advice.isEmpty() ? QStringLiteral("Aucun conseil particulier.") : c.advice);

        if (lvl == QStringLiteral("advanced") || lvl == QStringLiteral("expert")) {
            lines << QString()
                  << QStringLiteral("Catégorie : %1").arg(categoryName(c.category))
                  << QStringLiteral("Attendu : %1").arg(c.expected.isEmpty() ? QStringLiteral("—") : c.expected)
                  << QStringLiteral("Preuve / Observé : %1").arg(c.observed.isEmpty() ? QStringLiteral("—") : c.observed)
                  << QStringLiteral("Limites : %1").arg(c.limits.isEmpty() ? QStringLiteral("—") : c.limits);
        }
        if (lvl == QStringLiteral("expert")) {
            lines << QString()
                  << QStringLiteral("Identifiant : %1").arg(c.id)
                  << QStringLiteral("Méthode : %1").arg(c.method.isEmpty() ? QStringLiteral("—") : c.method)
                  << QStringLiteral("Durée : %1 ms").arg(c.durationMs);
        }
        detailPane_->setPlainText(lines.join(QLatin1Char('\n')));
    }

    void promptExport(const QString& fmt) {
        if (running_ || !currentReport_.has_value()) return;
        const QString filter = (fmt == QStringLiteral("json"))
            ? QStringLiteral("JSON (*.json)")
            : (fmt == QStringLiteral("html") ? QStringLiteral("HTML (*.html)") : QStringLiteral("PDF (*.pdf)"));
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Exporter le rapport d’audit"),
            QDir::home().filePath(QStringLiteral("antyx-audit.") + fmt), filter, nullptr,
            QFileDialog::DontUseNativeDialog);
        if (path.isEmpty()) return;
        bool ok = false;
        if (fmt == QStringLiteral("json")) ok = exportJsonFile(path);
        else if (fmt == QStringLiteral("html")) ok = exportHtmlFile(path);
        else if (fmt == QStringLiteral("pdf")) ok = exportPdfFile(path);
        setState(ok ? "done" : "error",
            ok ? QStringLiteral("Rapport exporté (%1).").arg(fmt.toUpper())
               : QStringLiteral("Échec de l’export du rapport."));
    }

    void requestStop() {
        if (!running_ || !proc_ || stopping_) return;
        stopping_ = true;
        if (timeoutTimer_) timeoutTimer_->stop();
        setState("running", QStringLiteral("Arrêt de l’audit en cours…"));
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
