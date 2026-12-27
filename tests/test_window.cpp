#include "../gui/audit_dialog.hpp"
#include "../gui/privacy_dialog.hpp"
#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDebug>
#include <QDialog>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QIcon>
#include <QImage>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStringList>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>

#include <cstdlib>

#define VERIFIER(condition, message)                                       \
    do {                                                                   \
        if (!(condition)) {                                                \
            qCritical().noquote() << "Échec ligne" << __LINE__ << message; \
            return EXIT_FAILURE;                                           \
        }                                                                  \
    } while (false)

namespace {
QTreeWidgetItem *chercher(QTreeWidget *arbre, const QString &nom,
                          QTreeWidgetItem *parent = nullptr)
{
    const int nombre = parent ? parent->childCount() : arbre->topLevelItemCount();
    for (int i = 0; i < nombre; ++i) {
        auto *item = parent ? parent->child(i) : arbre->topLevelItem(i);
        if (item->text(0) == nom)
            return item;
    }
    return nullptr;
}

bool selection(QTreeWidget *arbre, QLabel *titre, QTreeWidgetItem *item)
{
    return item && arbre->currentItem() == item && item->isSelected()
        && titre->text() == item->text(0);
}
} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    const bool diagnostic = qgetenv("ANTYX_TEST_LINUX") == "1";
    const bool testPrivacy = qgetenv("ANTYX_TEST_PRIVACY") == "1";
    const bool testAudit = qgetenv("ANTYX_TEST_AUDIT") == "1";
    QTimer::singleShot((diagnostic || testPrivacy || testAudit || qEnvironmentVariableIntValue("ANTYX_TEST_DEKTES")) ? 90000 : 10000, &app, [] {
        qCritical() << "Délai global dépassé";
        std::_Exit(EXIT_FAILURE);
    });

    AntyxWindow fenetre;
#if defined(Q_OS_LINUX)
    const QSize taille(780, 570);
#else
    const QSize taille(1100, 740);
#endif
    fenetre.resize(taille);
    fenetre.show();
    QApplication::processEvents();

    const QString chemin = qEnvironmentVariable("ANTYX_SCREENSHOT");
    if (!chemin.isEmpty()) {
        QImage image = fenetre.grab().toImage();
        VERIFIER(!image.isNull(), "Capture initiale impossible");
        if (image.size() != taille)
            image = image.scaled(taille, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
        image.setDevicePixelRatio(1.0);
        VERIFIER(image.size() == taille && image.save(chemin, "PNG"),
                 "Impossible d'enregistrer la capture PNG");
        const QImage fichier(chemin, "PNG");
        VERIFIER(fichier.size() == taille, "PNG illisible ou dimensions incorrectes");
    }

    auto *arbre = fenetre.findChild<QTreeWidget *>("boxes");
    auto *recherche = fenetre.findChild<QLineEdit *>("search");
    auto *titre = fenetre.findChild<QLabel *>("detailTitle");
    auto *journal = fenetre.findChild<QPlainTextEdit *>("journal");
    auto *lancerBoite = fenetre.findChild<QAction *>("launchBox");
    auto *badgeSession = fenetre.findChild<QLabel *>("sessionBadge");
    auto *resumePerms = fenetre.findChild<QLabel *>("permissionsSummary");
    auto *controle = fenetre.findChild<QAction *>("isolationCheck");
    auto *confidentialite = fenetre.findChild<QAction *>("privacyCheck");
    auto *centreAudit = fenetre.findChild<QAction *>("auditCenter");
    auto *sandboxie = fenetre.findChild<QAction *>("sandboxieStatus");

    VERIFIER(arbre && recherche && titre && journal && lancerBoite
             && badgeSession && resumePerms && controle && confidentialite && !centreAudit && sandboxie,
             "Composant principal absent");

    // Contrôles de mise en page compacte et de ressources.
    auto *details = fenetre.findChild<QWidget *>("detailsPage");
    VERIFIER(details && details->isAncestorOf(titre), "Titre absent de la page Détails");
    VERIFIER(!QFile::exists(":/bronze.png"), "Médaille encore présente dans les ressources");
    for (auto *label : details->findChildren<QLabel *>())
        VERIFIER(label->pixmap().isNull(), "Image résiduelle dans Détails");
    for (auto *cadre : details->findChildren<QFrame *>())
        VERIFIER(cadre->frameShape() != QFrame::VLine && cadre->frameShape() != QFrame::HLine,
                 "Séparateur résiduel dans Détails");
    VERIFIER(!QPixmap(":/shield.png").isNull() && !fenetre.windowIcon().pixmap(32, 32).isNull(),
             "Bouclier ou icône de fenêtre absent");

    // Vérifier l'absence totale de données ou actions de simulation/démo.
    VERIFIER(!fenetre.findChild<QLabel *>("simulation"), "Étiquette Simulation résiduelle");
    VERIFIER(!fenetre.findChild<QAction *>("run") && !fenetre.findChild<QAction *>("stop"),
             "Fausses actions run/stop encore présentes");
    VERIFIER(!fenetre.findChild<QAction *>("newBox") && !fenetre.findChild<QAction *>("deleteBox"),
             "Fausses actions newBox/deleteBox encore présentes");
    VERIFIER(!journal->toPlainText().contains("Simulation", Qt::CaseInsensitive),
             "Mention Simulation résiduelle dans le journal");
    for (auto *lbl : fenetre.findChildren<QLabel *>()) {
        VERIFIER(!lbl->text().contains("Simulation", Qt::CaseInsensitive),
                 "Mention Simulation résiduelle dans l'interface");
    }
    for (const QString &faux : QStringList{"Navigation", "Laboratoire", "Travail", "Téléchargements"}) {
        VERIFIER(!chercher(arbre, faux), "Fausse boîte de démonstration présente");
    }

    // Vérifier le retrait complet des 4 utilitaires X11 de l'arbre.
    const QStringList anciensX11{"xclock", "xcalc", "xeyes", "xedit"};
    for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
        auto *top = arbre->topLevelItem(i);
        for (int c = 0; c < arbre->columnCount(); ++c) {
            for (const auto &u : anciensX11)
                VERIFIER(!top->text(c).contains(u, Qt::CaseInsensitive), "Utilitaire X11 résiduel");
        }
    }

    VERIFIER(arbre->columnCount() == 5 && arbre->topLevelItemCount() >= 1,
             "Arborescence réelle attendue sur 5 colonnes");
    VERIFIER(arbre->currentItem() && selection(arbre, titre, arbre->currentItem()),
             "Sélection initiale absente ou non synchronisée");

    const auto compterVisibles = [&] {
        int visibles = 0;
        for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
            if (!arbre->topLevelItem(i)->isHidden())
                ++visibles;
        }
        return visibles;
    };

#if defined(Q_OS_LINUX)
    VERIFIER(lancerBoite->isEnabled(), "Lancer en boîte indisponible sous Linux");
    VERIFIER(controle->isEnabled(), "Diagnostic Linux indisponible sous Linux");
    VERIFIER(confidentialite->isEnabled(), "Contrôle confidentialité indisponible sous Linux");

    VERIFIER(fenetre.findChild<QPushButton *>("runPrivacyBtn") != nullptr,
             "Bouton Tester confidentialité absent");
    VERIFIER(confidentialite->text().contains("Dektès")
        && fenetre.findChild<QPushButton *>("runPrivacyBtn")->text()==confidentialite->text()
        && QFile::exists(":/dektes/session.mjs"), "Dektès absent du lanceur");
    auto *tools = fenetre.findChild<QMenu*>("toolsMenu");
    VERIFIER(tools && tools->actions().size() == 3 && tools->actions().first() == confidentialite
             && !fenetre.findChild<QPushButton*>("runAuditBtn") && !fenetre.findChild<QPushButton*>("runDiagBtn"),
             "Les actions dupliquées encombrent encore le lanceur");
    VERIFIER(!sandboxie->isEnabled(), "Diagnostic Sandboxie activé sous Linux");

    // Validation du Centre d'audit : parseur JSON, suspension score critique, filtres, régression et exports.
    {
        AuditCenterDialog::AuditReport rep1;
        const QByteArray jsonCrit = R"({
            "version":"1.0","mode":"full","score":92,"coverage":88,"confidence":"élevée",
            "verdict":"Échec critique détecté","critical":false,
            "checks":[
                {"id":"iso.net","category":"Isolation","name":"Réseau coupé","status":"fail","critical":true,
                 "method":"probe_net","expected":"blocked","observed":"packet <script>","advice":"Bloquer le réseau","limits":"local","duration_ms":12},
                {"id":"priv.gpc","category":"Confidentialité","name":"Signal GPC","status":"pass","critical":false,
                 "method":"pref","expected":"1","observed":"1","advice":"OK","limits":"navigateur","duration_ms":5}
            ]
        })";
        VERIFIER(AuditCenterDialog::parseAuditJson(jsonCrit, rep1), "Parseur JSON audit échoué");
        VERIFIER(rep1.hasCriticalIssue() && !rep1.score.has_value(),
                 "Le score chiffré doit être suspendu si un contrôle critique échoue");

        AuditCenterDialog::AuditReport badRep;
        VERIFIER(!AuditCenterDialog::parseAuditJson(R"({"version":"1.0","mode":"bad"})", badRep),
                 "Mode audit invalide accepté à tort");

        AuditCenterDialog historical(&fenetre);
        auto *auditDlg = &historical;
        auditDlg->show();
        QApplication::processEvents();
        VERIFIER(auditDlg && auditDlg->isVisible(), "Dialogue Centre d'audit non ouvert");
        VERIFIER(auditDlg->loadReport(rep1), "Chargement rapport 1 échoué");
        auto *auditScore = auditDlg->findChild<QLabel *>("auditScore");
        auto *auditTree = auditDlg->findChild<QTreeWidget *>("auditTree");
        auto *auditDetail = auditDlg->findChild<QPlainTextEdit *>("auditDetail");
        auto *auditLvl = auditDlg->findChild<QComboBox *>("auditDetailLevel");
        auto *auditReg = auditDlg->findChild<QLabel *>("auditRegression");
        VERIFIER(auditScore && auditTree && auditDetail && auditLvl && auditReg,
                 "Composants Centre d'audit absents");
        VERIFIER(auditScore->text().contains("suspendu", Qt::CaseInsensitive),
                 "Score non suspendu à l'affichage sur contrôle critique en échec");
        VERIFIER(auditTree->topLevelItemCount() >= 2
                 && auditTree->topLevelItem(0)->text(0).contains("Échecs prioritaires"),
                 "Regroupement Échecs prioritaires absent en tête");

        // Niveaux Simple / Avancé / Expert
        auditLvl->setCurrentIndex(auditLvl->findData("expert"));
        QApplication::processEvents();
        VERIFIER(auditDetail->toPlainText().contains("iso.net")
                 && auditDetail->toPlainText().contains("probe_net"),
                 "Vue expert incomplète");

        // Comparaison régression en mémoire par ID (iso.net corrigé, priv.gpc régressé)
        AuditCenterDialog::AuditReport rep2;
        const QByteArray jsonOk = R"({
            "version":"1.0","mode":"quick","score":75,"coverage":90,"confidence":"moyenne",
            "verdict":"Acceptable","critical":false,
            "checks":[
                {"id":"iso.net","category":"Isolation","name":"Réseau coupé","status":"pass","critical":true,
                 "method":"probe_net","expected":"blocked","observed":"blocked","advice":"OK","limits":"local","duration_ms":8},
                {"id":"priv.gpc","category":"Confidentialité","name":"Signal GPC","status":"fail","critical":false,
                 "method":"pref","expected":"1","observed":"0","advice":"Activer GPC","limits":"navigateur","duration_ms":4}
            ]
        })";
        VERIFIER(AuditCenterDialog::parseAuditJson(jsonOk, rep2) && rep2.score.has_value() && *rep2.score == 75,
                 "Parseur rapport 2 invalide");
        VERIFIER(auditDlg->loadReport(rep2), "Chargement rapport 2 échoué");
        VERIFIER(auditScore->text().contains("75/100"), "Score 75/100 attendu sans échec critique");
        VERIFIER(auditReg->text().contains("1 régression") && auditReg->text().contains("1 corrigé"),
                 "Comparaison régression en mémoire incorrecte :" << auditReg->text());

        // Exports JSON / HTML / PDF vers dossier temporaire (champs sûrs + échappement HTML)
        QTemporaryDir expDir;
        VERIFIER(expDir.isValid(), "QTemporaryDir export invalide");
        const QString jsonPath = expDir.filePath("audit.json");
        if (testAudit) {
            const auto path = expDir.filePath("comparison.antyx");
            QJsonObject states{{"iso.net", "pass"}, {"priv.gpc", "fail"}};
            const QString secret = QStringLiteral("test-only-secret");
            VERIFIER(AuditBaseline::transfer(true, path, secret, states), "Chiffrement impossible");
            QJsonObject decoded;
            VERIFIER(!AuditBaseline::transfer(false, path, "wrong-password", decoded), "Mauvais mot de passe accepté");
            VERIFIER(AuditBaseline::transfer(false, path, secret, decoded) && decoded == states, "Relecture impossible");
        }
        const QString htmlPath = expDir.filePath("audit.html");
        const QString pdfPath = expDir.filePath("audit.pdf");
        VERIFIER(auditDlg->loadReport(rep1), "Rechargement rapport critique échoué");
        VERIFIER(auditDlg->exportJsonFile(jsonPath), "Export JSON échoué");
        VERIFIER(auditDlg->exportHtmlFile(htmlPath), "Export HTML échoué");
        VERIFIER(auditDlg->exportPdfFile(pdfPath), "Export PDF échoué");

        QFile fj(jsonPath);
        VERIFIER(fj.open(QIODevice::ReadOnly), "Lecture export JSON échouée");
        const QJsonDocument jdoc = QJsonDocument::fromJson(fj.readAll());
        VERIFIER(jdoc.isObject() && jdoc.object().value("score").isNull(),
                 "Export JSON doit conserver score:null sur contrôle critique");

        QFile fh(htmlPath);
        VERIFIER(fh.open(QIODevice::ReadOnly), "Lecture export HTML échouée");
        const QString htxt = QString::fromUtf8(fh.readAll());
        VERIFIER(!htxt.contains("<script>") && htxt.contains("&lt;script&gt;"),
                 "Échappement HTML défaillant");

        QFile fp(pdfPath);
        VERIFIER(fp.open(QIODevice::ReadOnly) && fp.read(5) == "%PDF-",
                 "Export PDF invalide (en-tête %PDF- manquant)");

        // Tests de durcissement : preuves de score invalides, score null non critique,
        // comparaison inter-modes, exports complets, détails fiables, annulation propre et baseline.
        {
            AuditCenterDialog::AuditReport inv;
            // Flottants, durée négative, verdict vide, score sans preuve mesurée ou contradictoire.
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":85.5,"coverage":90,"confidence":"moyenne","verdict":"OK","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"pass","critical":false}]})",
                         inv),
                     "Score flottant accepté à tort");
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":85,"coverage":90.2,"confidence":"moyenne","verdict":"OK","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"pass","critical":false}]})",
                         inv),
                     "Couverture flottante acceptée à tort");
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":85,"coverage":90,"confidence":"moyenne","verdict":"OK","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"pass","critical":false,"duration_ms":-3}]})",
                         inv),
                     "Durée négative acceptée à tort");
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":90,"coverage":50,"confidence":"faible","verdict":"Aucun mesuré","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"unknown","critical":false}]})",
                         inv),
                     "Score chiffré sans contrôle mesuré accepté à tort");
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":100,"coverage":100,"confidence":"élevée","verdict":"Contradiction","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"fail","critical":false}]})",
                         inv),
                     "Score 100 avec contrôle en échec accepté à tort");
            VERIFIER(!AuditCenterDialog::parseAuditJson(
                         R"({"version":"1.0","mode":"quick","score":0,"coverage":100,"confidence":"élevée","verdict":"Contradiction","critical":false,"checks":[{"id":"a","category":"reseau","name":"A","status":"pass","critical":false}]})",
                         inv),
                     "Score 0 avec uniquement des réussites accepté à tort");

            // Score null sans problème critique : message honnête (UI + HTML) et catégorie humaine + champs complets.
            AuditCenterDialog::AuditReport repUnk;
            const QByteArray jsonUnk = R"({
                "version":"1.0","mode":"full","score":null,"coverage":20,"confidence":"faible",
                "verdict":"Mesures indisponibles","critical":false,
                "checks":[
                    {"id":"net.dns","category":"isolation_systeme","name":"DNS isolé","status":"unknown","critical":false,
                     "method":"probe","expected":"isolé","observed":"inconnu","advice":"Vérifier","limits":"sandbox","duration_ms":7}
                ]
            })";
            VERIFIER(AuditCenterDialog::parseAuditJson(jsonUnk, repUnk)
                     && !repUnk.hasCriticalIssue() && !repUnk.score.has_value(),
                     "Rapport score:null non critique refusé à tort");
            VERIFIER(auditDlg->loadReport(repUnk), "Chargement rapport score:null échoué");
            VERIFIER(auditScore->text().contains("non calculé", Qt::CaseInsensitive)
                     && !auditScore->text().contains("critique", Qt::CaseInsensitive),
                     "Libellé trompeur pour score null non critique :" << auditScore->text());
            // Comparaison inter-modes : rep1 (full, 2 contrôles) -> repUnk (full, 1 nouveau, 2 absents)
            VERIFIER(auditReg->text().contains("2 absent(s) de ce profil"),
                     "Contrôles absents du profil non signalés :" << auditReg->text());

            // Comparaison inter-modes explicite (full -> quick)
            VERIFIER(auditDlg->loadReport(rep2), "Chargement rep2 (quick) échoué");
            VERIFIER(auditReg->text().contains("Comparaison partielle")
                     && auditReg->text().contains("Complet") && auditReg->text().contains("Rapide"),
                     "Comparaison entre deux modes différents non signalée :" << auditReg->text());

            // Export HTML honnête et complet sur repUnk (catégorie humaine, attendu, limites, score non calculé)
            VERIFIER(auditDlg->loadReport(repUnk), "Rechargement repUnk échoué");
            const QString unkHtml = expDir.filePath("audit_unk.html");
            const QString unkJson = expDir.filePath("audit_unk.json");
            VERIFIER(auditDlg->exportHtmlFile(unkHtml) && auditDlg->exportJsonFile(unkJson),
                     "Exports repUnk échoués");
            QFile fuh(unkHtml);
            VERIFIER(fuh.open(QIODevice::ReadOnly), "Lecture HTML repUnk échouée");
            const QString uh = QString::fromUtf8(fuh.readAll());
            VERIFIER(uh.contains("Non calculé") && !uh.contains("Suspendu")
                     && uh.contains("Isolation système") && uh.contains("net.dns")
                     && uh.contains("isolé") && uh.contains("sandbox") && uh.contains("0/1"),
                     "Export HTML incomplet ou trompeur");
            QFile fuj(unkJson);
            VERIFIER(fuj.open(QIODevice::ReadOnly), "Lecture JSON repUnk échouée");
            const QJsonObject ujo = QJsonDocument::fromJson(fuj.readAll()).object();
            VERIFIER(ujo.value("score").isNull() && ujo.value("measured_checks").toInt(-1) == 0
                     && ujo.value("total_checks").toInt(-1) == 1,
                     "Export JSON repUnk incomplet");

            // Fiabilité du panneau Détail : sélection d'un en-tête de groupe et évolution précédente.
            VERIFIER(auditTree->topLevelItemCount() >= 1, "Arbre vide sur repUnk");
            auditTree->setCurrentItem(auditTree->topLevelItem(0));
            QApplication::processEvents();
            VERIFIER(auditDetail->toPlainText().contains("Sélectionnez un contrôle"),
                     "Panneau détail muet sur sélection d'un groupe");
            VERIFIER(auditDlg->loadReport(rep1) && auditDlg->loadReport(rep2),
                     "Enchaînement rep1->rep2 échoué");
            VERIFIER(auditDetail->toPlainText().contains("avant :"),
                     "Statut précédent absent du panneau détail :" << auditDetail->toPlainText());

            // Statut périmé après annulation (stopSync pendant un audit lancé).
            auto *auditStatusLbl = auditDlg->findChild<QLabel *>("auditStatus");
            VERIFIER(auditStatusLbl, "auditStatus absent");
            auditDlg->startAudit(QStringLiteral("quick"));
            auditDlg->stopSync();
            QApplication::processEvents();
            VERIFIER(!auditScore->text().contains("en cours", Qt::CaseInsensitive)
                     && auditStatusLbl->property("state").toString() == "stopped",
                     "Statut ou titre périmé après annulation :" << auditScore->text()
                     << auditStatusLbl->property("state").toString());

            // Durcissement AuditBaseline : refus CR/NUL dans mot de passe, lien symbolique et états invalides.
            QJsonObject badStates{{"iso.net", "bogus"}};
            const QString targetPath = expDir.filePath("target.antyx");
            const QString linkPath = expDir.filePath("link.antyx");
            QFile tf(targetPath);
            VERIFIER(tf.open(QIODevice::WriteOnly) && tf.write("dummy") == 5, "Création fichier test échouée");
            tf.close();
            VERIFIER(QFile::link(targetPath, linkPath), "Création lien symbolique test échouée");
            VERIFIER(!AuditBaseline::transfer(true, targetPath, QStringLiteral("long-secret\rline"), badStates),
                     "Mot de passe contenant CR accepté à tort");
            VERIFIER(!AuditBaseline::transfer(true, targetPath, QStringLiteral("long-secret-valid"), badStates),
                     "Statut invalide accepté à tort pour baseline");
            QJsonObject outStates;
            VERIFIER(!AuditBaseline::transfer(false, linkPath, QStringLiteral("long-secret-valid"), outStates),
                     "Lien symbolique accepté à tort pour lecture baseline");
        }

        VERIFIER(auditDlg->close(), "Fermeture Centre d'audit échouée");
        QApplication::processEvents();
    }

    // Vérification pure du parseur JSON et des verdicts BrowserLeaks (sans lancer de processus).
    {
        VERIFIER(!antyx::Comparison::parse("{}"), "Mesure incomplète acceptée");
        VERIFIER(!antyx::Comparison::parse(R"({"before":"0000000000","after":"1111111111"})"),
                 "Score sans témoins accepté");
        PrivacyCheckDialog::OnlineResults report;
        QByteArray batch;
        for (int i = 0; i < 5000; ++i) batch += "EVENT DENY invalid 0 0\n";
        batch += "CHECK webr";
        VERIFIER(report.append(batch).isEmpty(), "Fragment interprété trop tôt");
        VERIFIER(report.append("tc disabled\r\nCHECK dns error\nCHECK ip visible\n").size() == 3,
                 "Fragment perdu après un gros lot de décisions");
        const auto slugs = QByteArray("javascript canvas webgl fonts geo features tls proxy quic tcp http2 "
                                      "chrome webgpu client-hints css rects donottrack flash silverlight java resource-urls").split(' ');
        for (const auto& page : slugs) report.append("CHECK " + page + " unknown\n");
        VERIFIER(report.complete() && report.unknown == 21 && report.interpreted() == 2 && report.errors == 1,
                 "Couverture BrowserLeaks incorrecte");
        report.append("CHECK ip disabled\n");
        VERIFIER(!report.complete() && report.malformed, "Résultat dupliqué accepté");
        PrivacyCheckDialog::OnlineResults invalid;
        invalid.append(QByteArray(513, 'x'));
        VERIFIER(invalid.malformed && invalid.partial.isEmpty(), "Ligne démesurée conservée");
        PrivacyCheckDialog::OnlineResults browserScan;
        browserScan.provider = "browserscan";
        browserScan.append("CHECK ip unknown\nCHECK webrtc unreported\nCHECK canvas unknown\nCHECK screen dimensions\n");
        VERIFIER(browserScan.complete() && browserScan.interpreted() == 2 && browserScan.unknown == 2,
                 "Déclaration WebRTC du site perdue");
        PrivacyCheckDialog::OnlineResults whoer;
        whoer.provider = "whoer";
        whoer.append("READY\nEVENT DENY invalid 0 0\nEVENT ALLOW whoer.net 0 0\n"
                     "CHECK ip visible\nCHECK dns unknown\nCHECK webrtc unknown\nCHECK screen dimensions\n");
        VERIFIER(whoer.complete() && whoer.interpreted() == 2 && whoer.allowed == 1 && whoer.denied == 1,
                 "Couverture ou compteurs du site erronés");
        for (auto line : {"CHECK canvas signature\n", "CHECK ip disabled\n", "CHECK screen visible\n"}) {
            PrivacyCheckDialog::OnlineResults wrong;
            wrong.provider = "ipleak";
            wrong.append(line);
            VERIFIER(wrong.malformed, "Champ externe inattendu accepté");
        }
#if defined(Q_OS_LINUX)
        PrivacyCheckDialog consent(nullptr, {}, {}, []() -> std::optional<QString> {
            return QString("127.0.0.1:1024");
        });
        auto* sites = consent.findChild<QMenu*>("privacySites");
        VERIFIER(sites && sites->actions().size() == 5, "Choix du site absent");
        const QStringList hosts{"browserleaks.com", "ipleak.net", "www.browserscan.net",
                                "pixelscan.net/fingerprint-check", "whoer.net"};
        for (int i = 0; i < hosts.size(); ++i) {
            auto* verify = sites->actions().at(i);
            bool confirmed = false;
            QTimer::singleShot(0, &consent, [&] {
                auto* question = consent.findChild<QMessageBox*>();
                if (!question) return;
                confirmed = question->defaultButton() == question->button(QMessageBox::No)
                    && question->text().contains(hosts[i]) && question->text().contains("SOCKS5")
                    && !question->text().contains("127.0.0.1");
                question->reject();
            });
            verify->trigger();
            VERIFIER(confirmed && consent.currentState() == "idle", "Consentement absent ou refus ignoré");
        }
#endif
        PrivacyCheckDialog invalidRoute(nullptr, {}, {}, []() -> std::optional<QString> {
            return std::nullopt;
        });
        auto *online = invalidRoute.findChild<QAction *>("site_browserleaks");
        VERIFIER(online, "Action de test externe absente");
        online->trigger();
        VERIFIER(invalidRoute.currentState() == "error", "Test externe non refusé sans route valide");
        QList<PrivacyCheckDialog::LocalCheck> parsed;
        VERIFIER(PrivacyCheckDialog::parseLocalJson(
                     R"({"checks":[{"name":"A","passed":true,"advice":"OK"},{"name":"B","passed":false,"advice":"Fix"}]})",
                     parsed)
                 && parsed.size() == 2 && parsed[0].passed && !parsed[1].passed,
                 "Parseur JSON local invalide");
        VERIFIER(!PrivacyCheckDialog::parseLocalJson("{}", parsed), "JSON vide accepté à tort");
        VERIFIER(PrivacyCheckDialog::verdictLabel("visible") == "IP visible"
                 && PrivacyCheckDialog::verdictLabel("gpc") == "signal GPC actif"
                 && PrivacyCheckDialog::verdictLabel("unknown") == "non concluant"
                 && PrivacyCheckDialog::verdictLabel("bogus").isEmpty(),
                 "Table des verdicts BrowserLeaks invalide");
    }

    // Accueil V2 : deux onglets supérieurs, lanceur intégré directement dans l'onglet 1.
    auto *onglets = fenetre.findChild<QTabWidget *>("mainTabs");
    VERIFIER(onglets && onglets->count() == 2 && onglets->currentIndex() == 0,
             "Onglets principaux Lancer / Journal et diagnostic attendus");
    auto *dlg = fenetre.findChild<QDialog *>("appDialog");
    VERIFIER(dlg && dlg->isVisible() && !dlg->isWindow(),
             "AppLauncherDialog doit être intégré directement en QWidget visible");
    auto *demarrer = dlg->findChild<QPushButton *>("appStart");
    auto *statut = dlg->findChild<QLabel *>("appStatus");
    VERIFIER(demarrer && statut, "Contrôles du lanceur intégré absents");
    VERIFIER(statut->property("state").toString() != "running"
             && statut->property("state").toString() != "starting",
             "Aucun lancement automatique au démarrage");

    // Fermer puis rouvrir via launchBox doit fonctionner proprement.
    VERIFIER(dlg->close(), "Fermeture du lanceur intégré échouée");
    QApplication::processEvents();
    VERIFIER(!dlg->isVisible(), "Lanceur encore visible après fermeture");
    onglets->setCurrentIndex(1);
    QApplication::processEvents();
    const int gauche = titre->mapTo(details, QPoint(0, 0)).x();
    VERIFIER(gauche >= 0 && gauche <= 32 && titre->alignment().testFlag(Qt::AlignLeft),
             "Titre de Détails non aligné à gauche ou marge supérieure à 32 px");

    // Aucun chemin système/utilisateur divulgué dans l'arbre.
    const QStringList cheminsInterdits{"/usr/bin/", "/usr/lib/", "/home/", "/opt/", "/tmp/"};
    for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
        auto *top = arbre->topLevelItem(i);
        for (int c = 0; c < arbre->columnCount(); ++c) {
            for (const auto &p : cheminsInterdits)
                VERIFIER(!top->text(c).contains(p), "Chemin divulgué dans l'arbre");
        }
    }

    // Filtre dans l'onglet 2.
    auto *sessionRow = chercher(arbre, "Session Linux");
    VERIFIER(sessionRow && selection(arbre, titre, sessionRow), "Ligne Session Linux attendue");
    recherche->setText("Aucun résultat Antyx 42");
    VERIFIER(compterVisibles() == 0 && !arbre->currentItem(), "Filtre vide incorrect");
    recherche->setText("sEsSiOn");
    VERIFIER(compterVisibles() == 1 && !sessionRow->isHidden(), "Filtre sur Session Linux incorrect");
    recherche->clear();
    VERIFIER(compterVisibles() == 1, "Restauration après recherche incomplète");

    // launchBox ramène sur l'onglet 1 et réaffiche appDialog.
    lancerBoite->trigger();
    QApplication::processEvents();
    VERIFIER(onglets->currentIndex() == 0 && dlg->isVisible(),
             "launchBox doit revenir à l'onglet Lancer et réafficher appDialog");
#elif defined(Q_OS_WIN)
    const int gauche = titre->mapTo(details, QPoint(0, 0)).x();
    VERIFIER(gauche >= 0 && gauche <= 32 && titre->alignment().testFlag(Qt::AlignLeft),
             "Titre de Détails non aligné à gauche ou marge supérieure à 32 px");
    auto *boutonLancer = fenetre.findChild<QPushButton *>("primaryLaunch");
    VERIFIER(lancerBoite->isEnabled() && boutonLancer && boutonLancer->isEnabled(),
             "Lancer en boîte indisponible sous Windows");
    VERIFIER(!controle->isEnabled(), "Diagnostic Linux activé sous Windows");
    VERIFIER(!confidentialite->isEnabled(), "Contrôle confidentialité activé sous Windows");

    VERIFIER(!diagnostic, "Diagnostic Linux demandé sous Windows");
    VERIFIER(sandboxie->isEnabled(), "Diagnostic Sandboxie indisponible sous Windows");

    auto *moteur = chercher(arbre, "Sandboxie (Windows)");
    VERIFIER(moteur, "Entrée moteur Windows absente");
    VERIFIER(selection(arbre, titre, moteur), "Moteur Windows non sélectionné par défaut");
    auto *svc = chercher(arbre, "Service SbieSvc", moteur);
    auto *drv = chercher(arbre, "Pilote SbieDrv", moteur);
    VERIFIER(svc && drv, "Composants SbieSvc/SbieDrv absents");

    recherche->setText("Aucun résultat Antyx 42");
    VERIFIER(compterVisibles() == 0 && !arbre->currentItem(), "Filtre vide incorrect");
    recherche->setText("sBiEsVc");
    VERIFIER(compterVisibles() == 1 && !moteur->isHidden() && !svc->isHidden(),
             "Filtre sur SbieSvc incorrect");
    recherche->clear();
    VERIFIER(compterVisibles() == 1 && !drv->isHidden(), "Restauration après recherche incomplète");

    arbre->setCurrentItem(svc);
    VERIFIER(selection(arbre, titre, svc), "Sélection de Service SbieSvc incorrecte");

    const QString avantSbie = journal->toPlainText();
    sandboxie->trigger();
    QApplication::processEvents();
    const QString apresSbie = journal->toPlainText();
    VERIFIER(apresSbie.startsWith(avantSbie), "Historique du journal altéré");
    VERIFIER(apresSbie.mid(avantSbie.size()).split('\n').filter("[Sandboxie]").size() == 1,
             "Une seule ligne [Sandboxie] attendue dans le journal");
#else
    VERIFIER(!controle->isEnabled() && !diagnostic, "Diagnostic Linux actif hors Linux");
#endif

    if (diagnostic) {
        const QString avantTest = journal->toPlainText();
        controle->trigger();
        VERIFIER(!controle->isEnabled(), "Diagnostic non verrouillé dès le lancement");
        VERIFIER(journal->isVisible(), "Journal masqué pendant le diagnostic");
        QEventLoop boucle;
        QTimer limite;
        limite.setSingleShot(true);
        QObject::connect(&limite, &QTimer::timeout, &boucle, &QEventLoop::quit);
        QObject::connect(controle, &QAction::changed, &boucle, [&] {
            if (controle->isEnabled())
                boucle.quit();
        });
        limite.start(30000);
        boucle.exec();
        VERIFIER(limite.isActive() && controle->isEnabled(), "Diagnostic non terminé en 30 s");
        const QString apresTest = journal->toPlainText();
        const QString succes = "[Diagnostic Linux] 7 contrôles réussis";
        VERIFIER(apresTest.startsWith(avantTest), "Historique du journal remplacé");
        const auto lignes = apresTest.mid(avantTest.size()).split('\n');
        VERIFIER(lignes.filter("[Diagnostic Linux]") == QStringList{succes},
                 "Résultat Linux absent, incorrect ou multiple :" << lignes);
    }

#if defined(Q_OS_LINUX)
    if (qEnvironmentVariableIntValue("ANTYX_TEST_DEKTES") == 1) {
        auto *button = fenetre.findChild<QPushButton *>("runPrivacyBtn");
        auto *status = fenetre.findChild<QLabel *>("appStatus");
        auto *stop = fenetre.findChild<QPushButton *>("appStop");
        VERIFIER(button && status && stop, "Commandes Dektès manquantes");
        bool confirmed=false;
        auto runLocal=[&] {
            confirmed=false;
            QTimer::singleShot(0, [&] {
                auto *ask=qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
                if (ask && ask->button(QMessageBox::No)) {
                    confirmed=ask->button(QMessageBox::No)->text()=="Local uniquement"
                        && ask->defaultButton()==ask->button(QMessageBox::Cancel);
                    ask->button(QMessageBox::No)->click();
                }
            });
            button->click();
        };
        runLocal();
        VERIFIER(confirmed, "Confirmation locale absente");
        VERIFIER(!button->isEnabled(), "Double lancement Dektès possible");
        QElapsedTimer elapsed;
        elapsed.start();
        while (elapsed.elapsed() < 18000 && status->property("state").toString() == "starting")
            QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 100);
        VERIFIER(status->property("state").toString() == "running", "Démarrage Dektès échoué" << status->text());
        stop->click();
        elapsed.restart();
        while (elapsed.elapsed() < 5000 && !button->isEnabled())
            QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 100);
        VERIFIER(button->isEnabled(), "Arrêt Dektès échoué");
        auto *report = fenetre.findChild<QDialog *>("dektesDialog");
        VERIFIER(report && report->isVisible(), "Grille native Dektès absente");
        auto *grid = report->findChild<QTreeWidget *>("privacyResults");
        auto *detail = report->findChild<QPlainTextEdit *>("privacyDetail");
        VERIFIER(grid && detail && grid->topLevelItemCount()==0, "Mesures après annulation");
        report->close();
        runLocal();
        VERIFIER(confirmed, "Confirmation locale absente");
        elapsed.restart();
        while (elapsed.elapsed()<70000 && !button->isEnabled()) {
            QApplication::processEvents();
            QThread::msleep(25);
        }
        VERIFIER(grid->topLevelItemCount()==127 && grid->columnCount()==4, "Comparaison Dektès incomplète" << status->text());
        for (int i=0;i<127;++i) {
            auto *item=grid->topLevelItem(i);
            grid->setCurrentItem(item);
            VERIFIER(!item->text(0).isEmpty() && !item->text(1).isEmpty() && !item->text(2).isEmpty()
                     && !item->text(3).isEmpty() && detail->toPlainText().contains(item->text(0)), "Détail manquant" << i);
        }
        auto *differences=report->findChild<QComboBox *>();
        VERIFIER(differences && differences->findData("values")>=0,"Filtre des valeurs absent");
        differences->setCurrentIndex(differences->findData("values"));
        int changed=0;
        for (int i=0;i<127;++i) {
            auto *item=grid->topLevelItem(i);
            if (!item->isHidden()) {
                ++changed;
                VERIFIER(item->text(3).contains(" → "),"Valeur avant/après absente");
            }
        }
        VERIFIER(changed>0,"Aucune différence entre les profils Firefox");
        differences->setCurrentIndex(0);
        auto *query=report->findChild<QLineEdit *>();
        VERIFIER(query, "Recherche Dektès absente");
        query->setText("WebRTC");
        VERIFIER(grid->currentItem() && detail->toPlainText().contains("WebRTC",Qt::CaseInsensitive), "Recherche sans résultat");
        query->clear();
        grid->setCurrentItem(grid->topLevelItem(6));
        grid->scrollToTop();
        QApplication::processEvents();
        const auto capture=qEnvironmentVariable("ANTYX_DEKTES_SCREENSHOT");
        if (!capture.isEmpty()) VERIFIER(report->grab().save(capture), "Capture Dektès impossible");
        report->close();
    }
    if (testPrivacy) {
        // Keep the retired dialog's regression suite independent of the new entry point.
        PrivacyCheckDialog legacy(&fenetre, {}, []{}, []{ return std::optional<QString>(QString()); }, []{});
        legacy.show();
        legacy.startLocalScan();
        QApplication::processEvents();
        QDialog *privDlg = &legacy;
        VERIFIER(privDlg && privDlg->isVisible(), "Dialogue de confidentialité absent");
        auto *scoreLbl = privDlg->findChild<QLabel *>("privacyScore");
        auto *privTree = privDlg->findChild<QTreeWidget *>("privacyResults");
        auto *privStatus = privDlg->findChild<QLabel *>("privacyStatus");
        VERIFIER(scoreLbl && privTree && privStatus, "Composants du dialogue confidentialité absents");

        QEventLoop bouclePriv;
        QTimer limPriv;
        limPriv.setSingleShot(true);
        QTimer pollPriv;
        QObject::connect(&limPriv, &QTimer::timeout, &bouclePriv, &QEventLoop::quit);
        QObject::connect(&pollPriv, &QTimer::timeout, &bouclePriv, [&] {
            const QString st = privStatus->property("state").toString();
            if (st == "done" || st == "error" || st == "stopped")
                bouclePriv.quit();
        });
        limPriv.start(95000);
        pollPriv.start(100);
        bouclePriv.exec();
        pollPriv.stop();

        VERIFIER(limPriv.isActive(), "Scan local confidentialité expiré");
        VERIFIER(privStatus->property("state").toString() == "done",
                 "Scan local confidentialité non concluant :" << privStatus->text());
        VERIFIER(scoreLbl->text().contains("Protections Firefox") && scoreLbl->text().contains("→") && scoreLbl->text().contains("5/5"),
                 "Score Protections Firefox absent :" << scoreLbl->text());
        VERIFIER(privTree->topLevelItemCount() == 19 && privTree->columnCount() == 4,
                 "Nombre de contrôles insuffisant :" << privTree->topLevelItemCount());

        VERIFIER(privDlg->findChild<QAction*>("openAudit") && privDlg->findChild<QAction*>("openIsolation"),
                 "Les autres diagnostics doivent rester disponibles");
        auto* note = privDlg->findChild<QLabel*>("privacyDetail");
        for (int i = 0; i < privTree->topLevelItemCount(); ++i) {
            auto* row = privTree->topLevelItem(i);
            privTree->setCurrentItem(row);
            VERIFIER(!row->text(1).isEmpty() && !row->text(2).isEmpty() && !row->text(3).isEmpty()
                     && note && note->text().size() > 45, "Mesure ou explication manquante");
        }
        privTree->setCurrentItem(privTree->topLevelItem(0));
        privTree->scrollToTop();
        QApplication::processEvents();
        const auto compact = qEnvironmentVariable("ANTYX_COMPACT_SCREENSHOT");
        if (!compact.isEmpty()) {
            const auto prior = privDlg->size();
            privDlg->resize(580, 465);
            QApplication::processEvents();
            VERIFIER(privDlg->grab().save(compact, "PNG"), "Capture compacte impossible");
            privDlg->resize(prior);
            QApplication::processEvents();
        }
        const QString capPriv = qEnvironmentVariable("ANTYX_PRIVACY_SCREENSHOT");
        if (!capPriv.isEmpty()) {
            VERIFIER(privDlg->grab().save(capPriv, "PNG"),
                     "Impossible d'enregistrer la capture du dialogue confidentialité");
        }
        auto *scan = dynamic_cast<PrivacyCheckDialog *>(privDlg);
        VERIFIER(scan, "Dialogue Firefox introuvable");
        scan->startLocalScan();
        scan->stopSync();
        VERIFIER(scan->currentState() == "stopped" && scoreLbl->text().contains("interrompu"),
                 "Résultat périmé après annulation du test Firefox");
        VERIFIER(privDlg->close(), "Fermeture du dialogue confidentialité échouée");
        QApplication::processEvents();
    }
    if (testAudit) {
        AuditCenterDialog historical(&fenetre);
        auto *auditDlg = &historical;
        auditDlg->show();
        QApplication::processEvents();
        VERIFIER(auditDlg && auditDlg->isVisible(), "Centre d'audit non ouvert");
        auto *auditStatus = auditDlg->findChild<QLabel *>("auditStatus");
        auto *auditTree = auditDlg->findChild<QTreeWidget *>("auditTree");
        VERIFIER(auditStatus && auditTree, "Composants Centre d'audit absents");
        auditDlg->startAudit(qEnvironmentVariable("ANTYX_TEST_AUDIT_MODE", "quick"));

        QEventLoop boucleAudit;
        QTimer limAudit;
        limAudit.setSingleShot(true);
        QTimer pollAudit;
        QObject::connect(&limAudit, &QTimer::timeout, &boucleAudit, &QEventLoop::quit);
        QObject::connect(&pollAudit, &QTimer::timeout, &boucleAudit, [&] {
            const QString st = auditStatus->property("state").toString();
            if (st == "done" || st == "error" || st == "stopped")
                boucleAudit.quit();
        });
        limAudit.start(65000);
        pollAudit.start(100);
        boucleAudit.exec();
        pollAudit.stop();

        VERIFIER(limAudit.isActive(), "Audit réel expiré");
        VERIFIER(auditStatus->property("state").toString() == "done",
                 "Audit réel non concluant :" << auditStatus->text());
        VERIFIER(auditTree->topLevelItemCount() >= 1, "Arbre d'audit vide");

        const QString capAudit = qEnvironmentVariable("ANTYX_AUDIT_SCREENSHOT");
        if (!capAudit.isEmpty()) {
            VERIFIER(auditDlg->grab().save(capAudit, "PNG"),
                     "Impossible d'enregistrer la capture du Centre d'audit");
        }
        VERIFIER(auditDlg->close(), "Fermeture Centre d'audit échouée");
        QApplication::processEvents();
    }
#endif

    qInfo() << "Contrôles de la fenêtre Antyx réussis";
    return EXIT_SUCCESS;
}
