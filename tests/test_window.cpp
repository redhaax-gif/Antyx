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
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStringList>
#include <QTabWidget>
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
    QTimer::singleShot((diagnostic || testPrivacy) ? 60000 : 10000, &app, [] {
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
    auto *sandboxie = fenetre.findChild<QAction *>("sandboxieStatus");

    VERIFIER(arbre && recherche && titre && journal && lancerBoite
             && badgeSession && resumePerms && controle && confidentialite && sandboxie,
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
    VERIFIER(!sandboxie->isEnabled(), "Diagnostic Sandboxie activé sous Linux");

    // Vérification pure du parseur JSON et des verdicts BrowserLeaks (sans lancer de processus).
    {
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
    if (testPrivacy) {
        confidentialite->trigger();
        QApplication::processEvents();
        auto *privDlg = fenetre.findChild<QDialog *>("privacyDialog");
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
        limPriv.start(45000);
        pollPriv.start(100);
        bouclePriv.exec();
        pollPriv.stop();

        VERIFIER(limPriv.isActive(), "Scan local confidentialité expiré");
        VERIFIER(privStatus->property("state").toString() == "done",
                 "Scan local confidentialité non concluant :" << privStatus->text());
        VERIFIER(scoreLbl->text().contains("Protections Firefox :"),
                 "Score Protections Firefox absent :" << scoreLbl->text());
        VERIFIER(privTree->topLevelItemCount() >= 6,
                 "Nombre de contrôles insuffisant :" << privTree->topLevelItemCount());

        const QString capPriv = qEnvironmentVariable("ANTYX_PRIVACY_SCREENSHOT");
        if (!capPriv.isEmpty()) {
            VERIFIER(privDlg->grab().save(capPriv, "PNG"),
                     "Impossible d'enregistrer la capture du dialogue confidentialité");
        }
        VERIFIER(privDlg->close(), "Fermeture du dialogue confidentialité échouée");
        QApplication::processEvents();
    }
#endif

    qInfo() << "Contrôles de la fenêtre Antyx réussis";
    return EXIT_SUCCESS;
}
