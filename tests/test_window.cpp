#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QDebug>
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
#include <QStringList>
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
    QTimer::singleShot(diagnostic ? 40000 : 10000, &app, [] {
        qCritical() << "Délai global dépassé";
        std::_Exit(EXIT_FAILURE);
    });

    AntyxWindow fenetre;
    const QSize taille(1100, 740);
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
    auto *controle = fenetre.findChild<QAction *>("isolationCheck");
    auto *sandboxie = fenetre.findChild<QAction *>("sandboxieStatus");

    VERIFIER(arbre && recherche && titre && journal && lancerBoite && controle && sandboxie,
             "Composant principal absent");

    // Contrôles de mise en page compacte et de ressources.
    auto *details = fenetre.findChild<QWidget *>("detailsPage");
    VERIFIER(details && details->isAncestorOf(titre), "Titre absent de la page Détails");
    const int gauche = titre->mapTo(details, QPoint(0, 0)).x();
    VERIFIER(gauche >= 0 && gauche <= 32 && titre->alignment().testFlag(Qt::AlignLeft),
             "Titre de Détails non aligné à gauche ou marge supérieure à 32 px");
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
    VERIFIER(!sandboxie->isEnabled(), "Diagnostic Sandboxie activé sous Linux");

    auto *moteur = chercher(arbre, "Boîte graphique Linux");
    auto *sonde = chercher(arbre, "Diagnostic Linux");
    VERIFIER(moteur && sonde, "Entrées Linux réelles absentes");
    VERIFIER(selection(arbre, titre, moteur), "Moteur Linux non sélectionné par défaut");

    int attendues = 0;
    for (const QString &id : QStringList{"xclock", "xcalc", "xeyes", "xedit"}) {
        const QFileInfo fi("/usr/bin/" + id);
        if (fi.isFile() && fi.isExecutable())
            ++attendues;
    }
    QString ffElf;
    if (AppLauncherDialog::detectFirefoxElf(ffElf))
        ++attendues;
    VERIFIER(moteur->childCount() == attendues, "Nombre d'applications Linux installées incohérent");

    recherche->setText("Aucun résultat Antyx 42");
    VERIFIER(compterVisibles() == 0 && !arbre->currentItem(), "Filtre vide incorrect");
    recherche->setText("dIaGnOsTiC");
    VERIFIER(compterVisibles() == 1 && !sonde->isHidden(), "Filtre sur Diagnostic Linux incorrect");
    if (moteur->childCount() > 0) {
        const QString premierEnfant = moteur->child(0)->text(0);
        recherche->setText(premierEnfant.toUpper());
        VERIFIER(!moteur->isHidden() && !moteur->child(0)->isHidden(),
                 "Parent ou enfant masqué lors du filtrage");
    }
    recherche->clear();
    VERIFIER(compterVisibles() == 2, "Restauration après recherche incomplète");

    arbre->setCurrentItem(sonde);
    VERIFIER(selection(arbre, titre, sonde), "Sélection de Diagnostic Linux incorrecte");
    // Vérifier qu'aucun chemin système/utilisateur n'est divulgué dans l'arbre ni dans Détails.
    const QStringList cheminsInterdits{"/usr/bin/", "/usr/lib/", "/home/", "/opt/", "/tmp/"};
    for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
        auto *top = arbre->topLevelItem(i);
        for (int c = 0; c < arbre->columnCount(); ++c) {
            for (const auto &p : cheminsInterdits)
                VERIFIER(!top->text(c).contains(p), "Chemin divulgué dans l'arbre");
        }
        for (int j = 0; j < top->childCount(); ++j) {
            auto *ch = top->child(j);
            for (int c = 0; c < arbre->columnCount(); ++c) {
                for (const auto &p : cheminsInterdits)
                    VERIFIER(!ch->text(c).contains(p), "Chemin divulgué dans un enfant de l'arbre");
            }
        }
    }
    if (moteur->childCount() > 0) {
        auto *enfant = moteur->child(0);
        const QString attenduId = enfant->data(0, Qt::UserRole).toString();
        VERIFIER(!attenduId.isEmpty(), "Identifiant applicatif manquant sur l'enfant");
        arbre->setCurrentItem(enfant);
        VERIFIER(selection(arbre, titre, enfant), "Sélection d'une application Linux incorrecte");
        // Présélection sans lancement automatique lors de l'ouverture du lanceur.
        lancerBoite->trigger();
        QApplication::processEvents();
        auto *dlg = fenetre.findChild<QDialog *>("appDialog");
        VERIFIER(dlg && dlg->isVisible(), "Dialogue lanceur non ouvert");
        auto *statut = dlg->findChild<QLabel *>("appStatus");
        auto *choix = dlg->findChild<QComboBox *>("appChoice");
        VERIFIER(statut && statut->property("state").toString() == "idle",
                 "Lancement automatique interdit à l'ouverture");
        const QString attenduData = (attenduId == QString::fromLatin1(AppLauncherDialog::kFirefoxAppKey))
            ? ffElf
            : attenduId;
        VERIFIER(choix && choix->currentData().toString() == attenduData,
                 "Application sélectionnée non présélectionnée dans le lanceur");
        VERIFIER(dlg->close(), "Fermeture du lanceur échouée");
        QApplication::processEvents();
    }
#elif defined(Q_OS_WIN)
    VERIFIER(lancerBoite->isEnabled(), "Lancer en boîte indisponible sous Windows");
    VERIFIER(!controle->isEnabled(), "Diagnostic Linux activé sous Windows");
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

    qInfo() << "Contrôles de la fenêtre Antyx réussis";
    return EXIT_SUCCESS;
}
