#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QDebug>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFrame>
#include <QIcon>
#include <QImage>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QStringList>
#include <QTimer>
#include <QTreeWidget>

#include <cstdlib>

#define VERIFIER(condition, message)                         \
    do {                                                     \
        if (!(condition)) {                                  \
            qCritical().noquote() << "Échec ligne" << __LINE__ << message; \
            return EXIT_FAILURE;                             \
        }                                                    \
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

bool indisponible(QAction *action)
{
    return action && !action->isEnabled() && !action->toolTip().trimmed().isEmpty()
        && action->toolTip().trimmed() != action->text().remove('&').trimmed();
}

bool creer(QAction *action, const QString &nom)
{
    // Fonctionne aussi bien avec exec() qu'avec open().
    QEventLoop attente;
    QTimer controle;
    QElapsedTimer temps;
    bool accepte = false;
    bool termine = false;
    QObject::connect(&controle, &QTimer::timeout, &attente, [&] {
        for (auto *widget : QApplication::topLevelWidgets()) {
            auto *dialogue = qobject_cast<QInputDialog *>(widget);
            if (!dialogue || !dialogue->isVisible())
                continue;
            termine = true;
            if (dialogue->inputMode() == QInputDialog::TextInput) {
                dialogue->setTextValue(nom);
                accepte = true;
                dialogue->accept();
            } else {
                dialogue->reject();
            }
            attente.quit();
            return;
        }
        if (temps.elapsed() >= 2500) {
            termine = true;
            if (auto *modal = QApplication::activeModalWidget())
                modal->close();
            attente.quit();
        }
    });
    temps.start();
    controle.start(10);
    action->trigger();
    if (!termine)
        attente.exec();
    controle.stop();
    QApplication::processEvents();
    return accepte;
}
} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    // Interrompre aussi une éventuelle boîte modale inattendue à la suppression.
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
        // grab() fournit des pixels physiques, y compris avec un DPR fractionnaire.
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
    auto *simulation = fenetre.findChild<QLabel *>("simulation");
    auto *lancer = fenetre.findChild<QAction *>("run");
    auto *arreter = fenetre.findChild<QAction *>("stop");
    auto *nouvelle = fenetre.findChild<QAction *>("newBox");
    auto *supprimer = fenetre.findChild<QAction *>("deleteBox");

    VERIFIER(arbre && recherche && titre && journal, "Composant principal absent");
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
    VERIFIER(simulation && simulation->isVisible()
             && simulation->text().contains("Simulation"), "Mention Simulation absente");
    VERIFIER(indisponible(lancer) && indisponible(arreter),
             "Lancement ou arrêt disponible, ou infobulle non explicite");
    VERIFIER(nouvelle && nouvelle->isEnabled() && supprimer && supprimer->isEnabled(),
             "Actions de gestion des boîtes indisponibles");
    VERIFIER(arbre->columnCount() == 5 && arbre->topLevelItemCount() == 4,
             "Cinq colonnes et quatre boîtes attendues");
    const QStringList noms{"Navigation", "Laboratoire", "Travail", "Téléchargements"};
    for (const auto &nom : noms) {
        auto *boite = chercher(arbre, nom);
        VERIFIER(boite && !boite->isHidden(), "Boîte initiale absente ou masquée");
    }
    auto *labo = chercher(arbre, "Laboratoire");
    VERIFIER(selection(arbre, titre, labo), "Laboratoire doit être sélectionnée");
    VERIFIER(chercher(arbre, "xclock", labo) && chercher(arbre, "Xvfb", labo),
             "Processus de Laboratoire manquant");

    const auto seuleVisible = [&](const QString &nom) {
        int visibles = 0;
        for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
            auto *item = arbre->topLevelItem(i);
            if (!item->isHidden()) {
                if (item->text(0) != nom)
                    return false;
                ++visibles;
            }
        }
        return visibles == 1;
    };
    recherche->setText("Aucun résultat Antyx 42");
    VERIFIER(!supprimer->isEnabled(), "Suppression disponible sans résultat");
    recherche->setText("tRaVaIL");
    VERIFIER(seuleVisible("Travail"), "Filtre par nom de boîte incorrect");
    recherche->setText("XcLoCk");
    VERIFIER(seuleVisible("Laboratoire"), "Parent du processus mal filtré");
    labo = chercher(arbre, "Laboratoire");
    auto *horloge = chercher(arbre, "xclock", labo);
    VERIFIER(horloge && !horloge->isHidden(), "Processus correspondant masqué");
    recherche->clear();
    VERIFIER(arbre->topLevelItemCount() == 4, "Réinitialisation incomplète");
    for (const auto &nom : noms) {
        auto *boite = chercher(arbre, nom);
        VERIFIER(boite && !boite->isHidden(), "Boîte non restaurée après filtrage");
    }

    labo = chercher(arbre, "Laboratoire");
    labo->setExpanded(true);
    horloge = chercher(arbre, "xclock", labo);
    VERIFIER(horloge, "xclock absent après filtrage");
    arbre->setCurrentItem(horloge);
    VERIFIER(selection(arbre, titre, horloge), "Titre du processus incorrect");
    VERIFIER(!supprimer->isEnabled(), "Suppression disponible sur un processus");
    VERIFIER(indisponible(lancer) && indisponible(arreter),
             "Actions de processus non verrouillées");
    auto *travail = chercher(arbre, "Travail");
    arbre->setCurrentItem(travail);
    VERIFIER(selection(arbre, titre, travail) && supprimer->isEnabled(),
             "Sélection de Travail incorrecte");

    recherche->setText("Travail");
    const QString nom = "Essai Antyx 42";
    const auto mentions = [&] { return journal->toPlainText().count(nom); };
    const auto avant = mentions();
    VERIFIER(nouvelle->isEnabled() && creer(nouvelle, nom),
             "Dialogue de création texte absent ou inaccessible");
    auto *cree = chercher(arbre, nom);
    VERIFIER(arbre->topLevelItemCount() == 5 && selection(arbre, titre, cree)
             && !cree->isHidden(), "Nouvelle boîte absente, masquée ou non sélectionnée");
    const auto apresCreation = mentions();
    VERIFIER(apresCreation > avant, "Création absente du journal");
    VERIFIER(supprimer->isEnabled(), "Suppression de la nouvelle boîte indisponible");
    supprimer->trigger();
    QApplication::processEvents();
    VERIFIER(arbre->topLevelItemCount() == 4 && !chercher(arbre, nom),
             "Suppression incorrecte");
    for (const auto &initiale : noms)
        VERIFIER(chercher(arbre, initiale), "Une boîte initiale a disparu");
    VERIFIER(mentions() > apresCreation, "Suppression absente du journal");
    auto *controle = fenetre.findChild<QAction *>("isolationCheck");
    VERIFIER(controle, "Action de diagnostic Linux absente");
#ifdef Q_OS_LINUX
    VERIFIER(controle->isEnabled(), "Diagnostic indisponible sous Linux");
#else
    VERIFIER(!controle->isEnabled(), "Diagnostic activé hors Linux");
    VERIFIER(!diagnostic, "Diagnostic réel demandé hors Linux");
#endif
    if (diagnostic) {
        const QString avantTest = journal->toPlainText();
        controle->trigger();
        VERIFIER(!controle->isEnabled(), "Diagnostic non verrouillé dès le lancement");
        VERIFIER(journal->isVisible(), "Journal masqué pendant le diagnostic");
        VERIFIER(indisponible(lancer) && indisponible(arreter), "Actions réelles déverrouillées");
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
        VERIFIER(simulation->isVisible() && simulation->text().contains("Simulation")
                 && indisponible(lancer) && indisponible(arreter), "Simulation non préservée");
    }
    qInfo() << "Contrôles de la fenêtre Antyx réussis";
    return EXIT_SUCCESS;
}
