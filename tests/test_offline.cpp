#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QElapsedTimer>
#include <QEvent>
#include <QEventLoop>
#include <QLabel>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVariant>
#include <cstdio>
#include <cstdlib>

#define EXIGER(test) do { if (!(test)) { \
    std::fprintf(stderr, "Échec ligne %d : %s\n", __LINE__, #test); \
    return EXIT_FAILURE; \
} } while (false)

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QTimer::singleShot(45000, &app, [] {
        std::fprintf(stderr, "Délai global dépassé\n");
        std::_Exit(EXIT_FAILURE);
    });
    AntyxWindow fenetre;
    fenetre.show();
    QApplication::processEvents();
    auto *action = fenetre.findChild<QAction *>("offlineBox");
    auto *sandboxie = fenetre.findChild<QAction *>("sandboxieStatus");
    auto *journal = fenetre.findChild<QPlainTextEdit *>("journal");
    EXIGER(action && sandboxie && journal);
#ifdef Q_OS_WIN
    EXIGER(!action->isEnabled() && sandboxie->isEnabled());
    auto *executer = fenetre.findChild<QAction *>("run");
    EXIGER(executer && !executer->isEnabled());
    bool deverrouille = false;
    QObject surveillance;
    QObject::connect(executer, &QAction::changed, &surveillance, [&] {
        deverrouille |= executer->isEnabled();
    });
    const auto avant = journal->toPlainText().count("[Sandboxie]");
    sandboxie->trigger();
    QElapsedTimer delai;
    delai.start();
    while (journal->toPlainText().count("[Sandboxie]") <= avant && delai.elapsed() < 5000) {
        QEventLoop boucle;
        QTimer::singleShot(20, &boucle, &QEventLoop::quit);
        boucle.exec();
    }
    EXIGER(journal->toPlainText().count("[Sandboxie]") > avant);
    EXIGER(!deverrouille && !executer->isEnabled());
    EXIGER(!action->isEnabled() && !fenetre.findChild<QDialog *>("offlineDialog"));
#else
    EXIGER(!sandboxie->isEnabled());
#endif
#ifndef Q_OS_LINUX
    EXIGER(!action->isEnabled());
#else
    EXIGER(action->isEnabled());
    bool retour = false;
    bool bloquant = false;
    QTimer::singleShot(0, &fenetre, [&] { bloquant = !retour; });
    action->trigger();
    retour = true;
    QApplication::processEvents();
    EXIGER(!bloquant);
    QDialog *dialogue = nullptr;
    QComboBox *outil = nullptr;
    QPlainTextEdit *entree = nullptr, *sortie = nullptr;
    QPushButton *lancer = nullptr, *arreter = nullptr;
    QLabel *statut = nullptr;
    const auto retrouver = [&] {
        dialogue = fenetre.findChild<QDialog *>("offlineDialog");
        if (!dialogue || !dialogue->isVisible())
            return false;
        outil = dialogue->findChild<QComboBox *>("offlineTool");
        entree = dialogue->findChild<QPlainTextEdit *>("offlineInput");
        sortie = dialogue->findChild<QPlainTextEdit *>("offlineOutput");
        lancer = dialogue->findChild<QPushButton *>("offlineRun");
        arreter = dialogue->findChild<QPushButton *>("offlineStop");
        statut = dialogue->findChild<QLabel *>("offlineStatus");
        return outil && entree && sortie && lancer && arreter && statut;
    };
    EXIGER(retrouver());
    EXIGER(outil->count() == 3 && outil->currentData().toString() == "sort");
    EXIGER(outil->findData("wc") >= 0 && outil->findData("uniq") >= 0);
    const auto etat = [&] { return statut->property("state").toString(); };
    EXIGER(etat() == "idle");

    const QString secret = "PriveAntyx7429";
    bool fuite = false;
    QObject surveillance;
    QObject::connect(journal, &QPlainTextEdit::textChanged, &surveillance, [&] {
        const QString texte = journal->toPlainText();
        if (texte.contains(secret) || texte.contains("$(printf test)"))
            fuite = true;
    });
    const auto attendre = [&](const QString &cible) {
        QElapsedTimer temps;
        temps.start();
        while (etat() == "running" && temps.elapsed() < 10000) {
            QEventLoop boucle;
            QTimer::singleShot(10, &boucle, &QEventLoop::quit);
            boucle.exec();
        }
        QApplication::processEvents();
        return etat() == cible && lancer->isEnabled() && !fuite;
    };
    const auto resultat = [&] {
        QString texte = sortie->toPlainText();
        if (texte.endsWith('\n'))
            texte.chop(1);
        return texte;
    };
    if (qgetenv("ANTYX_EXPECT_UNAVAILABLE") == "1") {
        for (const char *nom : {"sort", "wc", "uniq"}) {
            outil->setCurrentIndex(outil->findData(nom));
            entree->setPlainText(secret + "-" + nom + "\n");
            EXIGER(lancer->isEnabled());
            lancer->click();
            EXIGER(attendre("error"));
            EXIGER(sortie->toPlainText().isEmpty() && !fuite);
        }
        std::puts("Refus confirmé pour les trois outils sans Bubblewrap");
        return EXIT_SUCCESS;
    }
    entree->setPlainText("abricot\nZeste\nPriveAntyx7429\n$(printf test)\n$HOME\n");
    EXIGER(lancer->isEnabled());
    lancer->click();
    EXIGER(attendre("success"));
    EXIGER(resultat() == "$(printf test)\n$HOME\nPriveAntyx7429\nZeste\nabricot");
    const QString capture = qEnvironmentVariable("ANTYX_OFFLINE_SCREENSHOT");
    if (!capture.isEmpty()) {
        EXIGER(sortie->isVisible() && dialogue->isVisible());
        EXIGER(dialogue->grab().save(capture, "PNG"));
    }

    outil->setCurrentIndex(outil->findData("wc"));
    entree->setPlainText("PriveAntyx7429  deux\ttrois\nquatre\n");
    lancer->click();
    EXIGER(attendre("success"));
    EXIGER(resultat().trimmed() == "4");

    outil->setCurrentIndex(outil->findData("uniq"));
    entree->setPlainText("PriveAntyx7429\nPriveAntyx7429\nb\nb\nPriveAntyx7429\n");
    lancer->click();
    EXIGER(attendre("success"));
    EXIGER(resultat() == "PriveAntyx7429\nb\nPriveAntyx7429");

    EXIGER(!entree->toPlainText().isEmpty() && dialogue->close());
    QApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QApplication::processEvents();
    EXIGER(action->isEnabled());
    action->trigger();
    QApplication::processEvents();
    EXIGER(retrouver());
    EXIGER(entree->toPlainText().isEmpty() && sortie->toPlainText().isEmpty() && !fuite);

    outil->setCurrentIndex(outil->findData("sort"));
    entree->setPlainText(secret + "\n");
    lancer->click();
    EXIGER(etat() == "running" && !lancer->isEnabled() && arreter->isEnabled());
    arreter->click();
    EXIGER(attendre("stopped"));
    EXIGER(sortie->toPlainText().isEmpty());
    bool tardive = false;
    QEventLoop grace;
    QObject::connect(sortie, &QPlainTextEdit::textChanged, &grace, [&] {
        tardive |= !sortie->toPlainText().isEmpty();
    });
    QTimer::singleShot(250, &grace, &QEventLoop::quit);
    grace.exec();
    EXIGER(etat() == "stopped" && !tardive && sortie->toPlainText().isEmpty() && !fuite);
    EXIGER(!journal->toPlainText().contains(secret));
    std::puts("Tri, comptage, dédoublonnage, confidentialité et arrêt vérifiés");
#endif
    return EXIT_SUCCESS;
}
