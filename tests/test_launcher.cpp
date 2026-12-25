#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileInfo>
#include <QLabel>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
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
    QTimer::singleShot(35000, &app, [] {
        std::fprintf(stderr, "Délai global du lanceur dépassé\n");
        std::_Exit(EXIT_FAILURE);
    });
    AntyxWindow fenetre;
    fenetre.show();
    QApplication::processEvents();
    auto *action = fenetre.findChild<QAction *>("launchBox");
    const bool reel = qgetenv("ANTYX_TEST_LAUNCH") == "1";
    const QString capture = qEnvironmentVariable("ANTYX_LAUNCH_SCREENSHOT");
    EXIGER(action);
#if defined(Q_OS_WIN)
    EXIGER(action->isEnabled() && !reel);
    auto *sandboxie = fenetre.findChild<QAction *>("sandboxieStatus");
    EXIGER(sandboxie && sandboxie->isEnabled());
    bool bloquant = false;
    QTimer garde;
    garde.setSingleShot(true);
    QObject::connect(&garde, &QTimer::timeout, &fenetre, [&] {
        bloquant = true;
        if (auto *modal = QApplication::activeModalWidget())
            modal->close();
    });
    garde.start(500);
    action->trigger();
    garde.stop();
    QApplication::processEvents();
    EXIGER(!bloquant);
    QPointer<QDialog> dialogue = fenetre.findChild<QDialog *>("sandboxieLauncher");
    EXIGER(dialogue && dialogue->isVisible());
    if (!capture.isEmpty()) {
        EXIGER(dialogue->grab().save(capture, "PNG"));
    }
    EXIGER(dialogue->close());
    QApplication::processEvents();
    EXIGER(!dialogue || !dialogue->isVisible());
    std::puts("Dialogue du lanceur Sandboxie Windows vérifié (sans lancement réel)");
#elif !defined(Q_OS_LINUX)
    EXIGER(!action->isEnabled() && !reel && capture.isEmpty());
#else
    EXIGER(action->isEnabled());
    bool bloquant = false;
    QTimer garde;
    garde.setSingleShot(true);
    QObject::connect(&garde, &QTimer::timeout, &fenetre, [&] {
        bloquant = true;
        if (auto *modal = QApplication::activeModalWidget())
            modal->close();
    });
    garde.start(500);
    action->trigger();
    garde.stop();
    QApplication::processEvents();
    EXIGER(!bloquant);
    QPointer<QDialog> dialogue = fenetre.findChild<QDialog *>("appDialog");
    EXIGER(dialogue && dialogue->isVisible());
    auto *choix = dialogue->findChild<QComboBox *>("appChoice");
    auto *demarrer = dialogue->findChild<QPushButton *>("appStart");
    auto *arreter = dialogue->findChild<QPushButton *>("appStop");
    QPointer<QLabel> statut = dialogue->findChild<QLabel *>("appStatus");
    EXIGER(choix && demarrer && arreter && statut);
    const auto etat = [&] {
        return statut ? statut->property("state").toString() : QString();
    };
    int disponibles = 0;
    for (const QString &nom : QStringList{"xclock", "xcalc", "xeyes", "xedit"}) {
        const QFileInfo fichier("/usr/bin/" + nom);
        const bool present = fichier.isFile() && fichier.isExecutable();
        EXIGER((choix->findData(nom) >= 0) == present);
        disponibles += present;
    }
    EXIGER(choix->count() == disponibles);
    if (disponibles > 0) {
        EXIGER(etat() == "idle");
    } else {
        EXIGER(etat() == "error" && !demarrer->isEnabled());
    }
    const auto attendre = [&](const QString &cible) {
        QElapsedTimer temps;
        temps.start();
        while (dialogue && statut && temps.elapsed() < 15000) {
            if (etat() == cible)
                return true;
            if (etat() == "error")
                return false;
            QEventLoop boucle;
            QTimer::singleShot(20, &boucle, &QEventLoop::quit);
            boucle.exec();
        }
        return false;
    };
    if (reel) {
        const int index = choix->findData("xclock");
        EXIGER(index >= 0);
        choix->setCurrentIndex(index);
        EXIGER(demarrer->isEnabled());
        demarrer->click();
        EXIGER(attendre("running"));
    }
    const bool enregistre = capture.isEmpty() ||
        (dialogue && dialogue->isVisible() && dialogue->grab().save(capture, "PNG"));
    if (reel) {
        EXIGER(arreter->isEnabled());
        arreter->click();
        EXIGER(attendre("stopped"));
    }
    EXIGER(dialogue && dialogue->close());
    QApplication::processEvents();
    EXIGER(!dialogue || !dialogue->isVisible());
    EXIGER(enregistre);
    std::puts(reel ? "Démarrage et arrêt de xclock vérifiés" : "Dialogue du lanceur vérifié");
#endif
    return EXIT_SUCCESS;
}
