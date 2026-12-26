#include "../gui/window.hpp"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>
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
    auto *appDlg = dynamic_cast<AppLauncherDialog *>(dialogue.data());
    EXIGER(appDlg);
    auto *choix = dialogue->findChild<QComboBox *>("appChoice");
    EXIGER(!dialogue->findChild<QComboBox *>("appScreen"));
    auto *modeReseau = dialogue->findChild<QComboBox *>("appNetworkMode");
    auto *allowSection = dialogue->findChild<QWidget *>("appAllowSection");
    auto *netSection = dialogue->findChild<QWidget *>("appNetSection");
    auto *domaineInput = dialogue->findChild<QLineEdit *>("appDomainInput");
    auto *domaineAdd = dialogue->findChild<QPushButton *>("appDomainAdd");
    auto *domaineRemove = dialogue->findChild<QPushButton *>("appDomainRemove");
    auto *allowList = dialogue->findChild<QListWidget *>("appAllowList");
    auto *netLog = dialogue->findChild<QPlainTextEdit *>("appNetLog");
    auto *parcourir = dialogue->findChild<QPushButton *>("appBrowse");
    auto *demarrer = dialogue->findChild<QPushButton *>("appStart");
    auto *arreter = dialogue->findChild<QPushButton *>("appStop");
    QPointer<QLabel> statut = dialogue->findChild<QLabel *>("appStatus");
    EXIGER(choix && modeReseau && allowSection && netSection && domaineInput
           && domaineAdd && domaineRemove && allowList && netLog && parcourir
           && demarrer && arreter && statut);
    EXIGER(parcourir->isEnabled());
    EXIGER(modeReseau->currentData().toString() == "offline");
    EXIGER(netLog->toPlainText().isEmpty());
    // Sections progressives masquées au repos en mode réseau coupé.
    EXIGER(!allowSection->isVisible());
    EXIGER(!netSection->isVisible());

    // Vérifier la clarté UX (réseau coupé et session temporaire).
    QString texteDialogue;
    for (auto *lbl : dialogue->findChildren<QLabel *>()) {
        texteDialogue += lbl->text() + '\n';
    }
    EXIGER(texteDialogue.contains("Réseau coupé", Qt::CaseInsensitive));
    EXIGER(texteDialogue.contains("temporaire", Qt::CaseInsensitive));

    const auto etat = [&] {
        return statut ? statut->property("state").toString() : QString();
    };

    // Les 4 utilitaires X11 ne doivent plus figurer dans la liste de production.
    for (const QString &nom : QStringList{"xclock", "xcalc", "xeyes", "xedit"}) {
        EXIGER(choix->findData(nom) < 0);
    }

    QString ffElf;
    const bool hasFirefox = AppLauncherDialog::detectFirefoxElf(ffElf);
    if (hasFirefox) {
        EXIGER(choix->count() == 1);
        EXIGER(choix->findData(ffElf) >= 0);
        EXIGER(choix->currentData().toString() == ffElf);
        EXIGER(etat() == "idle" && demarrer->isEnabled());
    } else {
        EXIGER(choix->count() == 0);
        EXIGER(etat() == "idle" && !demarrer->isEnabled() && parcourir->isEnabled());
    }

    // Validation des noms DNS publics exacts.
    {
        QString norm;
        EXIGER(AppLauncherDialog::isValidPublicDomain("Example.ORG", norm) && norm == "example.org");
        EXIGER(!AppLauncherDialog::isValidPublicDomain("localhost", norm));
        EXIGER(!AppLauncherDialog::isValidPublicDomain("127.0.0.1", norm));
        EXIGER(!AppLauncherDialog::isValidPublicDomain("printer.local", norm));
        EXIGER(!AppLauncherDialog::isValidPublicDomain("https://example.org", norm));
        EXIGER(!AppLauncherDialog::isValidPublicDomain("bad..example.org", norm));
    }

    // Si Firefox ELF présent : vérifier mode réseau explicite, redirection /usr/bin/firefox, édition règles et reset.
    if (hasFirefox) {
        auto *revoirRegles = dialogue->findChild<QPushButton *>("appReviewRules");
        auto *modifierDomaine = dialogue->findChild<QPushButton *>("appDomainEdit");
        auto *viderDomaines = dialogue->findChild<QPushButton *>("appDomainClear");
        EXIGER(revoirRegles && modifierDomaine && viderDomaines);
        EXIGER(appDlg->selectCustomBinary("/usr/bin/firefox"));
        EXIGER(choix->currentData().toString() == ffElf);
        EXIGER(modeReseau->isEnabled() && modeReseau->currentData().toString() == "offline");
        EXIGER(revoirRegles->isEnabled());
        revoirRegles->click();
        QApplication::processEvents();
        EXIGER(modeReseau->currentData().toString() == "allowlist");
        EXIGER(allowSection->isVisible());
        EXIGER(!netSection->isVisible());
        EXIGER(netLog->toPlainText().isEmpty());
        EXIGER(!appDlg->addAllowedDomain("localhost"));
        EXIGER(!appDlg->addAllowedDomain("127.0.0.1"));
        EXIGER(appDlg->addAllowedDomain("Example.ORG"));
        EXIGER(allowList->count() == 1 && allowList->item(0)->text() == "example.org");
        allowList->setCurrentRow(0);
        QApplication::processEvents();
        EXIGER(modifierDomaine->isEnabled() && appDlg->editSelectedDomain("Mozilla.ORG"));
        EXIGER(allowList->item(0)->text() == "mozilla.org");
        EXIGER(netLog->toPlainText().isEmpty());
        // Changement d'application : réinitialisation obligatoire des autorisations.
        if (QFileInfo("/usr/bin/true").isExecutable()) {
            EXIGER(appDlg->selectCustomBinary("/usr/bin/true"));
            QApplication::processEvents();
            EXIGER(allowList->count() == 0);
            EXIGER(modeReseau->currentData().toString() == "offline");
            EXIGER(!allowSection->isVisible());
        }
    }

    // Vérifier le journal réseau borné par domaine (ALLOW / DENY / FLOW) et sa visibilité progressive.
    {
        EXIGER(appDlg->handleLauncherEventLine("EVENT ALLOW example.org 123 456"));
        EXIGER(netSection->isVisible());
        EXIGER(appDlg->handleLauncherEventLine("EVENT DENY blocked.example 0 0"));
        EXIGER(appDlg->handleLauncherEventLine("EVENT FLOW example.org 200 900"));
        EXIGER(!appDlg->handleLauncherEventLine("EVENT BOGUS example.org 0 0"));
        const QString logTxt = netLog->toPlainText();
        EXIGER(logTxt.contains("example.org") && logTxt.contains("200") && logTxt.contains("900"));
        EXIGER(logTxt.contains("blocked.example") && logTxt.contains("Bloqué"));
        for (int i = 0; i < 70; ++i) {
            EXIGER(appDlg->handleLauncherEventLine(
                QByteArray("EVENT ALLOW d") + QByteArray::number(i) + ".example.org 1 2"));
        }
        EXIGER(netLog->toPlainText().split('\n', Qt::SkipEmptyParts).size() <= AppLauncherDialog::kMaxTrackedDomains);
        appDlg->stopAndCleanupSync();
        QApplication::processEvents();
        EXIGER(netLog->toPlainText().isEmpty() && !netSection->isVisible());
    }

    // Validation du choix manuel de binaire ELF (sans exécution hôte ni divulgation chemin).
    {
        QTemporaryDir tmpDir;
        EXIGER(tmpDir.isValid());
        const QString fauxElf = tmpDir.filePath("fake_elf");
        QFile f(fauxElf);
        EXIGER(f.open(QIODevice::WriteOnly));
        EXIGER(f.write("\x7f""ELF\x02\x01\x01\x00", 8) == 8);
        f.close();
        EXIGER(f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
        // Refusé car sous /tmp (hors /usr, /opt et domicile).
        EXIGER(!appDlg->selectCustomBinary(fauxElf));
        EXIGER(etat() == "error");
        EXIGER(!statut->text().contains(fauxElf));
        // Refusé car fichier non-ELF / non exécutable.
        EXIGER(!appDlg->selectCustomBinary("/etc/hosts"));
        EXIGER(etat() == "error");

        // Accepté : exécutable ELF canonique sous /usr (ex: /usr/bin/true).
        const QString validElf = QFileInfo("/usr/bin/true").canonicalFilePath();
        if (!validElf.isEmpty() && QFileInfo(validElf).isExecutable()) {
            EXIGER(appDlg->selectCustomBinary("/usr/bin/true"));
            EXIGER(etat() == "idle" && demarrer->isEnabled());
            EXIGER(choix->currentData().toString() == validElf);
            EXIGER(!choix->currentText().contains("/usr/"));
            // Défaut toujours hors ligne, mais mode allowlist opt-in disponible pour ELF personnalisé.
            EXIGER(modeReseau->isEnabled() && modeReseau->currentData().toString() == "offline");
            modeReseau->setCurrentIndex(modeReseau->findData("allowlist"));
            QApplication::processEvents();
            auto *netSummary = dialogue->findChild<QLabel *>("appNetSummary");
            EXIGER(netSummary && netSummary->text().contains("Proxy HTTPS compatible requis")
                   && netSummary->text().contains("aucun accès direct"));
            EXIGER(appDlg->addAllowedDomain("example.org"));
            EXIGER(allowList->count() == 1 && netLog->toPlainText().isEmpty());

            auto *route = dialogue->findChild<QComboBox *>("appRoute");
            auto *proxy = dialogue->findChild<QLineEdit *>("appProxy");
            EXIGER(route && proxy && route->currentData().toString() == "host");
            route->setCurrentIndex(route->findData("socks5"));
            EXIGER(proxy->isVisible());
            demarrer->click();
            EXIGER(etat() == "error" && !arreter->isEnabled());
            proxy->setText("127.0.0.1:1080");

            modeReseau->setCurrentIndex(modeReseau->findData("strict"));
            EXIGER(modeReseau->currentIndex() >= 0 && !route->isEnabled());
            EXIGER(route->currentData().toString() == "socks5" && proxy->isVisible());
            EXIGER(allowList->count() == 0 && proxy->text().isEmpty());
            EXIGER(appDlg->addAllowedDomain("example.org"));
            demarrer->click();
            EXIGER(etat() == "error" && !arreter->isEnabled());
            proxy->setText("127.0.0.1:1080");
            modeReseau->setCurrentIndex(modeReseau->findData("allowlist"));
            EXIGER(route->isEnabled() && route->currentData().toString() == "host");
            EXIGER(allowList->count() == 0 && proxy->text().isEmpty());
            route->setCurrentIndex(route->findData("socks5"));
            proxy->setText("127.0.0.1:1080");
            EXIGER(appDlg->addAllowedDomain("example.org"));

            // Changer de binaire sur le MÊME emplacement personnalisé doit effacer les autorisations.
            const QString secondElf = QFileInfo("/usr/bin/false").canonicalFilePath();
            const QString nextBin = (!secondElf.isEmpty() && QFileInfo(secondElf).isExecutable())
                ? QStringLiteral("/usr/bin/false")
                : QStringLiteral("/usr/bin/true");
            EXIGER(appDlg->selectCustomBinary(nextBin));
            QApplication::processEvents();
            EXIGER(allowList->count() == 0 && modeReseau->currentData().toString() == "offline");

            EXIGER(proxy->text().isEmpty() && route->currentData().toString() == "host");
            // Aucune divulgation du chemin dans l'arbre ou le journal de la fenêtre principale.
            auto *arbre = fenetre.findChild<QTreeWidget *>("boxes");
            auto *journal = fenetre.findChild<QPlainTextEdit *>("journal");
            EXIGER(arbre && journal);
            EXIGER(!journal->toPlainText().contains(validElf));
            for (int i = 0; i < arbre->topLevelItemCount(); ++i) {
                auto *top = arbre->topLevelItem(i);
                for (int c = 0; c < arbre->columnCount(); ++c) {
                    EXIGER(!top->text(c).contains(validElf));
                    EXIGER(!top->text(c).contains(fauxElf));
                }
                for (int j = 0; j < top->childCount(); ++j) {
                    auto *ch = top->child(j);
                    for (int c = 0; c < arbre->columnCount(); ++c) {
                        EXIGER(!ch->text(c).contains(validElf));
                        EXIGER(!ch->text(c).contains(fauxElf));
                    }
                }
            }
        }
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
    const bool firefox = qgetenv("ANTYX_TEST_FIREFOX") == "1";
    if (firefox) {
        EXIGER(reel && hasFirefox && appDlg->selectCustomBinary("/usr/bin/firefox"));
        modeReseau->setCurrentIndex(modeReseau->findData("allowlist"));
        EXIGER(appDlg->addAllowedDomain("allow.antyx.example"));
        EXIGER(demarrer->isEnabled());
        demarrer->click();
        EXIGER(attendre("running"));
        EXIGER(!modeReseau->isEnabled() && !choix->isEnabled());
        QEventLoop grace;
        QTimer::singleShot(3000, &grace, &QEventLoop::quit);
        grace.exec();
        EXIGER(etat() == "running");
        EXIGER(netSection->isVisible());
        EXIGER(dialogue->findChild<QWidget *>("appNetGraph")->isVisible());
    } else if (reel) {
        // Lancement réel de xclock via selectCustomBinary('/usr/bin/xclock') en mode réseau coupé.
        EXIGER(appDlg->selectCustomBinary("/usr/bin/xclock"));
        EXIGER(modeReseau->currentData().toString() == "offline");
        EXIGER(demarrer->isEnabled());
        demarrer->click();
        EXIGER(attendre("running"));
        EXIGER(!netSection->isVisible());
    }
    const bool enregistre = capture.isEmpty() ||
        (dialogue && dialogue->isVisible() && dialogue->grab().save(capture, "PNG"));
    if (reel) {
        EXIGER(arreter->isEnabled());
        arreter->click();
        EXIGER(attendre("stopped"));
        EXIGER(allowList->count() == 0 && modeReseau->currentData().toString() == "offline");
    }
    EXIGER(dialogue && dialogue->close());
    QApplication::processEvents();
    EXIGER(!dialogue || !dialogue->isVisible());
    EXIGER(enregistre);
    std::puts(firefox ? "Firefox filtré et remise à zéro vérifiés" : reel ? "Démarrage et arrêt de xclock (binaire choisi, hors ligne) vérifiés" : "Dialogue du lanceur vérifié");
#endif
    return EXIT_SUCCESS;
}
