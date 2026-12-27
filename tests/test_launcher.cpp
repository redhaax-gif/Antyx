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
#if defined(Q_OS_LINUX)
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#endif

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
        for (const char* bad : {"site.test", "host.0x01", "site.c", "foo.localdomain", "a.corp",
                                "a.intranet", "site.home", "site.onion", "K.example.org"}) {
            EXIGER(!AppLauncherDialog::isValidPublicDomain(QString::fromUtf8(bad), norm));
        }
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
        auto *hide = dialogue->findChild<QCheckBox *>("appHideDomains");
        auto *stats = dialogue->findChild<QLabel *>("appNetStats");
        EXIGER(hide && stats && !hide->isChecked());
        hide->click();
        EXIGER(netLog->isHidden() && netLog->toPlainText().isEmpty());
        EXIGER(appDlg->handleLauncherEventLine("EVENT FLOW example.org 300 901"));
        EXIGER(appDlg->handleLauncherEventLine("EVENT FLOW example.org 300 901"));
        EXIGER(appDlg->handleLauncherEventLine("EVENT FLOW example.org 5 7"));
        EXIGER(stats->text().contains("Cumul ↑ 300 o / ↓ 901 o") && netLog->toPlainText().isEmpty());
        hide->click();
        EXIGER(netLog->isVisible() && netLog->toPlainText().contains("example.org"));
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
            auto *proxyImport = dialogue->findChild<QPushButton *>("appProxyImport");
            auto *proxyClear = dialogue->findChild<QPushButton *>("appProxyClear");
            auto *proxyInfo = dialogue->findChild<QLabel *>("appProxyListInfo");
            auto *relayStatus = dialogue->findChild<QLabel *>("appRelayStatus");
            auto *netStats = dialogue->findChild<QLabel *>("appNetStats");
            EXIGER(route && proxy && proxyImport && proxyClear && proxyInfo && relayStatus && netStats);
            EXIGER(route->currentData().toString() == "host");
            {
                const auto hostRoute = appDlg->selectedAuditRoute();
                EXIGER(hostRoute.has_value() && hostRoute->isEmpty());
            }
            route->setCurrentIndex(route->findData("socks5"));
            QApplication::processEvents();
            EXIGER(proxy->isVisible() && proxyImport->isVisible() && !proxyClear->isVisible());
            EXIGER(!appDlg->selectedAuditRoute().has_value());
            demarrer->click();
            EXIGER(etat() == "error" && !arreter->isEnabled());
            // Refus virgule manuelle sans troncature silencieuse (maxLength > 21).
            proxy->setText("127.0.0.1:1080,127.0.0.1:1081");
            EXIGER(proxy->text() == "127.0.0.1:1080,127.0.0.1:1081");
            EXIGER(!appDlg->selectedAuditRoute().has_value());
            demarrer->click();
            EXIGER(etat() == "error" && !arreter->isEnabled());
            proxy->setText("127.0.0.1:1080");
            {
                const auto manualRoute = appDlg->selectedAuditRoute();
                EXIGER(manualRoute.has_value() && *manualRoute == "127.0.0.1:1080");
            }

            modeReseau->setCurrentIndex(modeReseau->findData("strict"));
            EXIGER(modeReseau->currentIndex() >= 0 && !route->isEnabled());
            EXIGER(route->currentData().toString() == "socks5" && proxy->isVisible());
            EXIGER(allowList->count() == 0 && proxy->text().isEmpty());
            EXIGER(appDlg->addAllowedDomain("example.org"));
            demarrer->click();
            EXIGER(etat() == "error" && !arreter->isEnabled());

            const auto part = QString(63, 'a') + '.';
            const QString tooLong = part + part + part + QString(57, 'b') + ".orgxx";
            domaineInput->setText(tooLong);
            EXIGER(domaineInput->text() == tooLong && !appDlg->addAllowedDomain(domaineInput->text()));
            EXIGER(allowList->count() == 1);
            domaineInput->clear();

            // Validation unitaire parseSingleSocks5Endpoint (alignée sur gateway.py).
            {
                QString canon;
                EXIGER(antyx::parseSingleSocks5Endpoint("127.0.0.1:1080", canon) && canon == "127.0.0.1:1080");
                EXIGER(antyx::parseSingleSocks5Endpoint("1.1.1.1:1080", canon) && canon == "1.1.1.1:1080");
                EXIGER(!antyx::parseSingleSocks5Endpoint("127.0.0.1:1080,127.0.0.1:1081", canon));
                EXIGER(!antyx::parseSingleSocks5Endpoint("user@127.0.0.1:1080", canon));
                EXIGER(!antyx::parseSingleSocks5Endpoint("192.168.1.10:1080", canon));
                EXIGER(!antyx::parseSingleSocks5Endpoint("10.0.0.2:1080", canon));
                EXIGER(!antyx::parseSingleSocks5Endpoint("127.0.0.1:0", canon));
                EXIGER(!antyx::parseSingleSocks5Endpoint("127.0.0.1:080", canon));
            }

            // Import liste de relais SOCKS5 (CRLF, commentaires #, loopback 127.0.0.1) + EVENT RELAY.
            {
                QTemporaryDir relDir;
                EXIGER(relDir.isValid());
                const QString validList = relDir.filePath("relays.txt");
                {
                    QFile rf(validList);
                    EXIGER(rf.open(QIODevice::WriteOnly));
                    rf.write("# Relais de secours locaux\r\n\r\n127.0.0.1:1081\r\n  # autre\r\n127.0.0.1:1082\n127.0.0.1:1083\r\n");
                }
                EXIGER(appDlg->importProxyList(validList));
                QApplication::processEvents();
                EXIGER(appDlg->importedRelayCount() == 3);
                if (qEnvironmentVariableIntValue("ANTYX_TEST_DEKTES")==1) {
                    bool confirmed=false;
                    QTimer::singleShot(0, appDlg, [&] {
                        auto *ask=qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
                        if (ask && ask->button(QMessageBox::Cancel)) {
                            confirmed=ask->text().contains("Strict SOCKS5")
                                && ask->informativeText().contains("sans filtre ni proxy");
                            ask->button(QMessageBox::Cancel)->click();
                        }
                    });
                    appDlg->startDektes();
                    EXIGER(confirmed && appDlg->importedRelayCount()==3 && allowList->count()==1);
                }
                auto *pin = dialogue->findChild<QCheckBox *>("appPinRelay");
                EXIGER(pin && pin->isVisible() && !pin->isChecked());
                pin->click();
                EXIGER(appDlg->selectedAuditRoute() == QStringLiteral("127.0.0.1:1081"));
                EXIGER(proxyInfo->text().contains("arrêt en cas de panne"));
                pin->click();
                {
                    const auto listRoute = appDlg->selectedAuditRoute();
                    EXIGER(listRoute.has_value() && *listRoute == "127.0.0.1:1081,127.0.0.1:1082,127.0.0.1:1083");
                }
                EXIGER(proxyInfo->isVisible() && proxyInfo->text().contains("3 relais")
                       && !proxyInfo->text().contains("127.0.0.1"));
                EXIGER(proxyClear->isVisible() && !proxy->isVisible());

                QApplication::processEvents();
                EXIGER(proxyClear->height() >= proxyClear->minimumSizeHint().height());
                EXIGER(proxyInfo->height() >= proxyInfo->fontMetrics().height());
                const QString relayShot = qEnvironmentVariable("ANTYX_RELAY_SCREENSHOT");
                if (!relayShot.isEmpty()) {
                    EXIGER(dialogue->isVisible() && dialogue->grab().save(relayShot, "PNG"));
                }

                // Statut bascule et index actif sans IP ni pollution des volumes.
                EXIGER(appDlg->handleLauncherEventLine("EVENT RELAY active 1 3"));
                EXIGER(relayStatus->isVisible() && relayStatus->text().contains("Relais 1 sur 3")
                       && !relayStatus->text().contains("127.0.0.1"));
                EXIGER(appDlg->handleLauncherEventLine("EVENT RELAY switching 1 3"));
                EXIGER(relayStatus->text().contains("Bascule") && relayStatus->property("relayState") == "switching");
                EXIGER(appDlg->handleLauncherEventLine("EVENT RELAY active 2 3"));
                EXIGER(relayStatus->text().contains("Relais 2 sur 3")
                       && relayStatus->text().contains("Connexion rétablie")
                       && relayStatus->property("relayState") == "active");
                EXIGER(netStats->text().contains("Cumul ↑ 0 o / ↓ 0 o") && netLog->toPlainText().isEmpty());

                EXIGER(appDlg->handleLauncherEventLine("EVENT RELAY exhausted 3 3"));
                EXIGER(relayStatus->property("relayState") == "exhausted"
                       && relayStatus->text().contains("Tous les relais ont échoué"));

                // Rejet doublon (et remise à zéro de la liste précédente).
                const QString dupList = relDir.filePath("dup.txt");
                {
                    QFile rf(dupList);
                    EXIGER(rf.open(QIODevice::WriteOnly));
                    rf.write("127.0.0.1:1081\n127.0.0.1:1081\n");
                }
                EXIGER(!appDlg->importProxyList(dupList));
                EXIGER(etat() == "error" && appDlg->importedRelayCount() == 0 && !proxyInfo->isVisible());

                const QString external = qEnvironmentVariable("ANTYX_TEST_IMPORT_FILE");
                if (!external.isEmpty()) {
                    QStringList endpoints;
                    QString error;
                    EXIGER(antyx::loadProxyListFile(external, endpoints, error));
                    qInfo() << "Relais validés hors ligne" << endpoints.size();
                }
                // Validate large lists without connecting to any of the endpoints.
                const QString bigList = relDir.filePath("too_many.txt");
                for (int size : {17,50,64,65}) {
                    QFile rf(bigList);
                    EXIGER(rf.open(QIODevice::WriteOnly));
                    for (int k = 1; k <= size; ++k)
                        rf.write(QByteArray("127.0.0.1:") + QByteArray::number(2000 + k) + "\n");
                    rf.close();
                    if (size <= 64) {
                        EXIGER(appDlg->importProxyList(bigList));
                        EXIGER(appDlg->importedRelayCount() == size);
                    }
                }
                EXIGER(!appDlg->importProxyList(bigList));
                EXIGER(appDlg->importedRelayCount() == 0);

                // Rejet > 8 KiB.
                const QString hugeList = relDir.filePath("huge.txt");
                {
                    QFile rf(hugeList);
                    EXIGER(rf.open(QIODevice::WriteOnly));
                    rf.write(QByteArray(9000, '#'));
                }
                EXIGER(!appDlg->importProxyList(hugeList));
                EXIGER(appDlg->importedRelayCount() == 0);

                // Rejet lien symbolique.
                const QString symList = relDir.filePath("sym.txt");
                if (QFile::link(validList, symList)) {
                    EXIGER(!appDlg->importProxyList(symList));
                    EXIGER(appDlg->importedRelayCount() == 0);
                }

                // Effacer remet la saisie manuelle.
                EXIGER(appDlg->importProxyList(validList) && appDlg->importedRelayCount() == 3);
                proxyClear->click();
                QApplication::processEvents();
                EXIGER(appDlg->importedRelayCount() == 0 && proxy->isVisible() && !proxyClear->isVisible());

                // Réinitialisation sur changement de profil (strict -> allowlist).
                EXIGER(appDlg->importProxyList(validList) && appDlg->importedRelayCount() == 3);
            }

            modeReseau->setCurrentIndex(modeReseau->findData("allowlist"));
            QApplication::processEvents();
            EXIGER(appDlg->importedRelayCount() == 0);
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
            EXIGER(appDlg->importedRelayCount() == 0);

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
#if defined(Q_OS_LINUX)
    if (reel) {
        // Both ports are reserved. Only the second is listening, and pinning must not contact it.
        int sockets[2];
        QByteArray entries;
        for (auto& fd : sockets) {
            fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            EXIGER(fd >= 0);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t len = sizeof(addr);
            EXIGER(::bind(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
            EXIGER(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
            entries += "127.0.0.1:" + QByteArray::number(ntohs(addr.sin_port)) + "\n";
        }
        EXIGER(::listen(sockets[1], 1) == 0);
        QTemporaryDir tmp;
        EXIGER(tmp.isValid());
        QFile list(tmp.filePath("pin.txt"));
        EXIGER(list.open(QIODevice::WriteOnly) && list.write(entries) == entries.size());
        list.close();
        EXIGER(appDlg->selectCustomBinary("/usr/bin/xclock"));
        modeReseau->setCurrentIndex(modeReseau->findData("strict"));
        EXIGER(appDlg->addAllowedDomain("example.org") && appDlg->importProxyList(list.fileName()));
        auto *pin = dialogue->findChild<QCheckBox *>("appPinRelay");
        EXIGER(pin && !pin->isChecked());
        pin->click();
        demarrer->click();
        EXIGER(etat() == "starting" && attendre("error"));
        pollfd witness{sockets[1], POLLIN, 0};
        EXIGER(::poll(&witness, 1, 150) == 0);
        EXIGER(!pin->isChecked() && appDlg->importedRelayCount() == 0 && !arreter->isEnabled());
        for (int fd : sockets) ::close(fd);
    }
#endif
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
    if (qEnvironmentVariableIntValue("ANTYX_TEST_DIRECT")==1) {
        EXIGER(appDlg->selectCustomBinary("/usr/bin/xclock"));
        modeReseau->setCurrentIndex(modeReseau->findData("direct"));
        EXIGER(appDlg->directProfile() && !allowSection->isVisible());
        for (bool accept : {false,true}) {
            bool prompted=false;
            QTimer::singleShot(0, &fenetre, [&] {
                auto *box=qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
                if (box) {
                    prompted=box->defaultButton()==box->button(QMessageBox::Cancel);
                    box->button(accept ? QMessageBox::Yes : QMessageBox::Cancel)->click();
                }
            });
            demarrer->click();
            EXIGER(prompted);
            if (!accept) EXIGER(!arreter->isEnabled());
        }
        EXIGER(attendre("running"));
        EXIGER(statut->text().contains("réseau direct") && !netSection->isVisible());
        arreter->click();
        EXIGER(attendre("stopped"));
        EXIGER(modeReseau->currentData()=="offline");
        std::puts("Réseau direct, confirmation et remise à zéro vérifiés");
    }
    EXIGER(dialogue && dialogue->close());
    QApplication::processEvents();
    EXIGER(!dialogue || !dialogue->isVisible());
    EXIGER(enregistre);
    std::puts(firefox ? "Firefox filtré et remise à zéro vérifiés" : reel ? "Démarrage et arrêt de xclock (binaire choisi, hors ligne) vérifiés" : "Dialogue du lanceur vérifié");
#endif
    return EXIT_SUCCESS;
}
