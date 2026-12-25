#include "../gui/sandboxie_launch.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStringList>
#include <QTemporaryDir>
#include <QWidget>
#include <cstdio>
#include <cstdlib>

#define EXIGER(test) do { if (!(test)) { \
    std::fprintf(stderr, "Échec ligne %d : %s\n", __LINE__, #test); \
    return EXIT_FAILURE; \
} } while (false)

namespace {

int testBoxValidation() {
    using namespace antyx::sandboxie;

    EXIGER(defaultBoxName() == QStringLiteral("DefaultBox"));
    EXIGER(validateBoxName(QStringLiteral("DefaultBox")).ok);
    EXIGER(validateBoxName(QStringLiteral("Box_01")).ok);
    EXIGER(validateBoxName(QStringLiteral("A")).ok);
    EXIGER(validateBoxName(QString(32, QLatin1Char('Z'))).ok);

    // Invalid names: empty, too long, slashes, options, spaces, specials, reserved
    EXIGER(!validateBoxName(QString()).ok);
    EXIGER(!validateBoxName(QString(33, QLatin1Char('A'))).ok);
    EXIGER(!validateBoxName(QStringLiteral("/box:DefaultBox")).ok);
    EXIGER(!validateBoxName(QStringLiteral("Box/Sub")).ok);
    EXIGER(!validateBoxName(QStringLiteral("Box-1")).ok);
    EXIGER(!validateBoxName(QStringLiteral("Box 1")).ok);
    EXIGER(!validateBoxName(QStringLiteral("Box;cmd")).ok);
    EXIGER(!validateBoxName(QStringLiteral("Boîte")).ok);
    EXIGER(!validateBoxName(QStringLiteral("__ask__")).ok);
    EXIGER(!validateBoxName(QStringLiteral("CURRENT")).ok);
    EXIGER(!validateBoxName(QStringLiteral("__internal")).ok);

    return EXIT_SUCCESS;
}

int testExePathValidation() {
    using namespace antyx::sandboxie;

    // Valid local Windows .exe paths
    {
        const auto r = validateWindowsExePath(QStringLiteral("c:\\Program Files\\Viewer\\viewer.exe"));
        EXIGER(r.ok);
        EXIGER(r.normalized == QStringLiteral("C:\\Program Files\\Viewer\\viewer.exe"));
    }
    {
        const auto r = validateWindowsExePath(QStringLiteral("D:/Apps/MyTool/tool.EXE"));
        EXIGER(r.ok);
        EXIGER(r.normalized == QStringLiteral("D:\\Apps\\MyTool\\tool.EXE"));
    }
    // Standard path returned by QFileDialog on Windows (forward slashes)
    {
        const auto r = validateWindowsExePath(QStringLiteral("C:/Program Files/Mozilla Firefox/firefox.exe"));
        EXIGER(r.ok);
        EXIGER(r.normalized == QStringLiteral("C:\\Program Files\\Mozilla Firefox\\firefox.exe"));
    }
    // Legitimate French apostrophes, '&' in paths, and standard network/CLI apps
    {
        const auto r = validateWindowsExePath(QStringLiteral("C:\\Program Files\\L'Atelier & Co\\outil.exe"));
        EXIGER(r.ok);
        EXIGER(r.normalized == QStringLiteral("C:\\Program Files\\L'Atelier & Co\\outil.exe"));
    }
    EXIGER(validateWindowsExePath(QStringLiteral("C:\\Program Files\\OpenSSH\\ssh.exe")).ok);
    EXIGER(validateWindowsExePath(QStringLiteral("C:\\Tools\\curl.exe")).ok);

    // Ambiguous paths, relative paths, UNC, device paths, ADS, text parameters
    EXIGER(!validateWindowsExePath(QString()).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("notepad.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral(".\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("\\\\server\\share\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("//server/share/app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("\\\\?\\C:\\Tools\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\..\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral(" C:\\Tools\\app.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\app.exe ")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("\"C:\\Tools\\app.exe\"")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\app.exe --arg")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\app.exe /silent")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\app.exe --opt other.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\app.exe:stream")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\script.bat")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\script.ps1")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Tools\\.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("/box:DefaultBox")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("-flag")).ok);

    // Command interpreters and Sandboxie components must remain refused
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Windows\\System32\\cmd.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Program Files\\PowerShell\\7\\pwsh.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Windows\\System32\\wscript.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Windows\\System32\\cscript.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Windows\\System32\\mshta.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\Start.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\SandMan.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\SbieCtrl.exe")).ok);
    EXIGER(!validateWindowsExePath(QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\SbieSvc.exe")).ok);

    return EXIT_SUCCESS;
}

int testArgumentGenerationAndIniParsing() {
    using namespace antyx::sandboxie;

    QString err;
    const QStringList args = buildStartArguments(
        QStringLiteral("DefaultBox"),
        QStringLiteral("C:\\Program Files\\App\\app.exe"),
        &err);
    EXIGER(err.isEmpty());
    EXIGER(args.size() == 2);
    EXIGER(args.at(0) == QStringLiteral("/box:DefaultBox"));
    EXIGER(args.at(1) == QStringLiteral("C:\\Program Files\\App\\app.exe"));

    // Invalid box or exe must yield empty argument list
    EXIGER(buildStartArguments(QStringLiteral("Bad/Box"), QStringLiteral("C:\\App\\app.exe"), &err).isEmpty());
    EXIGER(!err.isEmpty());
    EXIGER(buildStartArguments(QStringLiteral("DefaultBox"), QStringLiteral("C:\\Windows\\System32\\cmd.exe"), &err).isEmpty());
    EXIGER(!err.isEmpty());

    // Sandboxie.ini parsing
    const QString sampleIni = QStringLiteral(
        "[GlobalSettings]\n"
        "FileRootPath=C:\\Sandbox\\%USER%\\%SANDBOX%\n"
        "[UserSettings_1234]\n"
        "SbieCtrl_AutoRunSoftCompat=y\n"
        "[Template_Local_Test]\n"
        "OpenFilePath=*\n"
        "[TemplateSettings]\n"
        "[DefaultBox]\n"
        "Enabled=y\n"
        "[Nav_Box]\n"
        "Enabled=y\n"
        "[Invalid/Name]\n"
        "[__ask__]\n");
    const QStringList boxes = parseSandboxieIniBoxes(sampleIni);
    EXIGER(boxes.size() == 2);
    EXIGER(boxes.contains(QStringLiteral("DefaultBox")));
    EXIGER(boxes.contains(QStringLiteral("Nav_Box")));

    // UTF-16 LE BOM Sandboxie.ini reading via QTextStream auto-detection
    {
        QTemporaryDir tmp;
        EXIGER(tmp.isValid());
        const QString iniPath = tmp.filePath(QStringLiteral("Sandboxie.ini"));
        QFile f(iniPath);
        EXIGER(f.open(QIODevice::WriteOnly));
        const QString content = QStringLiteral("[GlobalSettings]\r\n[Work_UTF16]\r\n[__ask__]\r\n[LabBox]\r\n");
        QByteArray utf16le;
        utf16le.append(static_cast<char>(0xFF));
        utf16le.append(static_cast<char>(0xFE));
        for (const QChar c : content) {
            const ushort u = c.unicode();
            utf16le.append(static_cast<char>(u & 0xFF));
            utf16le.append(static_cast<char>((u >> 8) & 0xFF));
        }
        EXIGER(f.write(utf16le) == utf16le.size());
        f.close();
        const QStringList parsed = readSandboxieIniBoxes(iniPath);
        EXIGER(parsed.size() == 2);
        EXIGER(parsed.contains(QStringLiteral("Work_UTF16")));
        EXIGER(parsed.contains(QStringLiteral("LabBox")));
        EXIGER(!parsed.contains(QStringLiteral("DefaultBox")));
    }

    return EXIT_SUCCESS;
}

int testNetworkAndLaunchPolicyRefusals() {
    using namespace antyx::sandboxie;

    EXIGER(windowsVpnSettingsUri() == QStringLiteral("ms-settings:network-vpn"));
    EXIGER(isTrustedProgramFilesDir(QStringLiteral("C:\\Program Files")));
    EXIGER(!isTrustedProgramFilesDir(QStringLiteral("\\\\srv\\Program Files")));
    EXIGER(!isTrustedProgramFilesDir(QStringLiteral("C:\\Program Files\\..\\Temp")));

    // Local drive type check (GetDriveTypeW codes: 2=REMOVABLE, 3=FIXED; reject 0, 1, 4=REMOTE)
    EXIGER(isLocalDriveTypeCode(2u));
    EXIGER(isLocalDriveTypeCode(3u));
    EXIGER(!isLocalDriveTypeCode(0u));
    EXIGER(!isLocalDriveTypeCode(1u));
    EXIGER(!isLocalDriveTypeCode(4u));

    // RAS deviceType filtering: strictly "vpn" (case-insensitive) + RASCS_Connected
    {
        const std::vector<RasConnectionRecord> rawRecords = {
            {QStringLiteral("DialupPPP"), QStringLiteral("modem"), true},
            {QStringLiteral("IsdnLink"), QStringLiteral("isdn"), true},
            {QStringLiteral("PendingVPN"), QStringLiteral("vpn"), false},
            {QStringLiteral("CorpVPN"), QStringLiteral("VPN"), true},
            {QStringLiteral("HomeVPN"), QStringLiteral("vpn"), true},
            {QStringLiteral("corpvpn"), QStringLiteral("vpn"), true},
        };
        const QStringList filtered = filterActiveRasVpnEntries(rawRecords);
        EXIGER(filtered.size() == 2);
        EXIGER(filtered.contains(QStringLiteral("CorpVPN")));
        EXIGER(filtered.contains(QStringLiteral("HomeVPN")));
        EXIGER(!filtered.contains(QStringLiteral("DialupPPP")));
        EXIGER(!filtered.contains(QStringLiteral("PendingVPN")));
    }

    // VPN evaluation
    {
        VpnState st;
        st.queried = true;
        st.activeConnections = {QStringLiteral("CorpVPN")};

        const auto disabled = evaluateVpnRequirement(false, QString(), st);
        EXIGER(disabled.allowed);

        const auto emptyName = evaluateVpnRequirement(true, QStringLiteral("   "), st);
        EXIGER(!emptyName.allowed);

        const auto matched = evaluateVpnRequirement(true, QStringLiteral("corpvpn"), st);
        EXIGER(matched.allowed);
        EXIGER(matched.summary.contains(QStringLiteral("sans kill switch")));

        const auto missing = evaluateVpnRequirement(true, QStringLiteral("OtherVPN"), st);
        EXIGER(!missing.allowed);
    }
    {
        VpnState unqueried;
        unqueried.queried = false;
        const auto refused = evaluateVpnRequirement(true, QStringLiteral("CorpVPN"), unqueried);
        EXIGER(!refused.allowed);
    }

    // Launch policy with synthetic state (no real app launched)
    LaunchContext base;
    base.install.found = true;
    base.install.installDir = QStringLiteral("C:\\Program Files\\Sandboxie-Plus");
    base.install.startExe = QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\Start.exe");
    base.install.sandManExe = QStringLiteral("C:\\Program Files\\Sandboxie-Plus\\SandMan.exe");
    base.services.queried = true;
    base.services.svcRunning = true;
    base.services.drvRunning = true;
    base.services.svcState = QStringLiteral("actif");
    base.services.drvState = QStringLiteral("actif");
    base.boxName = QStringLiteral("DefaultBox");
    base.targetExePath = QStringLiteral("C:\\Program Files\\Viewer\\viewer.exe");
    base.targetExistsLocally = true;
    base.targetIsRegularFile = true;
    base.targetIsSymlink = false;
    base.targetHasMzHeader = true;
    base.enforceKnownBoxes = true;
    base.knownBoxes = {QStringLiteral("DefaultBox"), QStringLiteral("Work_1")};
    base.requireVpn = true;
    base.requiredVpnName = QStringLiteral("OfficeVPN");
    base.vpnState.queried = true;
    base.vpnState.activeConnections = {QStringLiteral("OfficeVPN")};

    // All valid -> allowed with exact 2 Start.exe args
    {
        const LaunchPlan plan = evaluateLaunchPolicy(base);
        EXIGER(plan.allowed);
        EXIGER(plan.startExe == base.install.startExe);
        EXIGER(plan.arguments.size() == 2);
        EXIGER(plan.arguments.at(0) == QStringLiteral("/box:DefaultBox"));
        EXIGER(plan.arguments.at(1) == QStringLiteral("C:\\Program Files\\Viewer\\viewer.exe"));
    }

    // Missing installation -> refused
    {
        LaunchContext c = base;
        c.install.found = false;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Service or driver stopped/absent -> refused, no direct fallback
    {
        LaunchContext c = base;
        c.services.svcRunning = false;
        const LaunchPlan p = evaluateLaunchPolicy(c);
        EXIGER(!p.allowed);
        EXIGER(p.startExe.isEmpty());
        EXIGER(p.arguments.isEmpty());
    }
    {
        LaunchContext c = base;
        c.services.drvRunning = false;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Unknown box when Sandboxie.ini boxes are known -> refused
    {
        LaunchContext c = base;
        c.boxName = QStringLiteral("NonExistentBox");
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Mapped network / non-local drive -> refused
    {
        LaunchContext c = base;
        c.targetOnLocalDrive = false;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Missing file, symlink, or non-PE -> refused
    {
        LaunchContext c = base;
        c.targetExistsLocally = false;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }
    {
        LaunchContext c = base;
        c.targetIsSymlink = true;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }
    {
        LaunchContext c = base;
        c.targetHasMzHeader = false;
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Required VPN inactive -> refused
    {
        LaunchContext c = base;
        c.vpnState.activeConnections.clear();
        EXIGER(!evaluateLaunchPolicy(c).allowed);
    }

    // Journal hygiene: no paths, explicit wording
    {
        const QString okLine = formatJournalSuccess(QStringLiteral("DefaultBox"));
        EXIGER(okLine.contains(QStringLiteral("Demande transmise au lanceur")));
        EXIGER(!okLine.contains(QStringLiteral("C:\\")));
        EXIGER(!okLine.contains(QStringLiteral(".exe")));

        const QString failLine = formatJournalFailure(QStringLiteral("service inactif."));
        EXIGER(failLine.contains(QStringLiteral("refusé ou échoué")));
        EXIGER(!failLine.contains(QStringLiteral("C:\\")));
    }

    return EXIT_SUCCESS;
}

int testUiAndCrossPlatformEntrypoint() {
    QWidget host;
    QPlainTextEdit journal;

    // Cross-platform entrypoint check
    antyx::openSandboxieLauncher(&host, &journal);
    QApplication::processEvents();

#if defined(Q_OS_WIN)
    auto* dlg = host.findChild<QDialog*>(QStringLiteral("sandboxieLauncher"));
    EXIGER(dlg != nullptr);
    EXIGER(!dlg->isModal());
    EXIGER(dlg->isVisible());
    dlg->close();
    QApplication::processEvents();
#else
    EXIGER(host.findChild<QDialog*>(QStringLiteral("sandboxieLauncher")) == nullptr);
    EXIGER(journal.toPlainText().contains(QStringLiteral("indisponible hors Windows")));
    // Null journal must not crash
    antyx::openSandboxieLauncher(&host, nullptr);
#endif

    // Direct dialog instantiation check (offscreen, no launch, no system changes)
    antyx::SandboxieLauncherDialog dialog(&host, &journal);
    EXIGER(dialog.objectName() == QStringLiteral("sandboxieLauncher"));
    EXIGER(!dialog.isModal());

    auto* boxCombo = dialog.findChild<QComboBox*>(QStringLiteral("sandboxieBoxName"));
    auto* exeEdit = dialog.findChild<QLineEdit*>(QStringLiteral("sandboxieExePath"));
    auto* reqVpn = dialog.findChild<QCheckBox*>(QStringLiteral("sandboxieRequireVpn"));
    auto* vpnCombo = dialog.findChild<QComboBox*>(QStringLiteral("sandboxieVpnName"));
    auto* vpnStatus = dialog.findChild<QLabel*>(QStringLiteral("sandboxieVpnStatus"));
    auto* socksStatus = dialog.findChild<QLabel*>(QStringLiteral("sandboxieSocksStatus"));
    auto* launchBtn = dialog.findChild<QPushButton*>(QStringLiteral("sandboxieLaunchBtn"));

    EXIGER(boxCombo && exeEdit && reqVpn && vpnCombo && vpnStatus && socksStatus && launchBtn);
    EXIGER(boxCombo->currentText() == QStringLiteral("DefaultBox"));
    EXIGER(!reqVpn->isChecked());
    EXIGER(!vpnCombo->isEnabled());
    EXIGER(vpnStatus->text().contains(QStringLiteral("pas de kill switch")));
    EXIGER(socksStatus->text().contains(QStringLiteral("non vérifié")));
    EXIGER(socksStatus->text().contains(QStringLiteral("aucun identifiant")));
#if !defined(Q_OS_WIN)
    EXIGER(!launchBtn->isEnabled());
#endif

    return EXIT_SUCCESS;
}

}  // namespace

int main(int argc, char** argv) {
    QApplication app(argc, argv);

    if (testBoxValidation() != EXIT_SUCCESS) return EXIT_FAILURE;
    if (testExePathValidation() != EXIT_SUCCESS) return EXIT_FAILURE;
    if (testArgumentGenerationAndIniParsing() != EXIT_SUCCESS) return EXIT_FAILURE;
    if (testNetworkAndLaunchPolicyRefusals() != EXIT_SUCCESS) return EXIT_FAILURE;
    if (testUiAndCrossPlatformEntrypoint() != EXIT_SUCCESS) return EXIT_FAILURE;

    std::puts("Tests Sandboxie (validation, arguments, refus, réseau et UI) réussis");
    return EXIT_SUCCESS;
}
