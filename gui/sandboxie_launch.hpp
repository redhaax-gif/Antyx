#pragma once

#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>
#include <memory>
#include <vector>

#if defined(Q_OS_WIN)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#endif

namespace antyx {
namespace sandboxie {

struct ValidationResult {
    bool ok = false;
    QString normalized;
    QString reason;
};

struct InstallationInfo {
    bool found = false;
    QString installDir;
    QString startExe;
    QString sandManExe;
    QString iniPath;
};

struct ServiceHealth {
    bool queried = false;
    bool svcRunning = false;
    bool drvRunning = false;
    QString svcState = QStringLiteral("indisponible");
    QString drvState = QStringLiteral("indisponible");

    bool ready() const { return queried && svcRunning && drvRunning; }
};

struct VpnState {
    bool queried = false;
    QStringList activeConnections;
    QString error;
};

struct RasConnectionRecord {
    QString entryName;
    QString deviceType;
    bool connected = false;
};

inline QStringList filterActiveRasVpnEntries(const std::vector<RasConnectionRecord>& records) {
    QStringList active;
    for (const auto& rec : records) {
        if (!rec.connected) continue;
        if (rec.deviceType.trimmed().compare(QStringLiteral("vpn"), Qt::CaseInsensitive) != 0) continue;
        const QString entry = rec.entryName.trimmed();
        if (!entry.isEmpty() && !active.contains(entry, Qt::CaseInsensitive)) {
            active.append(entry);
        }
    }
    return active;
}

struct VpnCheckResult {
    bool allowed = false;
    QString summary;
    QString reason;
};

struct LaunchPlan {
    bool allowed = false;
    QString startExe;
    QStringList arguments;
    QString boxName;
    QString reason;
};

struct LaunchContext {
    InstallationInfo install;
    ServiceHealth services;
    QString boxName;
    QString targetExePath;
    bool targetOnLocalDrive = true;
    bool targetExistsLocally = false;
    bool targetIsRegularFile = false;
    bool targetIsSymlink = false;
    bool targetHasMzHeader = true;
    bool enforceKnownBoxes = false;
    QStringList knownBoxes;
    bool requireVpn = false;
    QString requiredVpnName;
    VpnState vpnState;
};

inline QString defaultBoxName() {
    return QStringLiteral("DefaultBox");
}

inline QString windowsVpnSettingsUri() {
    return QStringLiteral("ms-settings:network-vpn");
}

inline ValidationResult validateBoxName(const QString& rawName) {
    if (rawName.isEmpty()) {
        return {false, {}, QStringLiteral("Le nom de boîte ne peut pas être vide.")};
    }
    if (rawName.size() > 32) {
        return {false, {}, QStringLiteral("Le nom de boîte doit contenir entre 1 et 32 caractères.")};
    }
    for (const QChar ch : rawName) {
        const ushort code = ch.unicode();
        const bool isAsciiAlnum =
            (code >= 'A' && code <= 'Z') ||
            (code >= 'a' && code <= 'z') ||
            (code >= '0' && code <= '9');
        if (!isAsciiAlnum && code != '_') {
            return {false, {}, QStringLiteral("Nom de boîte invalide : uniquement lettres ASCII, chiffres et '_' (sans '/' ni option).")};
        }
    }
    const QString lower = rawName.toLower();
    if (lower == QStringLiteral("__ask__") || lower == QStringLiteral("current") || lower.startsWith(QStringLiteral("__"))) {
        return {false, {}, QStringLiteral("Nom de boîte réservé refusé.")};
    }
    return {true, rawName, {}};
}

inline bool isDisallowedCommandProgram(const QString& baseFileNameLower) {
    static const QStringList kBlocked = {
        // Interpréteurs de commandes / scripts
        QStringLiteral("cmd.exe"),
        QStringLiteral("powershell.exe"),
        QStringLiteral("pwsh.exe"),
        QStringLiteral("powershell_ise.exe"),
        QStringLiteral("wscript.exe"),
        QStringLiteral("cscript.exe"),
        QStringLiteral("mshta.exe"),
        // Composants Sandboxie eux-mêmes
        QStringLiteral("start.exe"),
        QStringLiteral("sandman.exe"),
        QStringLiteral("sbiectrl.exe"),
        QStringLiteral("sbiesvc.exe"),
    };
    return kBlocked.contains(baseFileNameLower);
}

inline bool isLocalDriveTypeCode(unsigned int driveType) {
    // Win32 GetDriveTypeW values: DRIVE_REMOVABLE = 2, DRIVE_FIXED = 3 (rejects DRIVE_REMOTE = 4, etc.)
    return driveType == 2u || driveType == 3u;
}

inline ValidationResult validateWindowsExePath(const QString& rawPath) {
    if (rawPath.isEmpty()) {
        return {false, {}, QStringLiteral("Aucun exécutable sélectionné.")};
    }
    if (rawPath.size() > 260) {
        return {false, {}, QStringLiteral("Chemin d'exécutable trop long.")};
    }
    if (rawPath.trimmed() != rawPath) {
        return {false, {}, QStringLiteral("Chemin ambigu : espaces en début ou fin refusés.")};
    }
    if (rawPath.startsWith(QLatin1Char('-')) || rawPath.startsWith(QLatin1Char('/'))) {
        return {false, {}, QStringLiteral("Chemin ambigu : option ou chemin non absolu refusé.")};
    }
    if (rawPath.startsWith(QStringLiteral("\\\\")) || rawPath.startsWith(QStringLiteral("//"))) {
        return {false, {}, QStringLiteral("Chemins réseau UNC ou périphériques refusés.")};
    }

    for (const QChar ch : rawPath) {
        const ushort code = ch.unicode();
        if (code < 0x20 || code == 0x7F) {
            return {false, {}, QStringLiteral("Caractères de contrôle interdits dans le chemin.")};
        }
        switch (code) {
            case '"':
            case '<':
            case '>':
            case '|':
            case ';':
            case '`':
            case '%':
            case '?':
            case '*':
                return {false, {}, QStringLiteral("Caractères spéciaux ou paramètres en texte refusés.")};
            default:
                break;
        }
    }

    if (rawPath.size() < 7) {
        return {false, {}, QStringLiteral("Chemin d'exécutable Windows local absolu requis.")};
    }
    const ushort drive = rawPath.at(0).unicode();
    const bool validDrive = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    if (!validDrive || rawPath.at(1) != QLatin1Char(':') ||
        (rawPath.at(2) != QLatin1Char('\\') && rawPath.at(2) != QLatin1Char('/'))) {
        return {false, {}, QStringLiteral("Chemin local absolu requis (ex. C:\\Dossier\\app.exe).")};
    }

    // Refuse alternate data streams or embedded extra drive letters / arguments.
    if (rawPath.indexOf(QLatin1Char(':'), 2) >= 0) {
        return {false, {}, QStringLiteral("Chemin ambigu : caractère ':' supplémentaire refusé.")};
    }

    QString normalized = rawPath;
    normalized.replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (normalized.contains(QStringLiteral("\\\\"))) {
        return {false, {}, QStringLiteral("Chemin ambigu : séparateurs doubles refusés.")};
    }

    const QString remainder = normalized.mid(3);
    if (remainder.isEmpty() || remainder.endsWith(QLatin1Char('\\'))) {
        return {false, {}, QStringLiteral("Chemin d'exécutable incomplet.")};
    }

    const QStringList segments = remainder.split(QLatin1Char('\\'), Qt::KeepEmptyParts);
    for (const QString& seg : segments) {
        if (seg.isEmpty() || seg == QStringLiteral(".") || seg == QStringLiteral("..")) {
            return {false, {}, QStringLiteral("Chemin ambigu : segments relatifs ou vides refusés.")};
        }
        if (seg.endsWith(QLatin1Char('.')) || seg.endsWith(QLatin1Char(' '))) {
            return {false, {}, QStringLiteral("Chemin ambigu : nom de segment se terminant par un point ou espace.")};
        }
    }

    const QString fileName = segments.last();
    const QString lowerFileName = fileName.toLower();
    if (!lowerFileName.endsWith(QStringLiteral(".exe")) || fileName.size() <= 4 ||
        lowerFileName.contains(QStringLiteral(".exe "))) {
        return {false, {}, QStringLiteral("Seul un exécutable Windows (.exe) sans paramètre est accepté.")};
    }

    if (isDisallowedCommandProgram(lowerFileName)) {
        return {false, {}, QStringLiteral("Programme de commande ou interpréteur refusé par politique de sécurité.")};
    }

    // Normalize drive letter to uppercase for deterministic invocation.
    normalized[0] = normalized.at(0).toUpper();
    return {true, normalized, {}};
}

inline ValidationResult validateVpnName(const QString& rawName) {
    const QString trimmed = rawName.trimmed();
    if (trimmed.isEmpty()) {
        return {false, {}, QStringLiteral("Nom de connexion VPN requis lorsque l'option est activée.")};
    }
    if (trimmed.size() > 128) {
        return {false, {}, QStringLiteral("Nom de connexion VPN trop long.")};
    }
    for (const QChar ch : trimmed) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7F) {
            return {false, {}, QStringLiteral("Nom de connexion VPN invalide.")};
        }
    }
    return {true, trimmed, {}};
}

inline QStringList parseSandboxieIniBoxes(const QString& iniContent) {
    QStringList boxes;
    const QStringList lines = iniContent.split(QLatin1Char('\n'));
    for (QString line : lines) {
        line = line.trimmed();
        if (line.size() < 3 || !line.startsWith(QLatin1Char('[')) || !line.endsWith(QLatin1Char(']'))) {
            continue;
        }
        const QString section = line.mid(1, line.size() - 2).trimmed();
        if (section.compare(QStringLiteral("GlobalSettings"), Qt::CaseInsensitive) == 0 ||
            section.compare(QStringLiteral("TemplateSettings"), Qt::CaseInsensitive) == 0 ||
            section.startsWith(QStringLiteral("UserSettings_"), Qt::CaseInsensitive) ||
            section.startsWith(QStringLiteral("Template_"), Qt::CaseInsensitive)) {
            continue;
        }
        if (validateBoxName(section).ok && !boxes.contains(section, Qt::CaseInsensitive)) {
            boxes.append(section);
        }
    }
    return boxes;
}

inline QStringList readSandboxieIniBoxes(const QString& iniPath) {
    if (iniPath.isEmpty()) return {};
    QFile ini(iniPath);
    if (!ini.open(QIODevice::ReadOnly)) return {};
    QTextStream stream(&ini);
    stream.setAutoDetectUnicode(true);
    return parseSandboxieIniBoxes(stream.readAll());
}

inline QStringList buildStartArguments(const QString& boxName, const QString& targetExePath, QString* errorOut = nullptr) {
    const auto boxRes = validateBoxName(boxName);
    if (!boxRes.ok) {
        if (errorOut) *errorOut = boxRes.reason;
        return {};
    }
    const auto exeRes = validateWindowsExePath(targetExePath);
    if (!exeRes.ok) {
        if (errorOut) *errorOut = exeRes.reason;
        return {};
    }
    return {
        QStringLiteral("/box:") + boxRes.normalized,
        exeRes.normalized
    };
}

inline VpnCheckResult evaluateVpnRequirement(bool requireVpn, const QString& requiredName, const VpnState& state) {
    if (!requireVpn) {
        return {
            true,
            QStringLiteral("Vérification VPN désactivée (aucun contrôle réseau avant lancement)."),
            {}
        };
    }
    const auto nameRes = validateVpnName(requiredName);
    if (!nameRes.ok) {
        return {false, QStringLiteral("Nom de connexion VPN manquant."), nameRes.reason};
    }
    if (!state.queried) {
        return {
            false,
            QStringLiteral("État VPN Windows (RAS) indisponible."),
            state.error.isEmpty()
                ? QStringLiteral("Impossible d'interroger les connexions VPN Windows (RAS).")
                : state.error
        };
    }
    for (const QString& active : state.activeConnections) {
        if (active.compare(nameRes.normalized, Qt::CaseInsensitive) == 0) {
            return {
                true,
                QStringLiteral("Connexion VPN Windows (RAS) détectée active (contrôle ponctuel, sans kill switch)."),
                {}
            };
        }
    }
    return {
        false,
        QStringLiteral("Connexion VPN Windows (RAS) requise inactive."),
        QStringLiteral("La connexion VPN Windows (RAS) nommée n'est pas active avant lancement.")
    };
}

inline LaunchPlan evaluateLaunchPolicy(const LaunchContext& ctx) {
    if (!ctx.install.found || ctx.install.startExe.isEmpty()) {
        return {false, {}, {}, {}, QStringLiteral("Installation Sandboxie Plus introuvable dans Program Files.")};
    }
    if (!ctx.services.ready()) {
        return {false, {}, {}, {}, QStringLiteral("Service SbieSvc ou pilote SbieDrv absent ou inactif (aucun repli direct).")};
    }

    const auto boxRes = validateBoxName(ctx.boxName);
    if (!boxRes.ok) {
        return {false, {}, {}, {}, boxRes.reason};
    }
    if (ctx.enforceKnownBoxes && !ctx.knownBoxes.isEmpty()) {
        bool exists = false;
        for (const QString& known : ctx.knownBoxes) {
            if (known.compare(boxRes.normalized, Qt::CaseInsensitive) == 0) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            return {false, {}, {}, {}, QStringLiteral("La boîte demandée n'existe pas dans la configuration Sandboxie.")};
        }
    }

    const auto exeRes = validateWindowsExePath(ctx.targetExePath);
    if (!exeRes.ok) {
        return {false, {}, {}, {}, exeRes.reason};
    }
    if (!ctx.targetOnLocalDrive) {
        return {false, {}, {}, {}, QStringLiteral("Lecteur réseau mappé ou non local refusé.")};
    }
    if (!ctx.targetExistsLocally || !ctx.targetIsRegularFile || ctx.targetIsSymlink) {
        return {false, {}, {}, {}, QStringLiteral("Exécutable local introuvable, non régulier ou lien symbolique refusé.")};
    }
    if (!ctx.targetHasMzHeader) {
        return {false, {}, {}, {}, QStringLiteral("Le fichier cible n'est pas un exécutable Windows compatible.")};
    }

    const auto vpnRes = evaluateVpnRequirement(ctx.requireVpn, ctx.requiredVpnName, ctx.vpnState);
    if (!vpnRes.allowed) {
        return {false, {}, {}, {}, vpnRes.reason};
    }

    QString argErr;
    const QStringList args = buildStartArguments(boxRes.normalized, exeRes.normalized, &argErr);
    if (args.size() != 2) {
        return {false, {}, {}, {}, argErr.isEmpty() ? QStringLiteral("Arguments de lancement invalides.") : argErr};
    }

    return {true, ctx.install.startExe, args, boxRes.normalized, {}};
}

inline QString formatJournalSuccess(const QString& validatedBoxName) {
    const auto boxRes = validateBoxName(validatedBoxName);
    const QString safeBox = boxRes.ok ? boxRes.normalized : QStringLiteral("inconnue");
    return QStringLiteral("[Sandboxie] Demande transmise au lanceur Sandboxie (boîte : %1).").arg(safeBox);
}

inline QString formatJournalFailure(const QString& safeReason) {
    return QStringLiteral("[Sandboxie] Lancement refusé ou échoué : %1").arg(safeReason);
}

inline bool isTrustedProgramFilesDir(const QString& dirPath) {
    if (dirPath.size() < 4) return false;
    const ushort drive = dirPath.at(0).unicode();
    const bool validDrive = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    if (!validDrive || dirPath.at(1) != QLatin1Char(':') || dirPath.at(2) != QLatin1Char('\\')) {
        return false;
    }
    if (dirPath.contains(QStringLiteral("..")) || dirPath.startsWith(QStringLiteral("\\\\"))) {
        return false;
    }
    return true;
}

inline bool fileHasMzHeader(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return false;
    const QByteArray magic = f.read(2);
    return magic.size() == 2 && magic.at(0) == 'M' && magic.at(1) == 'Z';
}

#if defined(Q_OS_WIN)
inline bool isLocalDriveForPath(const QString& normalizedWinPath) {
    if (normalizedWinPath.size() < 3 || normalizedWinPath.at(1) != QLatin1Char(':')) return false;
    const wchar_t root[4] = {
        static_cast<wchar_t>(normalizedWinPath.at(0).unicode()),
        L':', L'\\', L'\0'
    };
    return isLocalDriveTypeCode(static_cast<unsigned int>(GetDriveTypeW(root)));
}

inline QString queryTrustedProgramFilesDir() {
    wchar_t buf[MAX_PATH] = {};
    DWORD cbData = sizeof(buf);
    const LONG rc = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
        L"ProgramFilesDir",
        RRF_RT_REG_SZ,
        nullptr,
        buf,
        &cbData);
    if (rc == ERROR_SUCCESS) {
        QString dir = QString::fromWCharArray(buf).trimmed();
        dir.replace(QLatin1Char('/'), QLatin1Char('\\'));
        while (dir.size() > 3 && dir.endsWith(QLatin1Char('\\'))) dir.chop(1);
        if (isTrustedProgramFilesDir(dir)) {
            return dir;
        }
    }
    wchar_t winDir[MAX_PATH] = {};
    const UINT len = GetSystemWindowsDirectoryW(winDir, MAX_PATH);
    if (len >= 3 && len < MAX_PATH && winDir[1] == L':' && winDir[2] == L'\\') {
        const wchar_t drv = winDir[0];
        if ((drv >= L'A' && drv <= L'Z') || (drv >= L'a' && drv <= L'z')) {
            return QStringLiteral("%1:\\Program Files").arg(QChar::fromLatin1(static_cast<char>(drv)).toUpper());
        }
    }
    return QStringLiteral("C:\\Program Files");
}

inline QString querySystemWindowsDir() {
    wchar_t winDir[MAX_PATH] = {};
    const UINT len = GetSystemWindowsDirectoryW(winDir, MAX_PATH);
    if (len >= 3 && len < MAX_PATH) {
        QString dir = QString::fromWCharArray(winDir, static_cast<int>(len));
        dir.replace(QLatin1Char('/'), QLatin1Char('\\'));
        while (dir.size() > 3 && dir.endsWith(QLatin1Char('\\'))) dir.chop(1);
        return dir;
    }
    return QStringLiteral("C:\\Windows");
}

inline InstallationInfo discoverSandboxieInstallation() {
    InstallationInfo info;
    const QString pf = queryTrustedProgramFilesDir();
    const QStringList candidates = {
        pf + QStringLiteral("\\Sandboxie-Plus"),
        pf + QStringLiteral("\\Sandboxie"),
    };
    for (const QString& dir : candidates) {
        const QString startExe = dir + QStringLiteral("\\Start.exe");
        const QFileInfo startFi(startExe);
        if (startFi.exists() && startFi.isFile() && !startFi.isSymLink()) {
            info.found = true;
            info.installDir = dir;
            info.startExe = startExe;
            const QString sandMan = dir + QStringLiteral("\\SandMan.exe");
            const QFileInfo smFi(sandMan);
            if (smFi.exists() && smFi.isFile() && !smFi.isSymLink()) {
                info.sandManExe = sandMan;
            }
            const QString sysIni = querySystemWindowsDir() + QStringLiteral("\\Sandboxie.ini");
            if (QFileInfo(sysIni).isFile()) {
                info.iniPath = sysIni;
            } else {
                const QString localIni = dir + QStringLiteral("\\Sandboxie.ini");
                if (QFileInfo(localIni).isFile()) {
                    info.iniPath = localIni;
                }
            }
            return info;
        }
    }
    return info;
}

inline QString queryServiceStateDetail(SC_HANDLE scm, const wchar_t* serviceName, bool& runningOut) {
    runningOut = false;
    SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
    if (!svc) {
        return (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST)
            ? QStringLiteral("absent")
            : QStringLiteral("indisponible");
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD bytesNeeded = 0;
    const BOOL ok = QueryServiceStatusEx(
        svc,
        SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&ssp),
        sizeof(ssp),
        &bytesNeeded);
    CloseServiceHandle(svc);
    if (!ok) {
        return QStringLiteral("indisponible");
    }
    if (ssp.dwCurrentState == SERVICE_RUNNING) {
        runningOut = true;
        return QStringLiteral("actif");
    }
    if (ssp.dwCurrentState == SERVICE_STOPPED) {
        return QStringLiteral("arrêté");
    }
    return QStringLiteral("en transition");
}

inline ServiceHealth querySandboxieServices() {
    ServiceHealth h;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return h;
    }
    h.queried = true;
    h.svcState = queryServiceStateDetail(scm, L"SbieSvc", h.svcRunning);
    h.drvState = queryServiceStateDetail(scm, L"SbieDrv", h.drvRunning);
    CloseServiceHandle(scm);
    return h;
}

inline VpnState queryActiveRasVpnConnections() {
    VpnState st;
    std::vector<RASCONNW> conns(16);
    DWORD cb = static_cast<DWORD>(conns.size() * sizeof(RASCONNW));
    DWORD count = 0;
    DWORD rc = ERROR_BUFFER_TOO_SMALL;

    for (int attempt = 0; attempt < 3; ++attempt) {
        if (conns.empty()) conns.resize(1);
        conns[0].dwSize = sizeof(RASCONNW);
        rc = RasEnumConnectionsW(conns.data(), &cb, &count);
        if (rc == ERROR_SUCCESS) {
            st.queried = true;
            std::vector<RasConnectionRecord> records;
            records.reserve(count);
            for (DWORD i = 0; i < count; ++i) {
                RASCONNSTATUSW status{};
                status.dwSize = sizeof(RASCONNSTATUSW);
                const DWORD stRc = RasGetConnectStatusW(conns[i].hrasconn, &status);
                records.push_back({
                    QString::fromWCharArray(conns[i].szEntryName),
                    QString::fromWCharArray(conns[i].szDeviceType),
                    stRc == ERROR_SUCCESS && status.rasconnstate == RASCS_Connected
                });
            }
            st.activeConnections = filterActiveRasVpnEntries(records);
            return st;
        }
        if (rc != ERROR_BUFFER_TOO_SMALL || cb < sizeof(RASCONNW)) {
            break;
        }
        const size_t needed = (static_cast<size_t>(cb) + sizeof(RASCONNW) - 1) / sizeof(RASCONNW);
        conns.assign(needed, RASCONNW{});
        cb = static_cast<DWORD>(conns.size() * sizeof(RASCONNW));
    }
    st.error = QStringLiteral("Impossible d'énumérer les connexions VPN Windows (RAS).");
    return st;
}
#else
inline InstallationInfo discoverSandboxieInstallation() {
    return {};
}

inline ServiceHealth querySandboxieServices() {
    return {};
}

inline VpnState queryActiveRasVpnConnections() {
    VpnState st;
    st.error = QStringLiteral("API RAS Windows indisponible hors Windows.");
    return st;
}
#endif

}  // namespace sandboxie

class SandboxieLauncherDialog : public QDialog {
public:
    explicit SandboxieLauncherDialog(QWidget* parent = nullptr, QPlainTextEdit* journal = nullptr)
        : QDialog(parent), journal_(journal) {
        setObjectName(QStringLiteral("sandboxieLauncher"));
        setWindowTitle(QStringLiteral("Lanceur Sandboxie Plus — Antyx"));
        setModal(false);
        resize(650, 580);
        setMinimumSize(580, 500);

        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(18, 16, 18, 16);
        root->setSpacing(12);

        // Header
        auto* title = new QLabel(QStringLiteral("Lancement Windows via Sandboxie Plus"), this);
        title->setStyleSheet(QStringLiteral("font-size: 17px; font-weight: 600; color: #ece6d8;"));
        root->addWidget(title);

        auto* subtitle = new QLabel(
            QStringLiteral("Exécution directe sans shell via Start.exe /box:<Nom> — aucun repli direct si Sandboxie est inactif."),
            this);
        subtitle->setWordWrap(true);
        subtitle->setTextFormat(Qt::PlainText);
        subtitle->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        root->addWidget(subtitle);

        // 1. Sandboxie Status Panel
        auto* statusBox = new QGroupBox(QStringLiteral("État Sandboxie Plus (Program Files)"), this);
        auto* statusGrid = new QGridLayout(statusBox);
        statusGrid->setContentsMargins(12, 12, 12, 10);
        statusGrid->setHorizontalSpacing(14);
        statusGrid->setVerticalSpacing(6);

        auto addStatusRow = [this, statusGrid](int row, const QString& labelText, const char* objName) {
            auto* k = new QLabel(labelText, this);
            k->setStyleSheet(QStringLiteral("color: #9fb0b4;"));
            auto* v = new QLabel(QStringLiteral("—"), this);
            v->setObjectName(QString::fromLatin1(objName));
            v->setTextFormat(Qt::PlainText);
            statusGrid->addWidget(k, row, 0);
            statusGrid->addWidget(v, row, 1);
            return v;
        };

        installLabel_ = addStatusRow(0, QStringLiteral("Installation :"), "sandboxieInstallState");
        serviceLabel_ = addStatusRow(1, QStringLiteral("Service / Pilote :"), "sandboxieServiceState");
        statusGrid->setColumnStretch(1, 1);

        auto* refreshBtn = new QPushButton(QStringLiteral("Actualiser"), this);
        refreshBtn->setObjectName(QStringLiteral("sandboxieRefresh"));
        statusGrid->addWidget(refreshBtn, 0, 2, 2, 1, Qt::AlignVCenter);
        root->addWidget(statusBox);

        // 2. Box & Target Executable
        auto* targetBox = new QGroupBox(QStringLiteral("Boîte existante et exécutable local"), this);
        auto* targetGrid = new QGridLayout(targetBox);
        targetGrid->setContentsMargins(12, 12, 12, 10);
        targetGrid->setHorizontalSpacing(10);
        targetGrid->setVerticalSpacing(8);

        auto* boxLbl = new QLabel(QStringLiteral("Boîte :"), this);
        boxCombo_ = new QComboBox(this);
        boxCombo_->setObjectName(QStringLiteral("sandboxieBoxName"));
        boxCombo_->setEditable(true);
        boxCombo_->addItem(sandboxie::defaultBoxName());
        boxCombo_->setCurrentText(sandboxie::defaultBoxName());
        boxCombo_->setToolTip(QStringLiteral("Boîte Sandboxie existante (1 à 32 caractères ASCII alphanumériques ou '_')."));
        targetGrid->addWidget(boxLbl, 0, 0);
        targetGrid->addWidget(boxCombo_, 0, 1, 1, 2);

        auto* exeLbl = new QLabel(QStringLiteral("Exécutable (.exe) :"), this);
        exeEdit_ = new QLineEdit(this);
        exeEdit_->setObjectName(QStringLiteral("sandboxieExePath"));
        exeEdit_->setPlaceholderText(QStringLiteral("C:\\Program Files\\...\\application.exe"));
        browseBtn_ = new QPushButton(QStringLiteral("Parcourir…"), this);
        browseBtn_->setObjectName(QStringLiteral("sandboxieBrowse"));
        targetGrid->addWidget(exeLbl, 1, 0);
        targetGrid->addWidget(exeEdit_, 1, 1);
        targetGrid->addWidget(browseBtn_, 1, 2);

        auto* policyHint = new QLabel(
            QStringLiteral("Chemin local absolu uniquement. Aucun paramètre libre, aucun programme de commande (cmd, PowerShell, scripts)."),
            this);
        policyHint->setWordWrap(true);
        policyHint->setTextFormat(Qt::PlainText);
        policyHint->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        targetGrid->addWidget(policyHint, 2, 0, 1, 3);
        targetGrid->setColumnStretch(1, 1);
        root->addWidget(targetBox);

        // 3. Network: Windows VPN & Sandboxie SOCKS5
        auto* netBox = new QGroupBox(QStringLiteral("Réseau : VPN système Windows et SOCKS5 de boîte"), this);
        auto* netLayout = new QVBoxLayout(netBox);
        netLayout->setContentsMargins(12, 12, 12, 10);
        netLayout->setSpacing(8);

        auto* vpnTopRow = new QHBoxLayout();
        requireVpnCheck_ = new QCheckBox(QStringLiteral("Exiger une connexion VPN Windows (RAS) active avant lancement"), this);
        requireVpnCheck_->setObjectName(QStringLiteral("sandboxieRequireVpn"));
        openVpnBtn_ = new QPushButton(QStringLiteral("Paramètres VPN Windows"), this);
        openVpnBtn_->setObjectName(QStringLiteral("sandboxieOpenVpn"));
        vpnTopRow->addWidget(requireVpnCheck_, 1);
        vpnTopRow->addWidget(openVpnBtn_);
        netLayout->addLayout(vpnTopRow);

        auto* vpnNameRow = new QHBoxLayout();
        auto* vpnLbl = new QLabel(QStringLiteral("Connexion RAS :"), this);
        vpnNameCombo_ = new QComboBox(this);
        vpnNameCombo_->setObjectName(QStringLiteral("sandboxieVpnName"));
        vpnNameCombo_->setEditable(true);
        vpnNameCombo_->setEnabled(false);
        vpnNameCombo_->lineEdit()->setPlaceholderText(QStringLiteral("Nom exact de la connexion VPN Windows"));
        vpnNameRow->addWidget(vpnLbl);
        vpnNameRow->addWidget(vpnNameCombo_, 1);
        netLayout->addLayout(vpnNameRow);

        vpnStatusLabel_ = new QLabel(this);
        vpnStatusLabel_->setObjectName(QStringLiteral("sandboxieVpnStatus"));
        vpnStatusLabel_->setWordWrap(true);
        vpnStatusLabel_->setTextFormat(Qt::PlainText);
        vpnStatusLabel_->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        netLayout->addWidget(vpnStatusLabel_);

        auto* divider = new QFrame(this);
        divider->setFrameShape(QFrame::HLine);
        divider->setStyleSheet(QStringLiteral("color: #223338;"));
        netLayout->addWidget(divider);

        auto* socksRow = new QHBoxLayout();
        socksStatusLabel_ = new QLabel(
            QStringLiteral("SOCKS5 par boîte : géré dans SandMan (statut non vérifié par Antyx, aucun identifiant stocké)."),
            this);
        socksStatusLabel_->setObjectName(QStringLiteral("sandboxieSocksStatus"));
        socksStatusLabel_->setWordWrap(true);
        socksStatusLabel_->setTextFormat(Qt::PlainText);
        openSandManBtn_ = new QPushButton(QStringLiteral("Ouvrir SandMan (SOCKS5)"), this);
        openSandManBtn_->setObjectName(QStringLiteral("sandboxieOpenSandMan"));
        socksRow->addWidget(socksStatusLabel_, 1);
        socksRow->addWidget(openSandManBtn_);
        netLayout->addLayout(socksRow);

        auto* socksGuide = new QLabel(
            QStringLiteral("Dans SandMan : clic droit sur la boîte → Sandbox Options → Network Options → Internet Proxy (SOCKS5). "
                           "Limites : trafic TCP uniquement (pas d'UDP), certificat supporter / licence Sandboxie Plus éventuellement requis."),
            this);
        socksGuide->setWordWrap(true);
        socksGuide->setTextFormat(Qt::PlainText);
        socksGuide->setStyleSheet(QStringLiteral("color: #9fb0b4; font-size: 12px;"));
        netLayout->addWidget(socksGuide);

        root->addWidget(netBox);

        // 4. Action Row & Status
        auto* actionRow = new QHBoxLayout();
        actionRow->setSpacing(10);
        launchBtn_ = new QPushButton(QStringLiteral("Lancer dans Sandboxie"), this);
        launchBtn_->setObjectName(QStringLiteral("sandboxieLaunchBtn"));
        auto* closeBtn = new QPushButton(QStringLiteral("Fermer"), this);
        closeBtn->setObjectName(QStringLiteral("sandboxieCloseBtn"));
        actionRow->addWidget(launchBtn_);
        actionRow->addStretch();
        actionRow->addWidget(closeBtn);
        root->addLayout(actionRow);

        statusLabel_ = new QLabel(this);
        statusLabel_->setObjectName(QStringLiteral("sandboxieStatus"));
        statusLabel_->setWordWrap(true);
        statusLabel_->setTextFormat(Qt::PlainText);
        statusLabel_->setStyleSheet(QStringLiteral("color: #efb16b;"));
        root->addWidget(statusLabel_);

        applyStyle();

        connect(refreshBtn, &QPushButton::clicked, this, [this] { refreshEnvironment(); });
        connect(browseBtn_, &QPushButton::clicked, this, [this] { browseExecutable(); });
        connect(requireVpnCheck_, &QCheckBox::toggled, this, [this](bool on) {
            vpnNameCombo_->setEnabled(on);
            updateVpnStatusText();
            updateControls();
        });
        connect(vpnNameCombo_, &QComboBox::currentTextChanged, this, [this] {
            updateVpnStatusText();
            updateControls();
        });
        connect(boxCombo_, &QComboBox::currentTextChanged, this, [this] { updateControls(); });
        connect(exeEdit_, &QLineEdit::textChanged, this, [this] { updateControls(); });
        connect(openVpnBtn_, &QPushButton::clicked, this, [this] { openWindowsVpnSettings(); });
        connect(openSandManBtn_, &QPushButton::clicked, this, [this] { openSandMan(); });
        connect(launchBtn_, &QPushButton::clicked, this, [this] { attemptLaunch(); });
        connect(closeBtn, &QPushButton::clicked, this, &QDialog::close);

        refreshEnvironment();
    }

    ~SandboxieLauncherDialog() override {
        if (proc_) {
            proc_->disconnect();
            proc_.release()->deleteLater();
        }
    }

    void refreshEnvironment() {
        install_ = sandboxie::discoverSandboxieInstallation();
        services_ = sandboxie::querySandboxieServices();
        vpnState_ = sandboxie::queryActiveRasVpnConnections();
        knownBoxes_ = sandboxie::readSandboxieIniBoxes(install_.iniPath);

        const QString prevBox = boxCombo_->currentText().trimmed();
        boxCombo_->blockSignals(true);
        boxCombo_->clear();
        if (!knownBoxes_.isEmpty()) {
            boxCombo_->addItems(knownBoxes_);
            if (!prevBox.isEmpty() && knownBoxes_.contains(prevBox, Qt::CaseInsensitive)) {
                boxCombo_->setCurrentText(prevBox);
            } else if (knownBoxes_.contains(sandboxie::defaultBoxName(), Qt::CaseInsensitive)) {
                boxCombo_->setCurrentText(sandboxie::defaultBoxName());
            } else {
                boxCombo_->setCurrentIndex(0);
            }
        } else {
            boxCombo_->addItem(sandboxie::defaultBoxName());
            boxCombo_->setCurrentText(prevBox.isEmpty() ? sandboxie::defaultBoxName() : prevBox);
        }
        boxCombo_->blockSignals(false);

        const QString prevVpn = vpnNameCombo_->currentText();
        vpnNameCombo_->blockSignals(true);
        vpnNameCombo_->clear();
        vpnNameCombo_->addItems(vpnState_.activeConnections);
        if (!prevVpn.isEmpty()) {
            vpnNameCombo_->setCurrentText(prevVpn);
        }
        vpnNameCombo_->blockSignals(false);

        if (install_.found) {
            installLabel_->setText(install_.sandManExe.isEmpty()
                ? QStringLiteral("Détectée (Start.exe présent, SandMan.exe absent)")
                : QStringLiteral("Détectée dans Program Files (Start.exe et SandMan.exe présents)"));
            installLabel_->setStyleSheet(QStringLiteral("color: #78d66b;"));
        } else {
            installLabel_->setText(QStringLiteral("Introuvable dans Program Files (aucune recherche via PATH)"));
            installLabel_->setStyleSheet(QStringLiteral("color: #e07a6b;"));
        }

        serviceLabel_->setText(QStringLiteral("SbieSvc : %1  •  SbieDrv : %2")
            .arg(services_.svcState, services_.drvState));
        serviceLabel_->setStyleSheet(services_.ready()
            ? QStringLiteral("color: #78d66b;")
            : QStringLiteral("color: #e07a6b;"));

        updateVpnStatusText();
        updateControls();

        if (!install_.found || !services_.ready()) {
            setStatus("refused", QStringLiteral("Lancement bloqué tant que Sandboxie Plus, SbieSvc et SbieDrv ne sont pas actifs."));
        } else {
            setStatus("ready", QStringLiteral("Prêt — sélectionnez un exécutable Windows local (.exe) et une boîte existante."));
        }
    }

private:
    QPointer<QPlainTextEdit> journal_;
    QLabel* installLabel_ = nullptr;
    QLabel* serviceLabel_ = nullptr;
    QComboBox* boxCombo_ = nullptr;
    QLineEdit* exeEdit_ = nullptr;
    QPushButton* browseBtn_ = nullptr;
    QCheckBox* requireVpnCheck_ = nullptr;
    QComboBox* vpnNameCombo_ = nullptr;
    QPushButton* openVpnBtn_ = nullptr;
    QLabel* vpnStatusLabel_ = nullptr;
    QLabel* socksStatusLabel_ = nullptr;
    QPushButton* openSandManBtn_ = nullptr;
    QPushButton* launchBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;

    sandboxie::InstallationInfo install_;
    sandboxie::ServiceHealth services_;
    sandboxie::VpnState vpnState_;
    QStringList knownBoxes_;
    bool launching_ = false;
    std::unique_ptr<QProcess> proc_;

    void applyStyle() {
        setStyleSheet(QStringLiteral(
            "QDialog { background: #131e21; color: #ece6d8; font-size: 13px; }"
            "QGroupBox { border: 1px solid #26383d; border-radius: 4px; margin-top: 10px; padding-top: 8px; "
            "  font-weight: 600; color: #efb16b; background: #152125; }"
            "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; }"
            "QLineEdit, QComboBox { background: #10191c; color: #ece6d8; border: 1px solid #2c4147; "
            "  border-radius: 3px; padding: 5px 8px; }"
            "QLineEdit:focus, QComboBox:focus { border-color: #efb16b; }"
            "QPushButton { background: #162327; color: #ece6d8; border: 1px solid #2c4147; "
            "  border-radius: 3px; padding: 6px 12px; }"
            "QPushButton:hover { border-color: #efb16b; background: #1c2d31; }"
            "QPushButton#sandboxieLaunchBtn { border-color: #efb16b; font-weight: 600; }"
            "QPushButton:disabled, QLineEdit:disabled, QComboBox:disabled { color: #6e7f83; border-color: #223338; }"
            "QCheckBox { color: #ece6d8; spacing: 6px; }"));
    }

    void appendJournal(const QString& line) {
        if (journal_) {
            journal_->appendPlainText(line);
        }
    }

    void setStatus(const char* state, const QString& message) {
        statusLabel_->setProperty("state", QString::fromLatin1(state));
        statusLabel_->setText(message);
        if (QString::fromLatin1(state) == QStringLiteral("error") ||
            QString::fromLatin1(state) == QStringLiteral("refused")) {
            statusLabel_->setStyleSheet(QStringLiteral("color: #e07a6b;"));
        } else if (QString::fromLatin1(state) == QStringLiteral("sent")) {
            statusLabel_->setStyleSheet(QStringLiteral("color: #78d66b;"));
        } else {
            statusLabel_->setStyleSheet(QStringLiteral("color: #efb16b;"));
        }
    }

    void updateVpnStatusText() {
        const auto check = sandboxie::evaluateVpnRequirement(
            requireVpnCheck_->isChecked(),
            vpnNameCombo_->currentText(),
            vpnState_);
        const QString limitNote = QStringLiteral(" Limite : contrôle ponctuel avant lancement uniquement (pas de kill switch).");
        vpnStatusLabel_->setText(check.summary + limitNote);
    }

    void updateControls() {
#if defined(Q_OS_WIN)
        openVpnBtn_->setEnabled(true);
        openSandManBtn_->setEnabled(install_.found && !install_.sandManExe.isEmpty());
        launchBtn_->setEnabled(!launching_ && install_.found && services_.ready());
#else
        openVpnBtn_->setEnabled(false);
        openSandManBtn_->setEnabled(false);
        launchBtn_->setEnabled(false);
#endif
    }

    void browseExecutable() {
#if defined(Q_OS_WIN)
        const QString picked = QFileDialog::getOpenFileName(
            this,
            QStringLiteral("Choisir un exécutable Windows (.exe)"),
            QString(),
            QStringLiteral("Exécutables Windows (*.exe)"));
        if (!picked.isEmpty()) {
            exeEdit_->setText(QDir::toNativeSeparators(picked));
        }
#endif
    }

    void openWindowsVpnSettings() {
#if defined(Q_OS_WIN)
        const bool ok = QDesktopServices::openUrl(QUrl(sandboxie::windowsVpnSettingsUri()));
        if (ok) {
            appendJournal(QStringLiteral("[Sandboxie] Ouverture des paramètres VPN Windows demandée."));
            setStatus("info", QStringLiteral("Paramètres VPN Windows ouverts. Actualisez l'état après connexion."));
        } else {
            appendJournal(sandboxie::formatJournalFailure(QStringLiteral("ouverture des paramètres VPN Windows impossible.")));
            setStatus("error", QStringLiteral("Impossible d'ouvrir les paramètres VPN Windows."));
        }
#endif
    }

    void openSandMan() {
#if defined(Q_OS_WIN)
        install_ = sandboxie::discoverSandboxieInstallation();
        if (!install_.found || install_.sandManExe.isEmpty()) {
            appendJournal(sandboxie::formatJournalFailure(QStringLiteral("SandMan introuvable dans Program Files.")));
            setStatus("error", QStringLiteral("SandMan.exe introuvable dans le répertoire Program Files."));
            updateControls();
            return;
        }
        const bool started = QProcess::startDetached(install_.sandManExe, {});
        if (started) {
            appendJournal(QStringLiteral("[Sandboxie] Ouverture de SandMan demandée pour la configuration SOCKS5."));
            setStatus("info", QStringLiteral("SandMan lancé — configurez le proxy SOCKS5 dans les options réseau de la boîte."));
        } else {
            appendJournal(sandboxie::formatJournalFailure(QStringLiteral("impossible de démarrer SandMan.")));
            setStatus("error", QStringLiteral("Impossible de démarrer SandMan."));
        }
#endif
    }

    void attemptLaunch() {
        if (launching_) return;
#if !defined(Q_OS_WIN)
        const QString msg = QStringLiteral("Lanceur Sandboxie indisponible hors Windows.");
        appendJournal(sandboxie::formatJournalFailure(msg));
        setStatus("refused", msg);
        return;
#else
        // Re-check live state right before launching (never trust stale UI state).
        install_ = sandboxie::discoverSandboxieInstallation();
        services_ = sandboxie::querySandboxieServices();
        vpnState_ = sandboxie::queryActiveRasVpnConnections();
        knownBoxes_ = sandboxie::readSandboxieIniBoxes(install_.iniPath);

        sandboxie::LaunchContext ctx;
        ctx.install = install_;
        ctx.services = services_;
        ctx.boxName = boxCombo_->currentText();
        ctx.targetExePath = exeEdit_->text();
        ctx.enforceKnownBoxes = !knownBoxes_.isEmpty();
        ctx.knownBoxes = knownBoxes_;
        ctx.requireVpn = requireVpnCheck_->isChecked();
        ctx.requiredVpnName = vpnNameCombo_->currentText();
        ctx.vpnState = vpnState_;

        const auto pathCheck = sandboxie::validateWindowsExePath(ctx.targetExePath);
        if (pathCheck.ok) {
            ctx.targetOnLocalDrive = sandboxie::isLocalDriveForPath(pathCheck.normalized);
            if (ctx.targetOnLocalDrive) {
                const QFileInfo fi(pathCheck.normalized);
                ctx.targetExistsLocally = fi.exists();
                ctx.targetIsRegularFile = fi.isFile();
                ctx.targetIsSymlink = fi.isSymLink();
                ctx.targetHasMzHeader = ctx.targetExistsLocally && ctx.targetIsRegularFile
                    && sandboxie::fileHasMzHeader(pathCheck.normalized);
            }
        }

        const sandboxie::LaunchPlan plan = sandboxie::evaluateLaunchPolicy(ctx);
        if (!plan.allowed) {
            appendJournal(sandboxie::formatJournalFailure(plan.reason));
            setStatus("refused", plan.reason);
            updateVpnStatusText();
            updateControls();
            return;
        }

        launching_ = true;
        updateControls();
        setStatus("info", QStringLiteral("Transmission de la demande au lanceur Sandboxie…"));

        proc_ = std::make_unique<QProcess>();
        proc_->setStandardInputFile(QProcess::nullDevice());
        const QString safeBox = plan.boxName;

        connect(proc_.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
            if (!launching_) return;
            if (err == QProcess::FailedToStart) {
                launching_ = false;
                if (proc_) {
                    proc_->disconnect();
                    proc_.release()->deleteLater();
                }
                const QString reason = QStringLiteral("impossible de démarrer Start.exe.");
                appendJournal(sandboxie::formatJournalFailure(reason));
                setStatus("error", QStringLiteral("Échec : ") + reason);
                updateControls();
            }
        });

        connect(proc_.get(), &QProcess::finished, this, [this, safeBox](int exitCode, QProcess::ExitStatus exitStatus) {
            if (!launching_) return;
            launching_ = false;
            if (proc_) {
                proc_->disconnect();
                proc_.release()->deleteLater();
            }
            if (exitStatus == QProcess::NormalExit && exitCode == 0) {
                const QString okMsg = sandboxie::formatJournalSuccess(safeBox);
                appendJournal(okMsg);
                setStatus("sent", QStringLiteral("Demande transmise au lanceur Sandboxie (boîte : %1).").arg(safeBox));
            } else {
                const QString reason = QStringLiteral("le lanceur Sandboxie a renvoyé un échec.");
                appendJournal(sandboxie::formatJournalFailure(reason));
                setStatus("error", QStringLiteral("Échec : ") + reason);
            }
            updateControls();
        });

        // Direct invocation of Start.exe with strictly 2 arguments: /box:<Name> and <local.exe> (no shell).
        proc_->start(plan.startExe, plan.arguments);
#endif
    }
};

inline void openSandboxieLauncher(QWidget* parent, QPlainTextEdit* journal) {
#if defined(Q_OS_WIN)
    QDialog* existing = parent
        ? parent->findChild<QDialog*>(QStringLiteral("sandboxieLauncher"), Qt::FindDirectChildrenOnly)
        : nullptr;
    if (auto* dlg = dynamic_cast<SandboxieLauncherDialog*>(existing)) {
        dlg->refreshEnvironment();
        dlg->show();
        dlg->raise();
        dlg->activateWindow();
        return;
    }
    auto* dlg = new SandboxieLauncherDialog(parent, journal);
    if (!parent) {
        dlg->setAttribute(Qt::WA_DeleteOnClose, true);
    }
    dlg->show();
    dlg->raise();
    dlg->activateWindow();
#else
    Q_UNUSED(parent);
    if (journal) {
        journal->appendPlainText(QStringLiteral("[Sandboxie] Lanceur indisponible hors Windows."));
    }
#endif
}

}  // namespace antyx
