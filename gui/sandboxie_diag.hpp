#pragma once

#include <QString>

#if defined(Q_OS_WIN)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace antyx {

#if defined(Q_OS_WIN)
inline QString queryWinServiceState(SC_HANDLE scm, const wchar_t* serviceName) {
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
        return QStringLiteral("actif");
    }
    if (ssp.dwCurrentState == SERVICE_STOPPED) {
        return QStringLiteral("arrêté");
    }
    return QStringLiteral("en transition");
}
#endif

inline QString querySandboxieReadOnlyStatus() {
#if defined(Q_OS_WIN)
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return QStringLiteral("[Sandboxie] État indisponible (lecture seule, aucune protection Antyx active).");
    }
    const QString svcState = queryWinServiceState(scm, L"SbieSvc");
    const QString drvState = queryWinServiceState(scm, L"SbieDrv");
    CloseServiceHandle(scm);
    return QStringLiteral("[Sandboxie] SbieSvc : %1, SbieDrv : %2 (lecture seule, aucune protection Antyx active).")
        .arg(svcState, drvState);
#else
    return QStringLiteral("[Sandboxie] Indisponible hors Windows (lecture seule).");
#endif
}

}  // namespace antyx
