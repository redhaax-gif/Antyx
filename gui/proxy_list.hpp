#pragma once

#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include "local_file.hpp"

namespace antyx {

constexpr int kMaxProxyRelays = 64;
constexpr qint64 kMaxProxyFileBytes = 8 * 1024;

inline bool isAllowedSocks5Ipv4(quint32 ip) {
    // 127.0.0.0/8 (loopback) autorisé pour les tests et tunnels locaux.
    if ((ip & 0xff000000u) == 0x7f000000u) return true;
    // Mêmes réseaux non publics refusés que tools/gateway.py (NON_PUBLIC_IPV4_NETS).
    if ((ip & 0xff000000u) == 0x00000000u) return false;  // 0.0.0.0/8
    if ((ip & 0xff000000u) == 0x0a000000u) return false;  // 10.0.0.0/8
    if ((ip & 0xffc00000u) == 0x64400000u) return false;  // 100.64.0.0/10
    if ((ip & 0xffff0000u) == 0xa9fe0000u) return false;  // 169.254.0.0/16
    if ((ip & 0xfff00000u) == 0xac100000u) return false;  // 172.16.0.0/12
    if ((ip & 0xffffff00u) == 0xc0000000u) return false;  // 192.0.0.0/24
    if ((ip & 0xffffff00u) == 0xc0000200u) return false;  // 192.0.2.0/24
    if ((ip & 0xffffff00u) == 0xc0586300u) return false;  // 192.88.99.0/24
    if ((ip & 0xffff0000u) == 0xc0a80000u) return false;  // 192.168.0.0/16
    if ((ip & 0xfffe0000u) == 0xc6120000u) return false;  // 198.18.0.0/15
    if ((ip & 0xffffff00u) == 0xc6336400u) return false;  // 198.51.100.0/24
    if ((ip & 0xffffff00u) == 0xcb007100u) return false;  // 203.0.113.0/24
    if ((ip & 0xf0000000u) == 0xe0000000u) return false;  // 224.0.0.0/4 (multicast)
    if ((ip & 0xf0000000u) == 0xf0000000u) return false;  // 240.0.0.0/4 + 255.255.255.255/32
    return true;
}

inline bool parseSingleSocks5Endpoint(const QString& raw, QString& canonicalOut) {
    canonicalOut.clear();
    if (raw.isEmpty() || raw.size() > 21) return false;
    int colons = 0;
    for (const QChar ch : raw) {
        const ushort u = ch.unicode();
        if (u > 0x7f) return false;
        if (ch == QLatin1Char(':')) {
            ++colons;
            continue;
        }
        if ((u >= '0' && u <= '9') || ch == QLatin1Char('.')) continue;
        // Refuse espaces, virgules, identifiants (@), schémas (/), crochets, etc.
        return false;
    }
    if (colons != 1) return false;

    const int sep = raw.indexOf(QLatin1Char(':'));
    const QString hostRaw = raw.left(sep);
    const QString portRaw = raw.mid(sep + 1);
    if (hostRaw.isEmpty() || portRaw.isEmpty() || portRaw.startsWith(QLatin1Char('0'))) return false;

    bool okPort = false;
    const int port = portRaw.toInt(&okPort, 10);
    if (!okPort || port < 1 || port > 65535) return false;

    const QStringList octets = hostRaw.split(QLatin1Char('.'));
    if (octets.size() != 4) return false;
    quint32 ip = 0;
    for (const QString& oct : octets) {
        if (oct.isEmpty() || oct.size() > 3) return false;
        if (oct.size() > 1 && oct.startsWith(QLatin1Char('0'))) return false;
        bool okOct = false;
        const int val = oct.toInt(&okOct, 10);
        if (!okOct || val < 0 || val > 255) return false;
        ip = (ip << 8) | static_cast<quint32>(val);
    }
    if (!isAllowedSocks5Ipv4(ip)) return false;

    canonicalOut = QStringLiteral("%1:%2").arg(hostRaw).arg(port);
    return true;
}

inline bool loadProxyListFile(const QString& filePath, QStringList& outEndpoints, QString& errorOut) {
    outEndpoints.clear();
    errorOut.clear();
    if (filePath.isEmpty()) {
        errorOut = QStringLiteral("Aucun fichier sélectionné.");
        return false;
    }

    QByteArray raw;
    if (!readRegularLimited(filePath, kMaxProxyFileBytes, raw) || raw.contains('\0')) {
        errorOut = QStringLiteral("Fichier refusé. Sélectionnez un fichier texte local de 8 Kio au maximum.");
        return false;
    }

    const QString text = QString::fromUtf8(raw);
    const QStringList lines = text.split(QLatin1Char('\n'));
    QSet<QString> seen;
    QStringList parsed;

    int lineNumber = 0;
    for (QString line : lines) {
        ++lineNumber;
        if (line.endsWith(QLatin1Char('\r'))) line.chop(1);
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        QString canon;
        if (!parseSingleSocks5Endpoint(line, canon)) {
            errorOut = QStringLiteral("Ligne %1 refusée. Utilisez une IPv4 publique ou de boucle locale et un port, sans identifiants.").arg(lineNumber);
            return false;
        }
        if (seen.contains(canon)) {
            errorOut = QStringLiteral("Doublon à la ligne %1.").arg(lineNumber);
            return false;
        }
        if (parsed.size() >= kMaxProxyRelays) {
            errorOut = QStringLiteral("Liste rejetée : maximum 64 relais autorisés.");
            return false;
        }
        seen.insert(canon);
        parsed.append(canon);
    }

    if (parsed.isEmpty()) {
        errorOut = QStringLiteral("Liste rejetée : aucun relais valide trouvé.");
        return false;
    }

    outEndpoints = parsed;
    return true;
}

}  // namespace antyx
