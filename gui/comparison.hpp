#pragma once
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>
#include <optional>

namespace antyx {
struct ComparisonRow {
    QString name, before, after, change, detail;
    enum State { Risk, Review, Info, Improved, Stable } state;
};

struct Comparison {
    QList<ComparisonRow> rows;
    int before = 0, after = 0, blocked = 0, exposed = 0, unavailable = 0;
    static std::optional<Comparison> parse(const QByteArray& raw) {
        const auto root = QJsonDocument::fromJson(raw).object();
        const auto host = root.value("host").toObject(), box = root.value("box").toObject();
        const auto initial = root.value("before").toString(), finalBits = root.value("after").toString();
        const auto checks = root.value("checks").toArray();
        if (root.size() != 7 || host.size() != 5 || box.size() != 5 ||
            initial.size() != 10 || finalBits.size() != 10 || checks.size() != 10) return {};
        Comparison result;
        struct Access { QString id, name, detail; };
        const Access resources[] = {
            {"files", "Fichier témoin", "Un fichier vide créé dans le dossier temporaire du PC sert de témoin. Aucun fichier personnel n’est ouvert."},
            {"machine", "Identifiant machine", "La sonde tente d’ouvrir /etc/machine-id sans en lire le contenu. Cette vérification ne couvre pas les autres identifiants."},
            {"resolver", "Configuration DNS", "La sonde tente d’ouvrir /etc/resolv.conf sans le lire. Ce test local ne détermine pas quel résolveur un site voit."},
            {"environment", "Variable du PC", "Une variable de test est passée au lanceur. La sonde vérifie si elle traverse la frontière de la boîte."},
            {"loopback", "Service local du PC", "Un service temporaire écoute sur la boucle locale du PC. La même sonde tente de le joindre depuis la boîte, sans accès Internet."}
        };
        for (const auto& a : resources) {
            if (!host.value(a.id).isBool() || !box.value(a.id).isBool()) return {};
            const bool found = host.value(a.id).toBool(), visible = box.value(a.id).toBool();
            if (!found && a.id != "machine" && a.id != "resolver") return {};
            result.blocked += found && !visible;
            result.exposed += visible;
            result.unavailable += !visible && !found;
            result.rows.append(ComparisonRow{a.name, found ? "Accessible" : "Inaccessible",
                visible ? "Accessible" : "Inaccessible", visible ? "À vérifier" : found ? "Bloqué" : "Sans témoin",
                "PC → boîte   ·   " + a.detail, visible ? ComparisonRow::Risk : found ? ComparisonRow::Improved : ComparisonRow::Review});
        }
        struct Signal { QString key, label, off, on, detail; };
        const Signal signalsList[] = {
            {"WebRTC désactivé","WebRTC","API présente","Désactivé","Une page peut tenter des connexions en temps réel si l’API est présente. Aucune adresse IP n’est recherchée."},
            {"Géolocalisation bloquée","Position précise","Non confirmé","Bloquée","L’API est absente ou la permission est refusée quand ce contrôle réussit. Aucune position n’est demandée."},
            {"WebGL désactivé","WebGL","Non confirmé","Indisponible","La page tente de créer un contexte graphique. Un contexte accessible peut renseigner sur le GPU. Un pilote absent peut aussi le rendre indisponible."},
            {"WebGPU indisponible","WebGPU","Non confirmé","Indisponible","Le test cherche un adaptateur graphique accessible. Une absence peut provenir du navigateur ou de l’environnement de test."},
            {"Caméra et micro bloqués","Caméra et micro","API présente","API absente","La page vérifie la présence de getUserMedia. Elle ne demande aucune permission et ne capture aucun son ni aucune image."},
            {"Signal Global Privacy Control (GPC)","Refus du pistage","Non signalé","Signalé","Le signal GPC exprime un refus de partage. Il ne garantit pas que le site le respecte."},
            {"Fuseau horaire neutre (UTC)","Fuseau horaire","Décalage visible","UTC","Un décalage de test de deux heures est appliqué aux deux profils. La page vérifie si Firefox déclare UTC. Votre fuseau personnel n’est pas lu."},
            {"API Batterie masquée","Batterie","API présente","API absente","La présence de getBattery permet potentiellement de consulter des informations sur la batterie. Son niveau n’est pas lu."},
            {"Notifications bloquées","Notifications","Non confirmé","Bloquées","La page vérifie si la permission est refusée ou la fonction absente. Elle n’envoie aucune notification."},
            {"API sendBeacon absente","Balises sendBeacon","API présente","API absente","Une page peut appeler sendBeacon pour envoyer une balise. Firefox peut ignorer cet appel même quand il renvoie vrai. Ce contrôle vérifie la présence de l’API sans envoyer de balise."}
        };
        const auto firstSignal = result.rows.size();
        for (int i = 0; i < 10; ++i) {
            const auto& d = signalsList[i];
            const auto check = checks.at(i).toObject();
            const bool a = initial[i] == '1', b = finalBits[i] == '1';
            if ((!a && initial[i] != '0') || (!b && finalBits[i] != '0') ||
                check.value("name").toString() != d.key || !check.value("passed").isBool()
                || check.value("passed").toBool() != b || !check.value("advice").isString()) return {};
            result.before += a;
            result.after += b;
            result.rows.append(ComparisonRow{d.label, a ? d.on : d.off, b ? d.on : d.off,
                a && !b ? "Régression" : !b ? "À vérifier" : a ? "Identique" : "Amélioré",
                "Firefox   ·   " + d.detail,
                a && !b ? ComparisonRow::Risk : !b ? ComparisonRow::Review : a ? ComparisonRow::Stable : ComparisonRow::Improved});
        }
        const auto left = root.value("standard").toArray(), right = root.value("protected").toArray();
        if (left.size() != 6 || right.size() != 6) return {};
        for (const auto& values : {left,right}) {
            for (int i = 0; i < 3; ++i) {
                const int v = values[i].toInt();
                if (v < 1 || v > (i == 0 ? 4096 : 65535)) return {};
            }
        }
        for (int i = 3; i <= 5; ++i) {
            for (const auto& values : {left,right}) {
                const int v = values[i].toInt(-1);
                if (v < 0 || v > (i == 5 ? 2 : 1)) return {};
            }
        }
        if ((left[5].toInt() == 1) != (initial[2] == '1') ||
            (right[5].toInt() == 1) != (finalBits[2] == '1')) return {};
        if (left[5].toInt() == 2) result.rows[firstSignal + 2].before = "Accessible";
        if (right[5].toInt() == 2) result.rows[firstSignal + 2].after = "Accessible";
        auto metric = [&](const QString& name, const QString& a, const QString& b, const QString& desc) {
            result.rows.append(ComparisonRow{name, a, b, a == b ? "Identique" : "Modifié",
                "Firefox   ·   " + desc, ComparisonRow::Info});
        };
        metric("Cœurs déclarés",QString::number(left[0].toInt()),QString::number(right[0].toInt()),
               "Nombre de processeurs logiques déclaré à la page par hardwareConcurrency. La valeur peut différer du matériel réel.");
        auto size = [](const QJsonArray& v){ return QString("%1 × %2").arg(v.at(1).toInt()).arg(v.at(2).toInt()); };
        metric("Écran déclaré",size(left),size(right),
               "Dimensions en pixels CSS rapportées à la page sur l’écran privé de test. Elles ne décrivent pas forcément votre écran physique.");
        const QString canvasBefore = left[3].toInt() ? "Pixel conforme" : "Non confirmé";
        const QString canvasAfter = right[3].toInt() ? "Pixel conforme" : "Non confirmé";
        auto readable = [](const QJsonArray& v, int i) {
            return v.at(i).toInt() ? QStringLiteral("Lisible") : QStringLiteral("Non confirmé");
        };
        metric("Pixels Canvas",canvasBefore,canvasAfter,
               "La page dessine un carré et vérifie la couleur d’un pixel. Une couleur différente ou une lecture refusée donne « Non confirmé ». Aucun pixel n’est conservé.");
        metric("Mesures du texte",readable(left,4),readable(right,4),
               "La page vérifie si elle peut mesurer la taille d’un mot. Une page peut exploiter ces dimensions pour comparer des rendus de polices. Aucune largeur n’est conservée.");
        return result;
    }
};
}
