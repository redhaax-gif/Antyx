# Centre d’audit Antyx (`tools/audit.py`)

## Principe et contrat

Le moteur `tools/audit.py` exécute un audit local **entièrement hors ligne** des
protections Linux d’Antyx sans modifier l’hôte ni émettre de trafic Internet réel.
Il s’exécute en mode Python isolé dans un répertoire temporaire contenant les
scripts frères (`launcher.py`, `gateway.py`, `bridge.py`, `privacy_check.py`,
`online_check.py`) :

```sh
/usr/bin/python3 -I -B audit.py quick|full|deep
```

En cas de succès, il écrit un unique document JSON sur `stdout` (`version: "1.0"`,
`mode`, `score`, `coverage`, `confidence`, `verdict`, `critical`, `checks`).
Aucun secret, chemin utilisateur sensible ni valeur d’empreinte brute n’est publié.
En cas d’interruption (`SIGTERM`/`SIGINT`) ou d’erreur fatale, il arrête tous ses
processus enfants sans orphelin et quitte avec un code non nul (`64`/`69`) sans
produire de faux score.

## Catégories pondérées (total = 100)

| Catégorie | Identifiant | Poids |
|---|---|---|
| Isolation système | `isolation_systeme` | 20 |
| Réseau | `reseau` | 20 |
| Navigateur | `navigateur` | 15 |
| Données personnelles | `donnees_personnelles` | 15 |
| Matériel | `materiel` | 10 |
| Persistance | `persistance` | 10 |
| Incidents | `incidents` | 5 |
| Transparence | `transparence` | 5 |

## Règles de notation honnête

- **Échec critique (`critical: true`, `status: "fail"`)** → `score: null`, `critical: true`, verdict d’échec critique.
- **Contrôle critique indéterminé (`critical: true`, `status: "unknown"`)** → `score: null`, `critical: false`, verdict non concluant.
- **Verdict strict** : tout échec (même non critique) ou tout contrôle `unknown` empêche le verdict *conforme* ; pour `sendBeacon`, l’observation indique explicitement *« API disponible, aucun envoi démontré »*.
- **Couverture (`coverage`)** : proportion réelle des contrôles évalués (`pass` ou `fail`) parmi les contrôles applicables (hors `na`).
- **Sonde défaillante / absence d’événement** : toujours classée `unknown` (y compris la transparence si aucun événement passerelle n’a été observé), jamais `pass`.
- **Contrôles non applicables** (mode `quick` ou Firefox/`DISPLAY` absent en CI) : classés explicitement `na`.
- **Confiance (`confidence`)** : `faible` si `score` nul ou `coverage < 50`, `élevée` uniquement si `coverage >= 85` en mode `full`/`deep`, sans `unknown` et avec Firefox évalué (un Firefox absent en `full`/`deep` plafonne la confiance à `moyenne`).
- **Socket d’affichage privée** : réutilise exclusivement une socket locale `tmp_dir/X99` sans créer d’entrée dans `/tmp/.X11-unix`.

## Modes progressifs

- **`quick`** : contrôles fondamentaux rapides (namespaces/capacités/userns imbriqué, `/usr` lecture seule et D-Bus absent, réseau hors ligne avec témoins TCP/UDP hôtes, refus pré-DNS sur `gateway.py`, témoins `$HOME`/env/fd, `/dev` minimal, persistance entre 2 boîtes, hygiène des événements).
- **`full`** : inclut `quick` + contrôle réel Firefox hors ligne via `privacy_check.py` (si Firefox natif et `DISPLAY` présents), routage SOCKS5 local éphémère (`ATYP` domaine, refus auth), panne passerelle (`bridge.relay` fail-closed sans repli direct), perte SOCKS5 (`exit 69`), isolation d’une socket d’affichage tiers, et défauts fail-closed des modules.
- **`deep`** : inclut `full` + répétitions sur 3 boîtes jetables consécutives et arrêt `SIGTERM` de `gateway.py` sous connexions ouvertes.

## Reproduire les tests

```sh
PATH="$PWD/build/qt/usr/bin:$PATH" xvfb-run -a /usr/bin/python3 -I -B -W error tests/test_audit.py -v
```

Aucun trafic Internet réel n’est effectué ; les témoins créés dans `$HOME` et `/tmp`
sont supprimés automatiquement à la fin de l’exécution.

## Lire le résultat

![Audit approfondi sur Linux Mint](../audit-center.png)

En mode rapide, 8 contrôles sur 18 sont exécutés. Une couverture de 100 % dans ce mode signifie que ces 8 contrôles ont tous donné une réponse. Le score est la moyenne des taux de réussite par catégorie, pondérée sur les catégories évaluées. La confiance indique la complétude des mesures selon les règles ci-dessus. Elle ne représente aucune probabilité d’anonymat.

Les contrôles utilisent des sessions de test. Ils ne certifient ni le comportement d’une application choisie par l’utilisateur, ni son proxy personnel. Les [mesures externes](../GUIDE.md#comparer-avec-un-site-externe) restent distinctes et facultatives.

## Comparer deux sessions

Antyx compare les états par identifiant de contrôle en mémoire. Pour effectuer une comparaison ultérieure, il peut écrire un fichier de référence chiffré sur demande. Le fichier contient les identifiants et les états, sans les observations détaillées. La bibliothèque Python cryptography fournit Scrypt et Fernet. La phrase secrète passe par un tube anonyme. Le fichier peut révéler sa date de création et sa taille. Les rapports exportés en JSON, HTML ou PDF sont en clair.

## Interpréter le rapport

Les rapports HTML et PDF présentent les échecs en premier. Chaque fiche donne le résultat observé, le résultat attendu, la méthode, les limites et un conseil. Le PDF groupe les contrôles par quatre. Une annulation ou un résultat invalide interrompt la mesure et retire la note affichée.

Les comparaisons distinguent un changement d’état d’un contrôle absent du mode choisi. Une référence chiffrée chargée depuis le disque contient les états, sans le mode de l’audit d’origine. Un contrôle absent de la nouvelle mesure ne vaut aucune amélioration.

## Vérifier le comportement de sendBeacon sur Mint

Le contrôle JavaScript compte l’absence de l’API. Un test complémentaire vérifie les envois sans modifier cette note. Il nécessite le Firefox natif de Mint et Bubblewrap. Il se lance depuis la racine du dépôt.

```sh
/usr/bin/python3 -I -B -W error tests/test_beacon.py -v
```

Deux profils temporaires séparés tournent sans affichage dans des espaces réseau qui ne possèdent que la boucle locale. Le premier sert de témoin positif avec les balises activées. Le second reprend les préférences Antyx sans modification. Une requête ordinaire doit atteindre le serveur local et une autre doit être refusée par la passerelle dans les deux cas. Aucun tunnel ne doit s’ouvrir.

Le test exige que la balise locale soit reçue avec le témoin et que la balise adressée au domaine interdit soit vue puis bloquée par la passerelle. Avec le profil Antyx, aucun de ces deux canaux ne doit voir de balise pendant la fenêtre d’observation de cinq secondes après les signaux de contrôle. Le [code de Firefox](https://github.com/mozilla-firefox/firefox/blob/main/dom/base/Navigator.cpp) explique pourquoi un appel peut renvoyer `true` même si la préférence `beacon.enabled` coupe l’envoi.

La mesure concerne cette version de Firefox, ces préférences et ces deux destinations de test. Une application peut transmettre des données par d’autres moyens sur une connexion autorisée.
