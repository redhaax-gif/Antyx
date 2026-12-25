# Moteur Windows (Sandboxie Plus)

## Source amont (référence optionnelle)

Le sous-module optionnel `Sandboxie` fixe [Sandboxie Plus v1.19.2](https://github.com/sandboxie-plus/Sandboxie/releases/tag/v1.19.2)
au commit `1bd27018781fb2c07b26a5559484f483dd42ba73`. Le dépôt local ne contient
que la référence. La compilation normale d’Antyx ne télécharge aucun pilote.

Pour examiner le code sur une machine de développement disposant de place,
depuis la racine du dépôt :

```sh
git submodule update --init --depth 1 -- engines/windows/Sandboxie
```

Conserver les licences et mentions du projet amont. L’import complet de
l’historique dans un fork indépendant reste à faire.

## Intégration Sandboxie Plus (`gui/sandboxie_launch.hpp`)

Le dialogue non bloquant `sandboxieLauncher` (`antyx::openSandboxieLauncher`)
s’appuie sur une installation réelle de **Sandboxie Plus** déjà présente sur Windows :

- **Découverte fiable uniquement** : recherche exclusive dans le répertoire système
  `Program Files\Sandboxie-Plus` puis `Program Files\Sandboxie` (via
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir`, repli
  `GetSystemWindowsDirectoryW`). Aucune recherche dans `PATH`.
- **Contrôle obligatoire avant lancement** : vérification en lecture seule des
  services `SbieSvc` et `SbieDrv` (`SERVICE_RUNNING` via `advapi32`). Si le service,
  le pilote ou `Start.exe` sont absents/inactifs, le lancement est refusé sans aucun
  repli direct vers l’hôte.
- **Exécution sans shell** : invocation directe via `QProcess` de
  `Start.exe /box:<Nom> <chemin.exe>` (strictement 2 arguments, aucun paramètre libre).
- **Validation stricte** :
  - Nom de boîte existante : 1 à 32 caractères ASCII alphanumériques ou `_`,
    `DefaultBox` par défaut, refus de `/`, options et noms réservés (`__ask__`, `current`).
  - Exécutable cible : chemin local Windows absolu sur disque local (vérifié
    avant lecture via `GetDriveTypeW`, excluant les lecteurs réseau mappés),
    se terminant par `.exe`, fichier régulier existant avec en-tête PE (`MZ`).
    Les apostrophes et `&` dans les chemins légitimes sont autorisés (aucun shell).
    Refus des chemins relatifs, UNC, périphériques, liens symboliques, paramètres
    en texte, composants Sandboxie (`Start.exe`, `SandMan.exe`, `SbieCtrl.exe`,
    `SbieSvc.exe`) et interpréteurs de commandes/scripts (`cmd.exe`,
    `powershell.exe`, `pwsh.exe`, `powershell_ise.exe`, `wscript.exe`,
    `cscript.exe`, `mshta.exe`).
- **Journalisation prudente** : le succès journalise uniquement que la demande a été
  transmise au lanceur Sandboxie ; les refus et échecs sont explicites ; aucun chemin
  local ni secret n’est écrit dans le journal.

## Réseau : VPN système Windows et SOCKS5 de boîte

- **VPN système Windows** :
  - Accès direct aux paramètres système via `ms-settings:network-vpn`.
  - Option permettant d’exiger qu’une connexion VPN Windows (RAS) nommée soit déjà
    active avant lancement, vérifiée via `RasEnumConnectionsW` et
    `RasGetConnectStatusW` (`rasapi32`).
  - **Limite explicite** : il s’agit uniquement d’un **contrôle ponctuel avant
    lancement**, sans *kill switch* ; il ne bloque pas une coupure VPN ultérieure et
    ne couvre pas les clients VPN hors API RAS Windows.
- **Proxy SOCKS5 par boîte (via SandMan)** :
  - Antyx ouvre `SandMan.exe` (depuis `Program Files`) et guide l’utilisateur :
    clic droit sur la boîte → *Sandbox Options* → *Network Options* → *Internet Proxy*.
  - Aucune injection maison, aucun faux statut actif (indiqué explicitement comme
    non vérifié par Antyx), aucun identifiant SOCKS5 demandé ni stocké.
  - **Limites explicites** : le proxy SOCKS5 intégré à Sandboxie Plus concerne
    uniquement le trafic **TCP** (pas d’UDP) et peut nécessiter un certificat
    supporter / licence Sandboxie Plus selon la version.

## Dépendances Windows et limites de validation

- Bibliothèques Win32 requises à l’édition de liens : `advapi32` et `rasapi32`.
- Les tests unitaires `tests/test_sandboxie.cpp` vérifient la validation des noms,
  la génération d’arguments, les refus de politique et l’état réseau sans lancer
  d’application réelle ni modifier le système.
- Une validation en conditions réelles sur une machine Windows équipée de Sandboxie
  Plus installé reste nécessaire pour qualifier le comportement effectif des boîtes,
  du VPN et du proxy SOCKS5.
