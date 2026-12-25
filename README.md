<p align="center"><img src="assets/bronze.png" width="136" alt="Bouclier d’Achille, emblème d’Antyx"></p>
<h1 align="center">Antyx</h1>

**Antyx** est un projet libre, ouvert et gratuit d'isolation d'applications, distribué sous licence **GNU GPL v3.0** (voir [LICENSE](LICENSE)).

## Lancer une application graphique sous Linux

Dans **Lancer en boîte**, utilisez **Parcourir…** pour choisir un exécutable
Linux natif (ELF) de confiance, par exemple `/usr/bin/xed` sur Mint. Cliquez sur
**Démarrer**. La fenêtre apparaît sur un écran X11 redimensionnable, hors ligne par défaut.
Les raccourcis pour `xclock`, `xcalc`, `xeyes` et `xedit` restent disponibles
si ces programmes sont installés. Une seule session peut être active à la fois.

Le binaire doit se trouver sous `/usr`, `/opt` ou dans votre dossier personnel.
Hors de `/usr`, seul le fichier sélectionné est monté en lecture seule. Les
applications qui dépendent de fichiers voisins, d’un service du bureau, d’un
script de démarrage ou d’un accès Internet peuvent échouer. Les fichiers
`.desktop` et les commandes avec arguments ne sont pas pris en charge.

**La session est temporaire.** Les fichiers créés dans la boîte disparaissent
quand on l’arrête. Utilisez **Arrêter** ou fermez le lanceur. N’y confiez pas
de données sensibles. Le processus Qt et le serveur Xephyr utilisent le bureau
hôte. La boîte ne protège pas contre un hôte compromis.

### Autoriser des destinations sur Mint

1. Pour essayer dans **Lancer en boîte**, choisissez **Firefox (navigateur)** et la taille de l’écran.
   Antyx reconnaît le binaire natif `/usr/lib/firefox/firefox` de Mint, y compris
   si vous sélectionnez le raccourci `/usr/bin/firefox`. Les éditions Snap et
   Flatpak ne sont pas couvertes.
2. Choisissez le mode réseau filtré et ajoutez le nom exact, par exemple
   `example.com`. Le préfixe `www.`, les sous-domaines et les sites tiers
   nécessitent chacun une autorisation distincte. La limite est de 16 noms.
3. Démarrez puis saisissez `https://example.com/` dans la barre d’adresse.
   Le journal regroupe les décisions par domaine. Les courbes montrent les
   volumes transmis dans les tunnels sur les 30 dernières secondes.
4. Cliquez sur **Arrêter** avant de modifier la liste. Les autorisations sont
   effacées après chaque session. Un nouveau lancement se fait hors ligne par défaut.

![Firefox sur Mint avec les tentatives bloquées au démarrage](docs/firefox-filter.png)

Le filtre contrôle les destinations demandées au relais sur TCP 443. Il utilise
le DNS de l’hôte et son adresse IP publique reste visible. Aucun port entrant
n’est publié. Les réponses aux connexions permises peuvent contenir des données
sensibles ou malveillantes. Le relais ne déchiffre pas les échanges et ne peut
pas distinguer deux sites servis dans le même tunnel. Ce mode expérimental
ne fournit ni anonymat ni VPN. Avec **Parcourir…**, un autre exécutable graphique natif peut aussi utiliser
le filtre si son client HTTP respecte les variables de proxy HTTPS. Il ne dispose
d’aucun accès direct. Les quatre raccourcis X11 restent hors ligne.
Voir [le périmètre et les tests](docs/security/network.md).

Prérequis : session X11 locale, Python 3, Bubblewrap, Xephyr, xwininfo et au
moins un exécutable graphique compatible. Sous Mint, les paquets correspondants
incluent `bubblewrap`, `xserver-xephyr`, `x11-utils` et `x11-apps`.
Le lancement échoue si le confinement ou l’écran ne peut pas être créé.
Aucun programme n’est relancé directement sur l’hôte.

L’arborescence principale n’affiche plus aucune simulation ni fausse donnée :
elle reflète les applications Linux compatibles réellement installées et l’état
de session observé en direct (ou l’état des services Sandboxie sous Windows).

![Interface Antyx sous Linux Mint](docs/interface.png)

## Windows (Sandboxie)

- **Lancer en boîte** ouvre le lanceur Sandboxie Windows (dialogue non bloquant)
  permettant de lancer un exécutable `.exe` dans une boîte Sandboxie existante,
  de consulter les réglages VPN RAS Windows et d’ouvrir Sandboxie-Plus pour la
  configuration proxy.
- **Outils → Diagnostic Sandboxie** interroge le service (`SbieSvc`) et le pilote
  (`SbieDrv`) locaux en lecture seule. Antyx ne prétend pas contrôler directement
  les processus Sandboxie. Voir [engines/windows/README.md](engines/windows/README.md).

### Compiler l’interface

Utilisez CMake 3.16+, un compilateur C++17 et Qt 6.2+ Widgets. Sur Windows,
exécutez ces commandes dans un terminal de développement configuré pour Qt et MSVC.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Démarrez `./build/antyx` sous Linux ou `build\Release\antyx.exe` avec Visual Studio.
Sous Linux, les tests internes de régression utilisent Bubblewrap et les utilitaires GNU Coreutils.
Pour compiler également le contrôle réseau en Rust 1.74+, ajoutez
`-DANTYX_NETWORK_TEST=ON` à la commande de configuration CMake.

### Vérifier l’isolation de la machine

Sous Linux, ouvrez **Outils → Tester l’isolation Linux**. Le résultat apparaît
dans le Journal. La commande exécute une sonde fixe avec Python 3 et Bubblewrap.
Elle crée brièvement des fichiers témoins dans votre dossier personnel et dans
`/tmp`, et deux récepteurs locaux sur `127.0.0.1`. Elle ne contacte aucun serveur
externe. Les scripts sont intégrés à l’exécutable Qt.

Un succès concerne les sept contrôles de cette sonde. Il ne valide pas les
communications d’une application tierce quelconque. La commande est désactivée
sous Windows. Les deux sondes restent utilisables depuis le terminal.

Pour tester le parcours complet sur Linux après compilation :

```sh
ANTYX_TEST_LINUX=1 ctest --test-dir build -R '^window$' --output-on-failure
```

## Diagnostic en ligne de commande

- `src/antyx_diag.cpp` : CLI de diagnostic C++17 portable (`g++` sur Linux Mint, `MSVC` sur Windows) qui identifie la plateforme, signale l'indisponibilité des protections d'isolation et applique le refus strict sans jamais lancer de processus cible.
- `tests/test_strict_refusal.cpp` : test automatisé portable vérifiant le code de sortie `69`, les messages de diagnostic/refus et l'absence de lancement d'une cible.
- `.github/workflows/ci.yml` : tests de compilation, d’interface et d’isolation sur les plateformes prises en charge.

## Compiler et tester le diagnostic

### Linux (Linux Mint / Ubuntu avec `g++`)

```bash
mkdir -p build
g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 src/antyx_diag.cpp -o build/antyx-diag
g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 tests/test_strict_refusal.cpp -o build/test_strict_refusal
./build/test_strict_refusal ./build/antyx-diag
```

### Windows (MSVC `cl` dans un Developer Command Prompt)

```bat
mkdir build
cl /std:c++17 /W4 /WX /EHsc /O2 /Fe:build\antyx-diag.exe src\antyx_diag.cpp
cl /std:c++17 /W4 /WX /EHsc /O2 /Fe:build\test_strict_refusal.exe tests\test_strict_refusal.cpp
build\test_strict_refusal.exe build\antyx-diag.exe
```

## Utilisation du CLI diagnostic

```bash
./build/antyx-diag              # Affiche la plateforme, les protections indisponibles et quitte avec le code 69
./build/antyx-diag --run cible  # Refus strict : n'exécute rien, affiche le motif et quitte avec le code 69
./build/antyx-diag --help       # Aide et table des codes de sortie (code 0)
./build/antyx-diag --version    # Version du CLI diagnostic (code 0)
```

### Codes de sortie

- `0` : aide (`--help`) ou version (`--version`).
- `64` : erreur d'utilisation (argument inconnu ou manquant).
- `69` : protections d'isolation indisponibles — refus strict, aucun lancement effectué.

## Organisation Git et CI

- Pour les lots suivants : branches courtes et validation avant fusion.
- Priorité à la CI distante (Linux puis Windows, séquentielle, sans gros artefacts) et économie d'espace disque local (nettoyage des fichiers temporaires après vérification). Voir [PLANS.md](PLANS.md).

## Licence

GNU General Public License v3.0 — voir le texte complet dans [LICENSE](LICENSE).
## Test expérimental d’isolation Linux

Sur un système équipé de Python 3, de Bubblewrap et autorisant les espaces
de noms utilisateur non privilégiés, lancer depuis la racine du dépôt :

```sh
timeout 60s /usr/bin/python3 -I -B tests/test_isolation.py
```

Le test crée deux fichiers temporaires dans le dossier personnel et dans
`/tmp`, une variable d’environnement, une entrée standard et un descripteur
hérité. Il ouvre aussi deux services témoins sur `127.0.0.1` (TCP et UDP).
Après vérification sur l’hôte, il contrôle ces sept canaux avec une sonde
fixe dans Bubblewrap. Un envoi UDP accepté dans le réseau privé ne prouve
pas sa livraison à l’hôte. Le test surveille aussi le récepteur côté hôte.

Cette expérience est séparée du diagnostic C++. Elle ne permet pas de lancer
une application réelle. Voir le [périmètre des tests](SECURITY.md).

### Compatibilité Ubuntu

La CI teste Ubuntu 22.04 et 24.04. Sur le runner 24.04, elle charge le profil
AppArmor `bwrap-userns-restrict` du paquet Ubuntu `apparmor-profiles` pour la
durée de vie de la machine éphémère. Le test ne modifie aucun paramètre global
du noyau. Si Bubblewrap ne peut pas établir le réseau privé, la sonde refuse
de poursuivre (code 69). La présence du profil sur une machine donnée reste à vérifier.

### Essai graphique hors écran

Prérequis supplémentaires pour les machines de test Ubuntu : `xvfb`, `x11-apps`,
`x11-utils` et `x11-xkb-utils`. Exécuter depuis la racine du dépôt :

```sh
timeout 60s /usr/bin/python3 -I -B tests/test_gui.py
```

Le test utilise une horloge fixe sur un affichage virtuel privé. Aucune fenêtre
ne doit apparaître sur le bureau de l’utilisateur. Le test vérifie l’état
de la fenêtre, la séparation du réseau et des témoins locaux, puis l’arrêt
des processus. Un serveur X absent doit provoquer un refus explicite.
