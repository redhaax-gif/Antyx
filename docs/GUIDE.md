# Guide Antyx

Les commandes se lancent depuis la racine du dépôt. [Retour à l’accueil](../README.md)

## Lancer une application graphique sous Linux

Dans la page **Lancer** intégrée à l’interface principale, choisissez **Firefox
(navigateur)** s’il est installé ou utilisez **Parcourir…** pour sélectionner un
exécutable Linux natif (ELF) de confiance, par exemple `/usr/bin/xed` sur Mint.
Aucun utilitaire X11 de démonstration (`xclock`, `xcalc`, `xeyes`, `xedit`) n’est
affiché dans l’interface. Cliquez sur **Démarrer**. La fenêtre apparaît sur un
écran privé Xephyr dimensionné automatiquement et redimensionnable (sans choix
de taille manuel), hors ligne par défaut. Une seule session peut être active à
la fois.

Le binaire doit se trouver sous `/usr`, `/opt` ou dans votre dossier personnel.
Hors de `/usr`, seul le fichier sélectionné est monté en lecture seule. Les
applications qui dépendent de fichiers voisins, d’un service du bureau, d’un
script de démarrage ou d’un accès Internet peuvent échouer. Les fichiers
`.desktop` et les commandes avec arguments ne sont pas pris en charge.

**La session est temporaire.** Le profil Firefox créé pour la boîte est jetable
et durci (proxy local forcé en mode filtré, pas de bascule directe, préchargement DNS, DoH/TRR,
portail captif et télémétrie désactivés). Les fichiers créés dans la boîte
disparaissent quand on l’arrête. Utilisez **Arrêter** ou fermez l’application.
N’y confiez pas de données sensibles. Le processus Qt et le serveur Xephyr
utilisent le bureau hôte. La boîte ne protège pas contre un hôte compromis.

### Réseau direct sous Linux

Choisissez une application, puis **Réseau direct**. Cliquez sur **Démarrer** et confirmez **Autoriser cette session**. Antyx garde le profil temporaire, l’écran privé et le confinement du système de fichiers. À la fin de la session, le profil revient à **Hors ligne**.

L’application partage les interfaces réseau du PC. Elle peut joindre Internet, le réseau local et les services de la machine, ouvrir des ports et recevoir des connexions selon les règles de Mint et du routeur. Antyx ne modifie ni le pare-feu, ni le NAT, ni les redirections de ports. Ce profil ne fournit aucun proxy, coupe-circuit ou journal des flux Antyx. Réservez-le aux applications de confiance.

Pour utiliser Dektès sans liste de domaines, choisissez **Firefox**, **Réseau direct**, puis **Analyser avec Dektès**. Lisez la demande de confirmation avant d’accepter. Les deux profils utilisent les routes et DNS du PC. Les préférences du Firefox durci restent actives, notamment la désactivation de WebRTC.

Le profil nécessite Landlock ABI 6 ou supérieur, sous Linux 64 bits x86-64, ARM64 ou RISC-V 64. Si la restriction des sockets Unix abstraits ne peut pas être appliquée, le lancement direct échoue. Le lancement ordinaire reste hors ligne par défaut.

### Autoriser des destinations sur Mint (et sortie SOCKS5 optionnelle)

1. Dans la page **Lancer**, choisissez **Firefox (navigateur)** ou un exécutable
   ELF via **Parcourir…**. Antyx reconnaît le binaire natif
   `/usr/lib/firefox/firefox` de Mint, y compris via `/usr/bin/firefox`.
   L’écran privé Xephyr s’adapte automatiquement. Les éditions Snap et Flatpak
   ne sont pas couvertes.
2. Choisissez **Personnalisé** ou **Strict** et ajoutez le nom exact, par exemple
   `example.com`. Le préfixe `www.`, les sous-domaines et les sites tiers
   nécessitent chacun une autorisation distincte. La limite est de 16 noms.
3. En mode strict, indiquez obligatoirement une sortie **SOCKS5 sans authentification** au format
   `IPv4:port` (adresse IPv4 numérique **loopback ou publique** uniquement).
   En mode personnalisé, cette sortie est facultative. Avec SOCKS5, la résolution DNS est effectuée uniquement par le proxy SOCKS5 (aucun
   DNS local, aucun repli direct). Un précontrôle valide le proxy avant le
   démarrage et une sonde périodique (~2 s) surveille sa disponibilité en session.
4. Démarrez puis saisissez `https://example.com/` dans la barre d’adresse.
   Le journal et les courbes n’apparaissent qu’en session filtrée active : ils
   regroupent les décisions par domaine et les volumes transmis sur 30 secondes.
5. Cliquez sur **Arrêter** avant de modifier les règles. Les autorisations sont
   effacées après chaque session. Un nouveau lancement se fait hors ligne par défaut.

### Importer des relais de secours

Dans **Lancer**, choisissez **Strict**, puis **Importer une liste…**. Le champ manuel accepte un seul relais. Pour plusieurs relais, créez un fichier texte UTF-8 de 8 Kio maximum. Exemple avec deux services locaux fictifs à remplacer par vos propres relais de confiance :

```text
# Principal
127.0.0.1:1080
# Secours
127.0.0.1:1081
```

- Fournissez 1 à 64 adresses IPv4 publiques ou de boucle locale, sans identifiant. Les lignes vides et les commentaires commençant par `#` sont ignorés. Toute erreur ou répétition rejette le fichier entier.
- Ajoutez les domaines autorisés puis démarrez. Antyx sélectionne le premier relais qui accepte la négociation SOCKS5 sans authentification. Cela ne garantit pas que la destination soit joignable.
- À la détection d’une panne, les ouvertures sont bloquées et les tunnels existants sont fermés. Antyx teste les relais suivants dans l’ordre et revient en tête de liste si nécessaire. L’application doit rouvrir ses connexions. Ne renvoyez pas une opération sensible sans en vérifier le résultat.
- Si aucun autre relais ne répond, la session s’arrête. Le refus explicite d’une destination par un relais est respecté. Il ne déclenche aucun nouvel essai. Un changement de relais peut modifier votre IP publique.
- **Effacer** revient à la saisie manuelle. L’import est temporaire. Le fichier d’origine reste sur votre disque. Dans la comparaison Dektès, seule la seconde session utilise cette liste.
- **Premier relais uniquement** apparaît avec plusieurs relais. Si cette option est cochée, seul le premier relais est transmis au lanceur et au test externe. Même au démarrage, une panne interrompt la tentative sans essayer les autres.
- **Masquer les domaines** remplace les noms dans le tableau de bord de la session. Les compteurs restent visibles. Cette option ne modifie ni le réseau ni le traitement temporaire des noms en mémoire.

![Firefox sur Mint avec les tentatives bloquées au démarrage](firefox-filter.png)

Le filtre contrôle les destinations demandées au relais sur TCP 443. Sans SOCKS5,
il utilise le DNS de l’hôte et son adresse IP publique reste visible. Avec SOCKS5,
un proxy fiable est requis et la détection d’une coupure n’est pas instantanée
(sonde périodique ~2 s). Aucun port entrant n’est publié, **aucun VPN natif**
n’est fourni et le relais ne déchiffre pas les échanges. Les réponses aux
connexions permises peuvent contenir des données sensibles ou malveillantes.
Avec **Parcourir…**, un autre exécutable graphique natif peut aussi utiliser le
filtre si son client HTTP respecte les variables de proxy HTTPS ; il ne dispose
d’aucun accès direct. Voir [le périmètre et les tests](security/network.md)
ainsi que le [bilan d’observation BrowserLeaks](security/browserleaks.md).

Prérequis : session X11 locale, Python 3, Bubblewrap, Xephyr et xwininfo.
Sous Mint, les paquets correspondants incluent `bubblewrap`, `xserver-xephyr`
et `x11-utils`. Les tests en ligne requièrent en outre
`python3-tk` et `libxtst6`. Le lancement échoue si le confinement ou l’écran ne
peut pas être créé. Aucun programme n’est relancé directement sur l’hôte.

L’interface n’affiche aucune simulation ni fausse donnée : elle reflète
uniquement Firefox (s’il est installé), l’exécutable choisi via **Parcourir…**
et l’état réel de session observé en direct (ou l’état Sandboxie sous Windows).

![Interface Antyx sous Linux Mint](interface.png)

## Windows (Sandboxie)

- **Lancer en boîte** ouvre le lanceur Sandboxie Windows (dialogue non bloquant)
  permettant de lancer un exécutable `.exe` dans une boîte Sandboxie existante,
  de consulter les réglages VPN RAS Windows et d’ouvrir Sandboxie-Plus pour la
  configuration proxy.
- **Outils → Diagnostic Sandboxie** interroge le service (`SbieSvc`) et le pilote
  (`SbieDrv`) locaux en lecture seule. Antyx ne prétend pas contrôler directement
  les processus Sandboxie. Voir [engines/windows/README.md](../engines/windows/README.md).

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

### Vérifier l’isolation et la confidentialité

Sous Linux, choisissez les règles réseau puis cliquez sur **Analyser avec Dektès** dans le bandeau ou dans **Outils**. Fermez la session en cours si le bouton est grisé. Le diagnostic lance Firefox natif sans changer le programme sélectionné ni perdre la liste de relais au démarrage.

Dektès est inclus dans Antyx. Il faut Node.js 22 dans `/usr/bin/node`, Firefox natif, Python 3 et Bubblewrap. OpenSSL et `certutil` (paquet `libnss3-tools`) permettent le HTTPS local. Une version portable de `certutil` peut aussi être placée dans `dektes-tools/` à côté du binaire Antyx. À défaut, le diagnostic utilise HTTP local et signale la limite.

**Comparer** lance deux sessions Firefox temporaires successives. Antyx vérifie d’abord la sortie sélectionnée. Si aucun relais SOCKS5 ne répond, la comparaison s’arrête avant le test direct.

1. **Avant · Direct** utilise le réseau du PC sans filtre ni proxy Antyx, même si vous avez choisi un profil strict ou hors ligne. Les services IP, dnscheck.tools et Cloudflare STUN peuvent observer vos adresses ou résolveurs.
2. **Après** lance Firefox durci avec le profil sélectionné. En cas de panne du proxy, ce test ne bascule jamais sur le réseau direct. Avec un profil direct, la comparaison montre seulement l’effet du durcissement. Avec un profil hors ligne, le second test reste local.

**Local uniquement** compare les profils sans contacter Internet ni les relais. Les autorisations et relais sont effacés en fin de session.

**Lire la grille.** Le filtre **États différents** compare les statuts. **Valeurs différentes** repère aussi une IP qui change alors que les deux adresses restent exposées. Sélectionnez une ligne pour lire les deux observations et la méthode. Les valeurs sont visibles par défaut. Fermez le bilan avant de partager votre écran.

**Interpréter les résultats.** « Exposé » indique une donnée lisible par la page. « Labo seul » indique une vérification par témoin local qui ne mesure pas votre sortie réelle. Les résultats incertains, non testés ou de laboratoire sont exclus du nombre de contrôles interprétables. L’absence de fenêtre peut influencer les résultats graphiques. Cette comparaison ne mesure ni votre profil personnel ni les accès système d’un autre logiciel.

**Réseau.** Le serveur écoute sur 127.0.0.1. En direct, cette boucle locale est partagée avec les autres processus du PC. En mode filtré ou strict, la seconde session respecte votre liste de domaines. Si elle est vide, le bouton **Comparer** autorise temporairement via la sortie choisie les cinq services HTTPS indiqués dans la confirmation, soit `api.ipify.org`, `api6.ipify.org`, `api64.ipify.org`, `api.ipquery.io` et `api.ipapi.is`. Les noms aléatoires de dnscheck.tools et les sondes UDP directes restent bloqués en mode filtré. Le profil durci désactive WebRTC. Un résultat manquant ne prouve aucune protection.

Les deux profils et le serveur se ferment à la fin de la mesure ou avec **Annuler**. Pour tester localement le paquet et la comparaison sur Mint, utilisez ces commandes depuis le dépôt.

```sh
ANTYX_TEST_DEKTES=1 python3 tests/test_dektes.py
ANTYX_TEST_DEKTES=1 QT_QPA_PLATFORM=offscreen build/test_window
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
- Priorité à la CI distante (Linux puis Windows, séquentielle, sans gros artefacts) et économie d'espace disque local (nettoyage des fichiers temporaires après vérification). Voir [PLANS.md](../PLANS.md).

## Licence

GNU General Public License v3.0 — voir le texte complet dans [LICENSE](../LICENSE).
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
une application réelle. Voir le [périmètre des tests](../SECURITY.md).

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

[Comparer les protections avant et après isolation](#vérifier-lisolation-et-la-confidentialité)
