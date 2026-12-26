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
et durci (proxy local forcé, pas de bascule directe, préchargement DNS, DoH/TRR,
portail captif et télémétrie désactivés). Les fichiers créés dans la boîte
disparaissent quand on l’arrête. Utilisez **Arrêter** ou fermez l’application.
N’y confiez pas de données sensibles. Le processus Qt et le serveur Xephyr
utilisent le bureau hôte. La boîte ne protège pas contre un hôte compromis.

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

- Fournissez 1 à 16 adresses IPv4 publiques ou de boucle locale, sans identifiant. Les lignes vides et les commentaires commençant par `#` sont ignorés. Toute erreur ou répétition rejette le fichier entier.
- Ajoutez les domaines autorisés puis démarrez. Antyx sélectionne le premier relais qui accepte la négociation SOCKS5 sans authentification. Cela ne garantit pas que la destination soit joignable.
- À la détection d’une panne, les ouvertures sont bloquées et les tunnels existants sont fermés. Antyx teste les relais suivants dans l’ordre et revient en tête de liste si nécessaire. L’application doit rouvrir ses connexions. Ne renvoyez pas une opération sensible sans en vérifier le résultat.
- Si aucun autre relais ne répond, la session s’arrête. Le refus explicite d’une destination par un relais est respecté. Il ne déclenche aucun nouvel essai. Un changement de relais peut modifier votre IP publique.
- **Effacer** revient à la saisie manuelle. L’import est temporaire. Le fichier d’origine reste sur votre disque. Chaque test externe reprend la route sélectionnée au moment de la confirmation.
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

Sur Linux Mint, cliquez sur **Comparer avant / après** en haut de la fenêtre. La commande **Outils → Comparer la confidentialité** ouvre le même contrôle. Le test démarre sans connexion Internet, avec Firefox natif, Bubblewrap et Xephyr. Les deux fenêtres privées se ferment automatiquement. Le profil personnel reste fermé.

Le tableau affiche 19 lignes. Sélectionnez-en une pour lire la méthode et les limites.

| Mesures | Avant | Après |
|---|---|---|
| 5 accès du PC | Une sonde locale essaie d’ouvrir un fichier témoin, l’identifiant machine et la configuration DNS. Elle vérifie une variable de test et un service local. | La même sonde est exécutée dans la boîte. Chaque accès devenu impossible compte comme bloqué. |
| 10 protections Firefox | Firefox neuf, sans préférences Antyx, dans une boîte hors ligne. | Même page de test dans un second profil neuf avec les préférences Antyx. |
| 4 observations complémentaires | Cœurs déclarés, dimensions de l’écran privé, lecture d’un pixel Canvas et mesure du texte. | Valeurs ou capacités encore observables. Ces différences ne donnent aucun point. |

**À vérifier** attire l’attention sur une fonction encore présente ou une protection non confirmée. Par exemple, la présence de `sendBeacon` ne prouve aucun envoi. Un contrôle contradictoire ou incomplet ne doit jamais être interprété comme une protection. **Sans témoin** signifie que l’accès était déjà indisponible sur le PC. En cas d’alerte sur un accès du PC encore possible, n’utilisez pas la boîte pour des données sensibles.

Le test compare des sessions dédiées. Il ne révèle ni votre IP de sortie, ni le résolveur que voit un site, ni l’efficacité de votre VPN. Un résultat de 9/10 signifie que neuf protections correspondent aux attentes de la page, sans donner de pourcentage d’anonymat. Les résultats restent dans la fenêtre jusqu’à la fermeture ou au prochain test.

Le menu **Autres contrôles** rassemble les fonctions avancées.

- **Audit approfondi et rapports** ouvre le centre d’audit local. Les trois modes et les [règles de calcul](security/audit.md) y sont décrits. Pour comparer deux audits après redémarrage, utilisez **Chiffrer une référence** puis **Charger une référence**. Cette option requiert `python3-cryptography` et une phrase secrète de 12 caractères minimum. Seuls les identifiants des contrôles et leurs états sont enregistrés. Les exports JSON, HTML et PDF restent en clair.
- **Diagnostic Linux dans le journal** lance sept vérifications d’isolation sans connexion extérieure et ouvre l’onglet **Activité**.
- **Vérifier sur Internet** ouvre le choix du site. Les observations externes remplacent le tableau local. **Comparer à nouveau** relance le test hors ligne.

### Comparer avec un site externe

Choisissez **Autres contrôles → Vérifier sur Internet** puis le site. Vérifiez la destination et la sortie réseau indiquées. Par défaut, la réponse est **Non**. Chaque confirmation ouvre une session Firefox temporaire indépendante. Une session déjà active empêche le démarrage du test externe.

| Site | Ce qu’Antyx cherche sur les pages |
|---|---|
| [BrowserLeaks](https://browserleaks.com/) | 24 pages, environ deux minutes. Voir le [bilan détaillé](security/browserleaks.md). |
| [IPLeak](https://ipleak.net/) | Adresse de sortie, adresses WebRTC et DNS, dimensions d’écran |
| [BrowserScan](https://www.browserscan.net/) | Adresse de sortie, WebRTC, signature Canvas, dimensions d’écran |
| [Pixelscan](https://pixelscan.net/fingerprint-check) | Adresse de sortie, signature Canvas, dimensions d’écran |
| [Whoer](https://whoer.net/) | Adresse de sortie, adresses WebRTC et DNS, dimensions d’écran |

Le site voit votre IP de sortie et peut relever votre empreinte. Pour les quatre contrôles sur une page, seul le nom d’hôte indiqué est autorisé sur le port 443. Une page peut rester incomplète si elle dépend d’autres serveurs. Ne touchez pas à l’écran privé pendant la mesure. **Arrêter** interrompt la session.

**Non concluant** signifie qu’Antyx n’a pas reconnu de valeur explicite. Une adresse affichée ne permet pas à elle seule d’identifier une fuite. Les refus comptabilisent aussi des requêtes de fond de Firefox. Les mesures externes ne modifient jamais le score local. [Méthode et limites](REVUE.md).

Pour tester les parcours complets sur Linux après compilation :

```sh
ANTYX_TEST_LINUX=1 ctest --test-dir build -R '^window$' --output-on-failure
ANTYX_TEST_PRIVACY=1 xvfb-run -a build/test_window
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
