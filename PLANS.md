# Plan directeur — Antyx

## 1. Vision et principes

**Antyx** est un projet libre, ouvert et gratuit d'isolation d'applications, publié sous licence **GNU GPL v3.0** (`LICENSE`).

Principes non négociables :

1. **Refus strict (*fail-closed*)** : tant que les protections d'isolation requises sur la plateforme ne sont pas disponibles et vérifiées, Antyx refuse tout lancement de programme cible avec un code de sortie précis non nul et un message explicite. Aucun lancement dégradé ou non isolé n'est autorisé.
2. **Transparence et usage exclusivement défensif** : aucune fonctionnalité d'évasion, de contournement de mécanismes de sécurité ou de *spoofing* (usurpation d'empreinte matérielle/logicielle, contournement d'anti-triche, de DRM ou de contrôles d'accès).
3. **Séparation claire des architectures par plateforme** :
   - **Windows** : évolution basée sur un **fork de Sandboxie**, dont l'historique Git amont est prévu pour être importé séparément côté distant (hors de ce premier lot).
   - **Linux** : moteur d'**isolation Linux distinct** et natif (namespaces, seccomp, Landlock, cgroups), sans tentative d'émuler l'architecture noyau Windows de Sandboxie.
4. **Évolution technologique prévue** :
   - **C++17** portable pour les bases système, le diagnostic initial et l'interopérabilité bas niveau (`g++` sur Linux Mint, `MSVC` sur Windows).
   - **Rust** prévu pour les futurs composants critiques en sécurité mémoire (moteur de politiques, validation, orchestration).
   - **Qt 6 Widgets** pour l’aperçu interactif multiplateforme.

## 2. Feuille de route par lots

### Lot 1 — Fondations, diagnostic et refus strict
- Documentation initiale en français (`PLANS.md`, `README.md`), licence exacte `GPL-3` (`LICENSE`) et `.gitignore`.
- Petit CLI diagnostic C++17 portable (`src/antyx_diag.cpp`) compilable avec `g++` (Linux Mint) et `MSVC` (`cl`, Windows) sans dépendance externe.
- Détection de la plateforme, rapport d'état des protections (actuellement indisponibles) et **refus strict** de tout lancement (`code 69`, aucun appel de création de processus).
- Test automatisé du refus strict (`tests/test_strict_refusal.cpp`) compilable en C++17 portable sur Linux et Windows, vérifiant le code de sortie exact, les messages attendus et l'absence totale d'exécution de la cible.
- Workflow GitHub Actions (`.github/workflows/ci.yml`) exécutant Linux puis Windows de manière **séquentielle** (`needs`), sans téléversement de gros artefacts.

### Lot 2 — Import du fork Sandboxie Windows
- Import séparé côté distant de l'historique Git du fork Sandboxie Windows dans une structure dédiée.
- Documentation de la frontière entre le code hérité Windows et le socle commun Antyx.

### Lot 3 — Isolation Linux distincte
- Spécification des garanties d'isolation Linux (espaces de noms utilisateur/montage/PID/réseau, Landlock, filtres seccomp, nettoyage de l'environnement).
- Prototype validé par des tests de refus strict en cas de fonctionnalité noyau absente ou bloquée.

### Lot 4 — Intégration Rust et interface Qt6
- Introduction des modules Rust (sonde réseau `core/offline_check.rs`, futurs composants de politiques).
- Interface Qt6 sans mode démonstration ni fausses données : affichage des applications Linux compatibles installées et de l’état réel de session, ou de l’état lecture seule des composants Sandboxie sous Windows.
- Action unique **Lancer en boîte** active sous Linux (lanceur graphique Bubblewrap + Xephyr pour quatre applications X11 prédéfinies) et sous Windows (lanceur Sandboxie pour `.exe` dans une boîte existante, réglages VPN RAS et ouverture Sandboxie-Plus).
- Outils de diagnostic dédiés : sonde Linux à sept contrôles (`isolationCheck`) et diagnostic Windows en lecture seule (`sandboxieStatus`).

### Lot 5 — Durcissement et distribution
- Audits de sécurité, tests de régression multiplateformes et paquets gratuits pour Linux Mint et Windows.

## 3. Convention des codes de sortie (CLI diagnostic)

| Code | Constante | Signification |
| ---- | --------- | ------------- |
| `0`  | `ANTYX_EXIT_OK` | Affichage de l'aide (`--help`) ou de la version (`--version`). |
| `64` | `ANTYX_EXIT_USAGE` | Arguments en ligne de commande invalides ou incomplets. |
| `69` | `ANTYX_EXIT_PROTECTIONS_UNAVAILABLE` | Protections d'isolation indisponibles : refus strict, aucun lancement effectué. |

## 4. Gouvernance Git, économie disque et CI

- **Lots suivants** : utilisation de **branches courtes** et **validation obligatoire avant fusion**.
- **Économie disque** : supprimer les dossiers et fichiers temporaires de compilation après vérification locale. Ne conserver aucun gros artefact dans le dépôt ni dans la CI.
- **Priorité CI distante** : privilégier la CI distante séquentielle (Linux puis Windows) pour la validation multiplateforme complète et limiter la charge locale à des vérifications ciblées (un build ou test à la fois).


## État actuel

- Linux : lanceur graphique Xephyr/Bubblewrap, tests internes de traitement de texte hors ligne, diagnostic 7 contrôles et vérification du réseau par sonde Rust.
- Windows : lanceur Sandboxie (boîte existante, réglages VPN RAS, ouverture Sandboxie-Plus) et diagnostic en lecture seule des composants `SbieSvc` / `SbieDrv`.
- Reste à réaliser : intégration plus poussée du moteur Windows, profils applicatifs avancés et routage VPN/DNS dédié sous Linux. La boîte hors ligne Linux ne fournit aucune connexion VPN.

## V0.1 · Continuité SOCKS5 sous Linux

Une session peut utiliser une sortie unique ou une liste de secours ordonnée. L’utilisateur choisit les relais autorisés dans un fichier texte local, une IPv4:port par ligne, sans identifiants. Maximum 16, refus global des doublons et entrées invalides. Rien n’est mémorisé au-delà de la session.

1. Tester localement la sélection au départ et la défaillance en cours de session. Suspendre les ouvertures, fermer les flux de l’ancienne sortie, vérifier la suivante, ne jamais rejouer les données. Épuisement de la liste ou panne de la passerelle implique arrêt de la session. Pas de DNS hôte.
2. Intégrer le sélecteur au profil strict, afficher le rang et les transitions sans enregistrer d’adresse. Tester import et remise à zéro dans test_launcher.
3. Vérifier la négociation du relais fourni séparément, les pannes avec des témoins locaux et les tests Linux et Windows. Publier V0.1 seulement après validation du commit. Le changement de relais ne conserve pas les connexions TCP et peut changer l’adresse de sortie.
