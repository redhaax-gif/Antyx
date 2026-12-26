# Réseau du lanceur Linux

## Choix d’interface

Dans [le code réseau de Sandboxie](https://github.com/sandboxie-plus/Sandboxie/blob/1bd27018781fb2c07b26a5559484f483dd42ba73/SandboxiePlus/SandMan/Windows/OptionsNetwork.cpp),
les règles de pare-feu, la résolution DNS et le proxy sont configurables séparément.
La [documentation Sandboxie](https://sandboxie-plus.com/proxysupport/) précise
les limites de l’interception des connexions. [Proxifier](https://www.proxifier.com/docs/win-v4/rules.html)
associe les destinations à des actions ordonnées. Son [interface](https://www.proxifier.com/docs/win-v4/ui.html)
permet de rapprocher les décisions de la consommation réseau.

Antyx réunit les règles et les observations dans la page **Lancer** intégrée
(sans aucun utilitaire X11 de démonstration visible, ni sélecteur manuel de
taille d’écran : l’écran privé Xephyr est dimensionné automatiquement et reste
redimensionnable). La règle par défaut refuse les connexions. La seule exception
disponible sur Mint associe une session Firefox natif ou un exécutable
sélectionné via **Parcourir…** à une liste exacte de noms (1 à 16). Le journal
et les courbes ne s’affichent qu’en session filtrée active. Il n’existe aucun
chemin de sortie directe en cas d’échec du relais. Le journal garde au plus
64 lignes de domaines. Pour un domaine, on voit la dernière décision et les
volumes cumulés. Le compteur de noms bloqués est plafonné à 256. Les octets
correspondent aux données du tunnel, sans les en-têtes réseau ni les résolutions
DNS. Une demande rejetée avant le relais ou une tentative directe dans la boîte
ne figure pas nécessairement dans le journal.

## Frontières de confiance

- Bubblewrap crée un espace réseau séparé. Seule la boucle locale y est disponible.
  En mode filtré, un adaptateur local y reçoit les demandes de Firefox et les
  transmet sur une socket Unix dédiée. Le profil temporaire Firefox est durci
  (proxy loopback imposé, `failover_direct` désactivé, TRR/DoH, préchargement
  DNS, portail captif et télémétrie coupés) et détruit à la fermeture. Pour un
  autre exécutable choisi via **Parcourir…**, le lanceur vérifie que le chemin
  visé par la règle est celui de la sélection courante. L’adaptateur définit
  `https_proxy`, `HTTPS_PROXY`, `http_proxy` et `HTTP_PROXY` dans le processus
  de la boîte. Le relais refuse le HTTP ordinaire. Un programme qui ignore ces
  variables reste dans le réseau isolé, sans route directe vers Internet.
  Les processus enfants ont accès au même relais dans cette boîte.
- Le relais sur l’hôte valide la méthode CONNECT, le nom exact et le port 443.
  Sans sortie SOCKS5, il effectue une résolution IPv4 absolue, refuse les
  résultats privés, spéciaux ou mixtes, puis se connecte à l’adresse numérique
  validée ; les requêtes DNS et l’adresse IP publique de l’hôte restent alors
  visibles.
- **Sortie optionnelle SOCKS5 sans authentification (`ANTYX_SOCKS5`)** : accepte
  de 1 à 16 adresses `IPv4:port` numériques **publiques ou loopback**, séparées par une virgule (aucun
  identifiant, aucun nom d’hôte). La résolution est obligatoirement déléguée au
  proxy SOCKS5 via `ATYP` domaine : aucun DNS local et aucun repli direct ne sont
  effectués. Un précontrôle valide la négociation SOCKS5 avant `LISTENING`, puis
  une sonde périodique (~2 s) surveille la disponibilité du proxy ; en cas de
  perte ou d’erreur transport/protocole, la passerelle ferme tous les tunnels et
  refuse les ouvertures pendant la bascule. Chaque relais suivant dispose de 3 secondes
  pour la négociation de contrôle. La connexion à une destination dispose de
  8 secondes au total pour le transport TCP et toute la négociation SOCKS5.
  Le réglage **Premier relais uniquement** réduit la liste transmise à un seul
  relais, y compris lors des contrôles externes. Aucun flux interrompu n’est rejoué. Une réponse
  SOCKS5 valide refusant la destination ne déclenche pas de bascule. Sans relais
  disponible, la passerelle quitte avec le code `69`. **Limites** : un proxy SOCKS5 fiable
  est requis, la détection d’une coupure par sonde périodique n’est pas
  instantanée et Antyx ne fournit **pas de VPN natif**.
- Le contrôle porte sur la destination du tunnel. Les certificats et le chiffrement
  relèvent de Firefox. Les cookies, téléchargements, identifiants saisis et contenus
  d’une connexion autorisée ne sont pas filtrés. Un serveur autorisé peut lui-même
  servir de relais. Une adresse partagée peut héberger plusieurs sites.
- Aucun service TCP ou UDP n’est exposé sur le réseau de l’hôte. Une application
  locale exécutée avec le même compte, un composant du système, le serveur X ou
  un hôte compromis sortent du modèle. La session ne protège pas contre un noyau
  compromis ou une faille d’un de ces composants.
- La passerelle et le processus de contrôle se surveillent. La perte de la
  passerelle provoque l’arrêt de la boîte. Le contrôle des processus est distinct
  du blocage réseau, assuré par la séparation du réseau et la fermeture du relais.

## Contrôle de confidentialité et tests externes

- **Contrôle local hors ligne**. La commande **Comparer avant / après**
  lance `tools/privacy_check.py --report`. La comparaison du PC utilise
  `tools/surface.py`. Le marqueur de fichier et la variable sont synthétiques.
  Le seul serveur de test écoute temporairement sur `127.0.0.1`. Une connexion
  locale de référence doit aboutir. La sonde isolée tente ensuite le même accès.
  Les fichiers de configuration et d’identité sont ouverts sans lecture.
- **Page locale Firefox**. Les deux profils utilisent un écran privé de test
  et le même décalage synthétique UTC+2 pour tester la neutralisation du fuseau.
  L’option `--compare` renvoie les dix états de chaque passage et les contrôles
  détaillés du second. Sans option, le contrat du centre d’audit reste inchangé.
  Dans le rapport de l’interface, la page ajoute le nombre de cœurs déclaré,
  les dimensions CSS et des indicateurs de lecture de Canvas et du texte.
  Un nonce aléatoire associe chaque réponse à son lancement. Les mesures
  numériques passent par le titre de la fenêtre privée puis un tube vers Qt.
  Aucun pixel, identifiant machine ou profil personnel n’est exporté.
  Les [limites du test de sendBeacon](audit.md#vérifier-le-comportement-de-sendbeacon-sur-mint)
  restent valables.
- **Vérification optionnelle BrowserLeaks (`tools/online_check.py`)** : lancée
  uniquement après confirmation explicite de l’utilisateur (refusée si une
  session Antyx est active). Elle parcourt les **24 pages** de `browserleaks.com`
  et ses sous-domaines (`tls`, `tls10`–`tls13`, `quic.browserleaks.com`, ~2 min)
  via la connexion directe du PC ou le proxy **SOCKS5** configuré (`ANTYX_SOCKS5`,
  sans repli direct). Un second espace confiné hors ligne pilote la fenêtre
  Firefox sur l’écran privé (`python3-tk` et `libxtst6` requis) : il faut
  **éviter toute interaction avec l’écran d’audit** pendant le test (la fenêtre
  Antyx est verrouillée jusqu’à l’arrêt). Seuls des verdicts fixes sont affichés,
  sans faux succès si le parcours est incomplet.

- **IPLeak, BrowserScan, Pixelscan et Whoer** disposent chacun d’une destination
  fixe. Chaque test exige une confirmation distincte. Il ouvre la page choisie
  dans un profil neuf et attend 14 secondes après la navigation. L’observateur
  exige l’URL HTTPS attendue avant d’interpréter un champ. Les redirections,
  les traductions et les champs absents peuvent rendre la mesure non concluante.
  Les pages de vérification intermédiaires, les adresses inattendues et les
  contenus manquants empêchent un verdict positif. Une absence de fuite
  WebRTC déclarée par un site ne démontre pas la désactivation de l’API.
  L’observateur ne transmet que des codes prédéfinis. Les compteurs de refus et
  d’autorisations proviennent des événements du relais, sans lien garanti entre
  une tentative particulière et une mesure.
- **Limite de portée**. Une règle de domaine contrôle le nom demandé au relais,
  pas le chemin de l’URL ni le contenu TLS. Un site autorisé peut charger
  plusieurs ressources du même hôte. Aucun test ne donne accès automatiquement
  à des domaines supplémentaires, au micro, à la caméra ou à la position précise.

## Reproduire les essais

Depuis la racine, avec les dépendances Linux du guide (`g++`, `Xvfb`, `xauth` ;
`python3-tk` et `libxtst6` pour les tests en ligne), exécuter ces commandes. Les tests
automatisés ne contactent aucun site public.

```sh
python3 -I -B -W error tests/test_gateway.py -v
python3 -I -B -W error tests/test_socks.py -v
xvfb-run -a python3 -I -B -W error tests/test_filtered.py -v
xvfb-run -a python3 -I -B -W error tests/test_privacy.py -v
xvfb-run -a python3 -I -B -W error tests/test_privacy_check.py -v
ANTYX_TEST_PRIVACY=1 xvfb-run -a build/test_window
ANTYX_TEST_LAUNCH=1 xvfb-run -a build/test_launcher
# Sur Mint avec le Firefox natif uniquement
ANTYX_TEST_LAUNCH=1 ANTYX_TEST_FIREFOX=1 xvfb-run -a build/test_launcher
```

Les tests du relais (`tests/test_gateway.py`) utilisent des résolveurs contrôlés
pour les réponses DNS mixtes et les transferts autorisés. Les tests SOCKS5
(`tests/test_socks.py`) emploient un serveur SOCKS5 local éphémère sans accès
Internet pour vérifier `ATYP` domaine, l’absence de DNS local, le précontrôle,
les refus et l’arrêt immédiat (`69`) sur chute ou erreur protocole. Le test
d’intégration (`tests/test_filtered.py`) exerce le véritable relais et la boîte
avec une sonde locale et un ELF personnalisé. Le test de confidentialité
(`tests/test_privacy.py`) vérifie le durcissement du profil Firefox et la
fermeture de session en cas de perte du proxy. `tests/test_privacy_check.py` et
`ANTYX_TEST_PRIVACY=1 build/test_window` valident le contrôle local hors ligne
(10 contrôles sur Firefox natif, sans requête externe). L’essai Firefox facultatif
vérifie l’ouverture, le verrouillage des règles et leur remise à zéro. Un essai
manuel vers un site public révèle l’adresse IP de sortie (ou celle du proxy
SOCKS5) et doit être effectué uniquement avec une destination autorisée.


### Relève des proxys

`tests/test_failover.py` vérifie le changement de relais sous charge, le retour en début de liste et le refus d’une destination. `tests/test_relay_session.py` teste le lanceur graphique sur un affichage privé face à une panne, une annulation et une liste invalide. Les deux utilisent la boucle locale uniquement.


Les essais de `tests/test_socks_limits.py` vérifient les délais globaux, les réponses fragmentées ou invalides et les connexions en attente. `tests/test_online_check.py` vérifie les périmètres, les redirections, les champs incomplets et la suppression des valeurs brutes sur des textes de test hors ligne.
