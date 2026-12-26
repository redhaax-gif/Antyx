# Réseau du lanceur Linux

## Choix d’interface

Dans [le code réseau de Sandboxie](https://github.com/sandboxie-plus/Sandboxie/blob/1bd27018781fb2c07b26a5559484f483dd42ba73/SandboxiePlus/SandMan/Windows/OptionsNetwork.cpp),
les règles de pare-feu, la résolution DNS et le proxy sont configurables séparément.
La [documentation Sandboxie](https://sandboxie-plus.com/proxysupport/) précise
les limites de l’interception des connexions. [Proxifier](https://www.proxifier.com/docs/win-v4/rules.html)
associe les destinations à des actions ordonnées. Son [interface](https://www.proxifier.com/docs/win-v4/ui.html)
permet de rapprocher les décisions de la consommation réseau.

Antyx réunit les règles et les observations dans la page **Lancer** intégrée
(sans aucun utilitaire X11 de démonstration visible). La règle par défaut refuse
les connexions. La seule exception disponible sur Mint associe une session
Firefox natif ou un exécutable sélectionné via **Parcourir…** à une liste exacte
de noms (1 à 16). Le journal et les courbes ne s’affichent qu’en session filtrée
active. Il n’existe aucun chemin de sortie directe en cas d’échec du relais.
Le journal garde au plus 64 lignes de domaines. Pour un domaine, on voit la
dernière décision et les volumes cumulés. Le compteur de noms bloqués est plafonné
à 256. Les octets correspondent aux données du tunnel, sans les en-têtes réseau
ni les résolutions DNS. Une demande rejetée avant le relais ou une tentative
directe dans la boîte ne figure pas nécessairement dans le journal.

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
  uniquement une adresse `IPv4:port` numérique **publique ou loopback** (aucun
  identifiant, aucun nom d’hôte). La résolution est obligatoirement déléguée au
  proxy SOCKS5 via `ATYP` domaine : aucun DNS local et aucun repli direct ne sont
  effectués. Un précontrôle valide la négociation SOCKS5 avant `LISTENING`, puis
  une sonde périodique (~2 s) surveille la disponibilité du proxy ; en cas de
  perte ou d’erreur transport/protocole, la passerelle ferme tous les tunnels et
  quitte immédiatement avec le code `69`. **Limites** : un proxy SOCKS5 fiable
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

## Reproduire les essais

Depuis la racine, avec les dépendances Linux du README, g++, Xvfb et xauth installés,
exécuter ces commandes. Les tests automatisés ne demandent pas de site public.

```sh
python3 -I -B -W error tests/test_gateway.py -v
python3 -I -B -W error tests/test_socks.py -v
xvfb-run -a python3 -I -B -W error tests/test_filtered.py -v
xvfb-run -a python3 -I -B -W error tests/test_privacy.py -v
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
fermeture de session en cas de perte du proxy. L’essai Firefox facultatif
vérifie l’ouverture, le verrouillage des règles et leur remise à zéro. Un essai
manuel vers un site public révèle l’adresse IP de sortie (ou celle du proxy
SOCKS5) et doit être effectué uniquement avec une destination autorisée.
