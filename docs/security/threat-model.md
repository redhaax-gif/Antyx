# Périmètre du premier essai Linux

## Biens et frontières

Protéger les fichiers personnels et temporaires de l’hôte, les variables de session
et les services réseau locaux. La frontière testée sépare un processus de contrôle
sur Mint et une sonde fixe dans un environnement Bubblewrap éphémère.
Les arguments du diagnostic C++ sont des entrées non fiables. Le diagnostic ne doit
exécuter aucune cible. Aucune authentification ni écoute publique n’est prévue.

## Hypothèses et risques

On suppose fiables le noyau, Bubblewrap, Python, les binaires système et les sources locales.
L’essai ne demande aucun droit administrateur. Les montages, les descripteurs ouverts,
les variables héritées et les canaux de sortie peuvent transmettre des données.
La sortie du diagnostic est volontairement visible par le processus de contrôle.
Les tests utilisent uniquement des témoins synthétiques et des services locaux.

## Interprétation

Un refus de démarrer vérifie une politique de refus. Seule une sonde qui s’exécute
et dont les témoins externes fonctionnent peut fournir une preuve d’isolation partielle.
Les tests locaux ne qualifient ni les requêtes DNS réelles, ni IPv6, ni un VPN, ni
l’interface graphique, ni les canaux auxiliaires, ni une application hostile.
Aucun moteur Windows n’est validé par ces essais.

## Essai graphique

L’horloge X11 et le serveur Xvfb partagent une boîte. Ils sont considérés comme
fiables pour cet essai. La frontière testée sépare cette boîte de l’hôte,
pas les clients X11 entre eux. Le test emploie une autorisation fictive et
une socket Unix témoin. Il ne lit pas le cookie du bureau réel.
L’état IsViewable établit que la fenêtre est affichable sur le serveur virtuel.
Il ne vérifie ni les pixels rendus ni la sûreté d’une future intégration au
bureau réel. Aucun accès au presse-papiers, au GPU ou à Wayland n’est requis.

## Banc de test interne de traitement de texte

Le texte fourni est non fiable. Le programme hôte Qt lui donne accès aux seuls
outils fixés par le code, par entrée standard. Le traitement ne passe pas par un
interpréteur de commandes. La fenêtre Qt elle-même, le presse-papiers du bureau,
les composants système et le contenu système monté en lecture seule restent
dans le périmètre de confiance. Fermer vide les champs, sans garantie
d’effacement physique de la mémoire.

Le test Rust partage le préfixe Bubblewrap des outils. Il refuse le réseau de
l’hôte et vérifie que seule la boucle locale est visible et que les chemins
usuels du résolveur sont absents. Aucune requête DNS externe n’est émise.
Ce test ne qualifie ni un VPN, ni le trafic d’un programme quelconque.

## Lanceur graphique Linux

Le processus de contrôle accepte quatre raccourcis ou le chemin d’un binaire
ELF choisi par l’utilisateur. Le chemin est connu de l’hôte. Pour un binaire
du dossier personnel ou de `/opt`, le lanceur partage uniquement ce fichier
en lecture seule sous un chemin fixe. Il démarre Xephyr sur
l’hôte avec une autorisation aléatoire propre à la session et désactive l’écoute
TCP. Le client reçoit uniquement la socket du serveur imbriqué et sa propre
autorisation. Son répertoire personnel est temporaire. Les bibliothèques et
programmes de /usr restent lisibles. Xephyr et le bureau X11 de l’hôte sont
des composants de confiance. Les saisies et l’affichage peuvent être observés
par le bureau hôte. Il ne s’agit pas d’une machine virtuelle.

Le test de lancement attend une fenêtre X11 visible avant de vérifier l’arrêt.
Le test réseau emploie les mêmes montages dans une session de test et substitue
une sonde à l’application pour vérifier les espaces réseau, le résolveur et
l’absence de fichiers témoins. Il ne mesure pas toutes les communications de
chaque application. Les utilitaires de texte ne sont pas inclus dans le binaire
de production.

L’application voit encore des caractéristiques de la machine, notamment le
noyau, des informations de `/proc`, les bibliothèques et les polices sous
`/usr`. Elle reçoit les frappes destinées à sa fenêtre. Les tests de séparation
ne garantissent ni l’anonymat ni la résistance à un programme malveillant.
La fermeture de la boîte ne garantit pas l’effacement sécurisé sur le système
hôte. Les propriétés de ce lanceur ne s’appliquent pas aux boîtes Sandboxie.

## Sortie SOCKS5 sous Linux

Le fichier de relais et les réponses SOCKS5 sont des entrées non fiables. Les relais sont choisis par l’utilisateur, sans authentification ni chiffrement du protocole SOCKS5. Un relais connaît l’adresse de son client, la destination demandée et les volumes. Il peut mentir sur sa disponibilité ou sur sa résolution DNS. Le chiffrement et la validation du certificat de destination restent à la charge de l’application. Une sonde de négociation ne teste pas le trajet de bout en bout.

La passerelle hôte reçoit la liste par environnement. La boîte ne reçoit que son point de communication local. Les processus privilégiés ou du même utilisateur sur l’hôte peuvent accéder à des métadonnées sensibles. Le changement de relais ne réinitialise pas les cookies ni l’identité de session. Les destinations peuvent corréler deux adresses de sortie. Le coupe-circuit agit à la détection de la panne, sans annuler les données déjà transmises.


## Comparaison locale des accès et du navigateur

Le programme de référence exécuté sur le PC est une sonde Python fixe fournie avec Antyx. Elle reçoit uniquement le chemin d’un témoin créé par le test et un port de boucle locale. Le programme sélectionné par l’utilisateur n’est jamais exécuté sur l’hôte pour servir de référence. Les deux Firefox restent isolés du réseau, même celui sans préférences de durcissement.

Les risques comprennent une réponse d’une ancienne fenêtre, un premier passage incomplet, une absence de témoin et la confusion entre une fonction accessible et une fuite. Le nonce de la page, la validation des deux relevés, les contrôles positifs du PC et les libellés de couverture limitent ces erreurs. Tout accès du PC encore visible à la sonde après isolation entraîne une alerte. Hypothèse de confiance inchangée pour le compte local, les outils système et le serveur graphique.

Les pages des services externes restent non fiables. Les résultats dépendent de leur mise en page, de leur langue et du chargement des ressources permises. Les catégories déclarées ne modifient jamais la note de la page locale. L’adresse IP publique peut être visible du service dès la connexion, même si aucune mesure n’est lisible dans Antyx.

## Frontière du profil Réseau direct

La sélection et la confirmation Qt valent pour un lancement. Le lanceur réserve le partage du réseau au paramètre explicite `--direct` et rejette son association avec les options de filtrage ou de relais. Aucune panne de SOCKS5 n’autorise ce mode.

Le processus partage les routes, les interfaces, les ports et les services IP locaux. Une application peut exfiltrer les données accessibles dans la boîte ou contacter un service local vulnérable. Les processus de l’hôte peuvent joindre les ports ouverts par la boîte, y compris les sondes locales Dektès. Les connexions entrantes dépendent des règles système et du réseau. Les échanges directs ne passent pas par la passerelle Antyx.

Les espaces de noms utilisateur, PID, IPC et UTS restent séparés. Les montages privés, la suppression des capacités et l’écran Xephyr restent en place. Le lanceur applique Landlock avant Bubblewrap pour limiter la connexion aux sockets Unix abstraits externes. Le fichier de résolution DNS est monté en lecture seule. La protection des services IP de l’hôte sort du périmètre de ce profil.

Vérifications sur Mint avec `python3 tests/test_direct.py` et `QT_QPA_PLATFORM=offscreen ANTYX_TEST_LAUNCH=1 ANTYX_TEST_DIRECT=1 build/test_launcher`. Les essais entrants utilisent uniquement 127.0.0.1 et ne confirment pas la joignabilité depuis Internet.
