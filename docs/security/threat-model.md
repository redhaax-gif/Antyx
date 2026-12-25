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

## Boîte de traitement de texte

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
