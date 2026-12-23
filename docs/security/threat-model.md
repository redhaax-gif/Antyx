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
