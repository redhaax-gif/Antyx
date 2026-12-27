# Vérification de l’isolation

Le projet est expérimental. Ne lui confiez aucun programme inconnu ou donnée sensible.
Le diagnostic C++ refuse les lancements sur Linux et Windows. La sonde Linux est un test séparé.

À chaque étape, le développeur fournit un changement limité et sa commande de test.
Le vérificateur indépendant reproduit les tests sur la révision proposée, relève le système,
les témoins et les limites, puis l’orchestrateur examine son rapport. Refaire la vérification
après chaque correction. Une fuite, une sonde qui ne démarre pas, un témoin invalide ou
un test requis absent bloquent la validation de la protection concernée.

- Critique : lancement d’une cible malgré le refus, accès à un témoin protégé ou sortie réseau interdite.
- Élevé : succès trompeur, perte d’une restriction ou contrôle obligatoire ignoré.
- Autre anomalie : préciser l’impact observé et la reproduction.

Utiliser des données fictives. Pour signaler une anomalie, indiquer la révision, le système,
le résultat attendu et le résultat obtenu. Ne jamais publier de secrets ni de journaux personnels.

Voir le [modèle de menace](docs/security/threat-model.md).

En mode SOCKS5, un repli vers une connexion directe, une résolution du domaine par l’hôte, ou le démarrage malgré une liste invalide constituent des défaillances critiques. Tester avec des relais locaux et des fichiers sans secrets. Voir le [modèle de menace](docs/security/threat-model.md) et les [tests réseau](docs/security/network.md).


### Dektès dans Antyx

Signalez comme critique tout lancement d’un profil sur l’hôte, tout accès au profil personnel ou toute sortie du scanner sans accord. Signalez aussi toute mesure incertaine affichée comme une protection. Les deux profils partagent une boîte temporaire. Cette comparaison ne constitue pas un test de résistance de Bubblewrap. Voir le [guide](docs/GUIDE.md#vérifier-lisolation-et-la-confidentialité).

### Réseau direct sur Linux

Ce mode autorise explicitement le partage du réseau de l’hôte, y compris les services de la boucle locale. Il expose les interfaces, les adresses et les résolveurs du PC. Utilisez-le uniquement avec une application de confiance. Le pare-feu du système reste en vigueur. Signalez toute sélection automatique de ce mode, tout repli depuis un profil filtré ou tout lancement sans la restriction Landlock requise.
