# Revue d’Antyx après V0.1

Le point le plus utile à vérifier avant de lancer une application est la route qu’elle pourra réellement emprunter. Un résultat Firefox, une disponibilité SOCKS5 et une preuve d’isolation répondent à trois questions différentes. Antyx les présente séparément.

## Contrôles et limites

| Fonction | Ce qui a été vérifié | Limite à garder en tête |
|---|---|---|
| Boîte Linux | Espaces de noms, capacités, lecture seule, fichiers témoins, bus hôte, affichage privé, réseau et fermeture de processus | Le noyau, le serveur X et le compte hôte restent dans le périmètre de confiance. |
| Application choisie | Ouverture d’un ELF graphique et de Firefox natif, verrouillage des règles et effacement en fin de session | Une application peut exiger des fichiers voisins ou ignorer le proxy HTTPS. |
| Réseau | Sonde Rust hors ligne, noms exacts, port 443, adresses spéciales et réponses DNS mixtes, limites de charge | Le filtre ne décide pas du contenu transmis à un domaine autorisé. |
| Relais SOCKS5 | Négociation TCP réelle en boucle locale, délais, erreurs, refus, panne pendant un transfert et épuisement de liste | Un relais disponible peut refuser la destination ou observer les domaines. Les sondes ne prouvent pas la fiabilité d’un opérateur. |
| Activité | Compteurs cumulés, traitement de lots, masquage à l’écran, remise à zéro | Un refus correspond à une tentative. Une page peut en déclencher plusieurs. |
| Firefox | Dix contrôles JavaScript locaux. Contrôles externes indépendants avec accord explicite | La présence d’une API comme sendBeacon ne démontre aucun envoi. Un champ manquant ne prouve aucune protection. |
| Centre d’audit | 18 contrôles approfondis, validations du rapport, annulation, référence chiffrée, comparaison et export | Les contrôles utilisent des sessions dédiées. Les rapports exportés sont en clair. |
| Windows | Construction des arguments Sandboxie, erreurs de validation, refus et état de l’interface | La CI ne remplace pas un lancement avec pilote Sandboxie installé. La vérification VPN RAS au démarrage ne surveille pas une perte ultérieure. |
| Diagnostic en ligne de commande | Refus de lancer un exécutable quand la protection est indisponible | Le lanceur opérationnel est dans l’interface graphique. |

## Changements issus des essais

- Une fermeture brutale de Xephyr pouvait arrêter le lanceur avant le nettoyage. Un processus distinct suit maintenant les événements X11. Le superviseur peut fermer les enfants même si la bibliothèque graphique quitte brutalement.
- La passerelle applique désormais un délai global à la négociation SOCKS5. Une réponse invalide ne vaut pas un refus de destination légitime. Les refus valides sont respectés sans nouvel essai. Les codes suivent la [section 6 de la RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html#section-6).
- Le tableau d’activité calcule les écarts de volume à chaque événement et actualise l’affichage par lot. Les fichiers de relais et de référence sont lus depuis un descripteur contrôlé sous Linux. Une erreur de lecture invalide tout l’import.
- Les rapports détaillent le résultat attendu, l’observation, la méthode et les limites. Un contrôle annulé n’affiche plus l’ancien score comme résultat actuel. Le lecteur de mesures externes accepte des lignes fragmentées et refuse les doublons, les lignes trop longues et les résultats incompatibles avec le site sélectionné.

## Ce que ProxyChains apporte à la réflexion

[ProxyChains](https://github.com/haad/proxychains) intercepte des appels réseau de programmes liés dynamiquement. Sa [configuration](https://github.com/haad/proxychains/blob/master/src/proxychains.conf) distingue les chaînes strictes, dynamiques ou aléatoires, les délais de connexion et de lecture, la résolution via proxy et la réduction des traces affichées.

Antyx conserve son réseau Linux isolé et sa passerelle. Il utilise **un seul relais à la fois**. La relève ordonnée change de relais en cas de panne. **Premier relais uniquement** empêche cette bascule, y compris au démarrage. Aucun mode ne construit une chaîne de plusieurs sauts. La résolution par le relais reste obligatoire en SOCKS5. Le masquage des domaines est limité à l’affichage et conserve les compteurs d’activité.

## Comparaison avant et après

Le contrôle local réunit cinq accès du système et quatorze observations Firefox. Le tableau montre les différences sans mélanger les deux périmètres. Un fichier inaccessible dans la boîte renseigne sur l’isolation du processus. Une API présente renseigne sur les possibilités d’une page. Aucun de ces résultats ne prouve qu’un transfert vers Internet a eu lieu.

## Mesures externes

Le [guide](GUIDE.md#comparer-avec-un-site-externe) décrit les cinq services. Un test demande un accord pour une destination et une route, crée un profil Firefox jetable puis le détruit. Les quatre nouveaux parcours ont été essayés sur Linux Mint en connexion filtrée. Une page accessible peut produire zéro résultat interprétable si les dépendances sont bloquées ou les libellés inconnus. Antyx n’ouvre pas d’autres domaines pour améliorer ce chiffre.

La CI ne contacte aucun de ces sites. Les tests de lecture utilisent des textes locaux et vérifient également les redirections, les valeurs provisoires, les libellés ambigus et le refus du consentement dans l’interface. Les résultats d’un utilisateur ne font pas partie du dépôt.

## Priorités proposées

1. **Vérifier cette session.** Avant le lancement, présenter sur une ligne l’application, les permissions, le mode DNS et l’effet d’une panne. Comparer ce résumé aux paramètres effectivement transmis au lanceur. Refuser toute divergence. Aucun contact externe pendant cette vérification.
2. **Expliquer un blocage.** Pour chaque refus, distinguer domaine absent, port interdit, résolution rejetée et relais indisponible. Permettre de préparer une règle pour la prochaine session. Aucune modification automatique des droits en cours.
3. **Tester la coupure.** Proposer un exercice local avec deux relais temporaires et un flux témoin. Afficher le temps de détection, les connexions fermées et les tentatives de sortie directe. Exiger zéro sortie directe et zéro sollicitation du second relais quand le premier est imposé.
4. **Comparer les observations.** Comparer uniquement des mesures identiques issues du même site. Signaler les données manquantes à part. Conserver des catégories sans adresse brute ni signature persistante.
5. **Valider Windows en machine virtuelle.** Tester une installation Sandboxie réelle avec pilote actif puis absent, une boîte indisponible et une perte du VPN. Exiger une preuve de coupure continue avant de présenter une telle protection sous Windows.
