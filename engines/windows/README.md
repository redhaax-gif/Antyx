# Source du moteur Windows

Le sous-module optionnel `Sandboxie` fixe [Sandboxie Plus v1.19.2](https://github.com/sandboxie-plus/Sandboxie/releases/tag/v1.19.2)
au commit `1bd27018781fb2c07b26a5559484f483dd42ba73`. Le dépôt local ne contient
que la référence. La compilation normale d’Antyx ne télécharge aucun pilote.

Pour examiner le code sur une machine de développement disposant de place,
depuis la racine du dépôt :

```sh
git submodule update --init --depth 1 -- engines/windows/Sandboxie
```

Conserver les licences et mentions du projet amont. L’import complet de
l’historique dans un fork indépendant reste à faire. La présence des sources
ne valide ni l’installation d’un pilote ni les restrictions d’une boîte.
Les boutons de lancement Windows restent indisponibles jusqu’à validation
sur une machine Windows de test, y compris en cas de service arrêté.
