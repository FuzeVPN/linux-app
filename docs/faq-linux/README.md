# Aide FuzeVPN pour Linux

Reconstruire la FAQ multilingue comme indiqué plus bas, puis ouvrir `site/index.html` dans un navigateur. Le dossier `site` et son archive ne sont pas dans le dépôt. La page fonctionne hors ligne avec ses 70 langues intégrées. Le fragment de l’adresse sélectionne une langue, par exemple `#de`, `#pt_BR` ou `#zh_Hant`. Sans fragment, la page utilise la langue du navigateur si elle est prise en charge, puis le français par défaut.

## Intégration au site

Pour intégrer les textes au site sans charger les 70 langues à la fois, lire la liste des langues (`site/data/languages.json`), puis charger uniquement le fichier correspondant à la langue choisie, par exemple `site/data/fr.json`. Chaque fichier contient les mêmes entrées dans `entries`, dans le même ordre.

| Champ | Utilisation |
| --- | --- |
| `id` | Numéro commun aux 70 versions pour retrouver une entrée dans une autre langue. Il suit l’ordre de la page et change quand une entrée est ajoutée ou retirée avant elle. |
| `topic` | Indice de la rubrique dans `topics`, à partir de zéro. |
| `original` | Valeur exacte du catalogue de l’application, avant adaptation à la plateforme. |
| `message` | Texte affiché sous Linux après les substitutions de l’application. Conserver les retours à la ligne. |
| `solution` | Solution traduite avec les libellés de l’interface. Les accents graves délimitent les commandes et les exemples à afficher en code. |

Les délais variables et le nom d’une ville conservent leur marqueur, `{seconds}` et `{city}`, dans les données. La FAQ les remplace par des points de suspension. Utiliser `dir` pour le sens de lecture et afficher les commandes de gauche à droite. Insérer les textes avec `textContent`.

## Reconstruction

Exécuter `node docs/faq-linux/build.cjs` à la racine du dépôt avec Node.js 20 ou plus récent. Le script contrôle les fichiers sources, met à jour [la page française autonome](../erreurs-linux.fr.html), puis produit le dossier `site`. Il s’arrête avant de produire `site` tant qu’une solution reste en français dans une autre langue, et affiche les lignes à traduire.

Pour recréer ensuite l’archive destinée au site, exécuter dans `docs/faq-linux` :

```sh
python3 -m zipfile -c ../faq-linux-site.zip site
```

## Ajouter, modifier ou retirer une entrée

1. Modifier la ligne du tableau dans [la FAQ française](../erreurs-linux.fr.md). La première colonne reprend le texte affiché par la fenêtre sous Linux, avec `…` à la place d’un délai ou d’une ville. La seconde donne la solution. Les noms de boutons s’écrivent entre guillemets et les commandes entre accents graves.
2. Si une commande ou un nom de bouton est nouveau, lui donner un marqueur dans [labels.json](labels.json). Un nom de bouton y reprend le texte français du catalogue.
3. Si la solution est nouvelle, l’ajouter à la fin de `solutions/fr.txt` avec les marqueurs, puis ajouter sa traduction à la fin des 69 autres fichiers. Chaque solution distincte occupe une ligne, au même rang dans tous les fichiers. Plusieurs entrées peuvent partager la même solution. En attendant la traduction, mettre le texte français.
4. Si une solution ne sert plus, retirer sa ligne dans les 70 fichiers.
5. Exécuter le script. Il s’arrête à la première anomalie et dit quoi corriger.

Conserver les marqueurs sur la même ligne dans chaque langue. Le script contrôle leur présence et leur nombre. Il vérifie aussi que chaque message et chaque nom de bouton figure dans le code de la fenêtre Linux, que les catalogues correspondent au code Dart généré, que la recherche de la page retrouve chaque message et que la langue proposée est celle de l’application. Il ne voit pas qu’un message présent dans le code est réservé à Windows par une condition.

Les contrôles automatisés ne constituent pas une relecture linguistique par des locuteurs natifs.
