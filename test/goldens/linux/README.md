# Références de rendu Linux

Le job `interface` active les comparaisons de « Connexion rapide » en arabe,
ourdou, japonais et chinois traditionnel. Le test vérifie les glyphes dans
les polices Noto puis compare le rendu du thème de l’application aux quatre
PNG de ce dossier. Les captures des écrans complets restent consultables
dans `build/previews/locales/`.

Pour reproduire le contrôle sur Ubuntu 24.04, utiliser la version de Flutter
du workflow et les paquets `fonts-noto-core`, `fonts-noto-cjk` et
`python3-fonttools`. Lancer depuis la racine du dépôt.

```sh
FUZEVPN_TEST_LINUX_FONTS=1 flutter test test/multilingual_ui_test.dart
```

Sans cette variable, le scénario de rendu Linux est signalé comme ignoré.
Lorsqu’il est activé, une police absente ou un glyphe manquant fait échouer
le test. Pour tester une extraction locale des paquets, définir
`FUZEVPN_FONT_ROOT` sur son dossier `usr/share/fonts`.

Après une modification intentionnelle du texte, du thème ou des polices,
ajouter `--update-goldens` à la commande et vérifier visuellement les quatre
images avant de les intégrer.
