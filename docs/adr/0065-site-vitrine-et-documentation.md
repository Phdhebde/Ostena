# ADR-0065 : Site vitrine et documentation

- **Statut** : Accepté par le mainteneur le 2026-12-28, licences (section 5) et mise en ligne comprises.
- **Date** : 2026-12-28
- **Complète** : ADR-0009 (licence des polices), ADR-0020 (charte du portail)

## Contexte

Le projet n'a pas de site. Un visiteur ne trouve que le dépôt, et les guides de `docs/` se lisent mal hors du portail. Il faut un site qui montre le produit, dise honnêtement où il en est, et se laisse trouver par les moteurs de recherche et les assistants. Le budget est nul.

## Décision

### 1. Un site statique, dans le dépôt

Le site est dans `site/`, construit avec Astro et Starlight, servi par GitHub Pages à l'adresse `https://phdhebde.github.io/Ostena/`. Il ne fait partie ni du binaire, ni des paquets, ni de la construction hors ligne : le produit n'en dépend pas, et le portail continue d'embarquer ses propres guides.

### 2. Une seule source pour les guides

`site/scripts/docs.mjs` publie les guides de `docs/` sans copie à la main : pages, sommaire, version Markdown de chaque page, `llms.txt`. La page « État du projet » vient du tableau des exigences de `docs/demo-m5.md`. Un lien vers un fichier absent arrête la construction.

### 3. Les scènes 3D

Chaque page s'ouvre sur une scène dessinée avec three.js : des portes qui portent le symbole. three.js (MIT) est la seule bibliothèque ajoutée au navigateur en plus de la recherche. Elle se charge après le texte. Une scène s'arrête quand elle quitte l'écran et baisse sa définition sur une machine lente. Sans WebGL, sans JavaScript ou avec les animations réduites, tout le texte reste lisible.

### 4. Vie privée et référencement

Aucun cookie, aucune mesure d'audience, aucune ressource d'un autre domaine : `site/scripts/check.mjs` refuse la troisième. Chaque page a son titre, sa description, son adresse canonique, son image de partage et ses données structurées. Le site étant dans un sous-dossier, il ne peut pas avoir de `robots.txt` propre : le plan du site se déclare à la main aux moteurs de recherche.

### 5. Licences

Ce que le site sert : les polices Inter et JetBrains Mono (OFL-1.1) et three.js (MIT), avec leurs textes dans `licences.txt`. ADR-0009 n'admettait OFL-1.1 que pour les polices du portail ; le mainteneur l'étend à ces mêmes polices sur le site (2026-12-28).

Ce qui ne sert qu'à construire le site, et n'est ni servi ni livré : quatre paquets sous BlueOak-1.0.0, deux sous CC0-1.0, `lightningcss` sous MPL-2.0. Les deux premières licences, permissives, sont acceptées pour ce seul usage (2026-12-28). `sharp`, qui embarque des bibliothèques LGPL, est remplacé par un paquet vide (`site/vendor/no-sharp`) : le site n'a pas besoin de transformer d'images.

### 6. Mise en ligne

Le workflow `site.yml` construit et contrôle le site sur chaque PR qui touche `site/` ou `docs/`. Il ne le met en ligne que depuis `main`, et seulement si GitHub Pages est activé dans les réglages du dépôt. Ce geste du mainteneur est l'accord de publication ; ensuite, chaque fusion dans `main` met le site à jour.

### 7. Deux langues

Le site est en français et en anglais (demande du mainteneur, 2026-12-28), l'anglais sous `/en/`. Le français reste la langue des guides et fait foi. Une traduction (`site/translations/en/`) porte l'empreinte du texte français dont elle vient : si le guide change, la page anglaise l'annonce, sans arrêter la construction, pour qu'une correction de `docs/` n'attende jamais sa traduction. Un guide sans traduction s'affiche en français sous `/en/`, avec un avis ; son adresse canonique est alors la page française, et le plan du site ne l'annonce pas.

Tout ce que le site publie est traduit, ADR et documents de conformité compris (demande du mainteneur, 2026-12-28). Les textes du portail et les messages cités en français sont expliqués entre parenthèses. Ces traductions n'ont pas été relues par un anglophone.

## Conséquences

- Un guide corrigé dans `docs/` est corrigé sur le site à la fusion suivante dans `main`.
- Les guides en ligne décrivent `main`, qui peut être en avance sur une version installée : les guides embarqués dans le portail font foi pour elle.
- Les dépendances npm du site s'ajoutent à celles du portail, dans leur propre `package-lock.json`. Elles ne touchent pas la chaîne de confiance du produit.
- La fluidité des scènes n'a pas été mesurée sur des cartes graphiques réelles.
