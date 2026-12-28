# Site public d'Ostena

Le site vitrine et la documentation, en [Astro](https://astro.build) et [Starlight](https://starlight.astro.build). Choix et limites : [ADR-0065](../docs/adr/0065-site-vitrine-et-documentation.md).

```bash
npm ci
npm run dev      # http://localhost:4321/Ostena/, sans la recherche
npm run build    # construit dist/, puis contrôle types, liens, ancres et métadonnées
npm run preview  # le site construit, avec la recherche
npm test
```

- **Les guides ne s'écrivent pas ici** : `scripts/docs.mjs` les prend dans `docs/`, à chaque commande. Un nouveau guide apparaît seul, dans la partie « Exploiter » s'il n'est pas nommé dans `PARTS`.
- **La page « État du projet »** vient du tableau des exigences de `docs/demo-m5.md`. Une exigence nouvelle a besoin d'un mot gravé dans `src/data/state.ts`.
- **Les scènes 3D** sont dans `src/scripts/scene.js`, une par page. Sans WebGL, sans JavaScript ou avec les animations réduites, le texte reste entier.
- **Les images de partage** (`public/partage/`) sont dessinées par `scripts/share.mjs`, à relancer quand une scène ou un titre change.
- **Les captures** (`public/captures/`) viennent du portail avec des données de test.

Rien ne se charge depuis un autre domaine, et aucun cookie n'est posé : `scripts/check.mjs` refuse le premier cas.
