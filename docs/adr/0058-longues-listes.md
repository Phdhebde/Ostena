# ADR-0058 : Longues listes : le core cherche, filtre et découpe

- **Statut** : Accepté (demandé par le mainteneur le 2026-12-27, choix délégués). Migration 65.
- **Date** : 2026-12-27
- **Complète** : ADR-0052 et ADR-0054 (listes de l'administration), ADR-0056 (parcours)

## Contexte

Les pages d'administration lisaient chaque liste en entier, puis cherchaient et découpaient dans le navigateur. Le core plafonnait : 1 000 accès, 1 000 destinations, 500 éléments pour l'inventaire. Au-delà, le reste n'était pas seulement lent, il était **introuvable**, même par la recherche. La carte « Qui va où » dessine un trait par accès : au-delà de quelques centaines, elle ne se lit plus.

Volume visé : 5 000 personnes, 20 000 destinations, 10 000 accès.

## Décision

### 1. Une page se demande au core

- Les personnes, leurs groupes, les accès, les destinations, les groupes de comptes et leurs membres se demandent avec `q` (recherche, 64 caractères), `offset` et `limit` (200 au plus). La réponse donne la page et le **nombre total**. Une seule lecture stricte de ces paramètres : `ostena-common::api::listing`.
- La recherche ignore la casse et les accents, et chaque mot doit être trouvé quelque part. La base et le core mettent les textes à plat de la même façon (`plain_text`, `listing::plain`). Les caractères spéciaux de `LIKE` sont neutralisés.
- Les filtres aussi sont au core : « finissent bientôt », « jamais utilisés », « sans compte utilisable », « invitation périmée ».
- Le périmètre d'un administrateur limité (ADR-0057) s'applique avant la découpe : le total ne dit rien de ce qu'il ne voit pas.
- Pas de curseur : une page est un numéro que l'on peut atteindre directement, et ces listes changent peu. Une ligne ajoutée pendant la lecture peut décaler la suite d'un rang.

### 2. Un champ de choix cherche

Aucune liste déroulante ne contient plus toutes les personnes ou toutes les machines. Le champ montre les 40 premières réponses et dit de préciser quand il y en a d'autres. Ce qui est choisi reste choisi quand la recherche change.

### 3. La carte regroupe

- Jusqu'à 200 accès, la carte dessine chaque accès. Au-delà, elle regroupe : à gauche, les groupes de personnes et une ligne pour toutes les personnes qui ont un accès à leur nom ; à droite, les passerelles et les groupes de comptes. Huit lignes au plus de chaque côté, le reste dans « autres ». La largeur d'un trait suit le nombre d'accès.
- Choisir une ligne montre ses accès, un par un dès qu'ils sont assez peu.
- La carte et la liste lisent la **même** fonction SQL (`listed_rights`) : elles ne peuvent pas se contredire.

### 4. Donner en nombre

Le portail demande au core quels accès existent déjà entre les personnes et les destinations choisies, au lieu de charger tous les accès. Une action donne 2 000 accès au plus ; au-delà, il faut passer par des groupes, et la page le dit.

### 5. Ce qui garde un plafond

Restent bornés, avec leur nombre affiché : les accès en pause (500), les demandes, accès d'urgence, mots de passe sortis et vérifications (100), les sessions en cours (500). Ce sont des files à traiter, triées par urgence, et non des inventaires. `GET /api/v1/admin/inventory` reste pour les appels existants ; le portail ne s'en sert plus.

## Conséquences

- Tout ce qui existe se trouve, quel que soit le volume, et le navigateur ne tient qu'une page.
- La recherche lit toute la liste dans la base : pas d'index de texte, qui demanderait l'extension `pg_trgm` et ralentirait les écritures. Les mesures ci-dessous le permettent ; à revoir au-delà de 100 000 lignes.
- Lire une page n'est pas plus audité qu'avant : la consultation des listes ne donne aucun accès.

### Mesures

5 000 personnes, 20 000 destinations, 10 000 accès ; binaire optimisé, PostgreSQL sur la même machine de 4 cœurs ; temps médian de la réponse du core, réseau et affichage exclus :

| Demande (50 lignes) | Première page | Dernière page | Recherche |
|---|---|---|---|
| Utilisateurs | 48 ms | 101 ms | 124 ms |
| Destinations | 141 ms | 146 ms | 129 ms |
| Accès | 137 ms | 163 ms | 113 ms |

Carte regroupée : 149 ms. Accès jamais utilisés : 248 ms, la demande la plus lente. Une page pèse 2 à 37 Kio ; l'inventaire entier, plafonné, pesait 1 Mio.

Test rejouable : `cargo test -p ostena-core --release --test web_pg -- --ignored --nocapture large_core`.
