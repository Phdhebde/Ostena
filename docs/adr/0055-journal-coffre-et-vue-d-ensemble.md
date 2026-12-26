# ADR-0055 : Journal, gardien des mots de passe et vue d'ensemble dans le portail

- **Statut** : Accepté (étape 5 du plan d'administration, validé par le mainteneur le 2026-12-26). Aucune migration.
- **Date** : 2026-12-26
- **Complète** : ADR-0012 (chaîne d'audit), ADR-0022 (rôles séparés), ADR-0036 (pseudonymes), ADR-0038 (coffre), ADR-0052 (conseiller sans bloquer), ADR-0053 (passerelles), ADR-0054 (destinations)

## Contexte

Tout ce qui se fait dans Ostena est écrit dans la chaîne d'audit, mais elle ne se lisait qu'exportée, sur le serveur. Confier un compte au coffre demandait deux machines et un guide. Et l'administration s'ouvrait sur une liste, sans dire ce qui n'allait pas.

## Décision

### 1. Le journal se lit, il ne prouve pas

La page « Journal » (rôle `audit`) montre les enregistrements de la chaîne, les derniers d'abord : une phrase par événement, qui l'a fait, sur quoi, et le détail à la demande. Elle filtre par thème, par période et par texte.

- Les noms sont ceux d'aujourd'hui, à la place des identifiants. Une personne ou une destination se cherche aussi par son nom affiché. Un nom effacé (ADR-0033) reste effacé.
- Par défaut, la page montre les **changements** : ni les connexions, ni les sessions, ni ce que le core et les passerelles font seuls à intervalle régulier. Chacun a son thème.
- La page ne vérifie ni les empreintes ni les signatures, et l'écrit. La preuve reste l'export et `ostena-verify`.
- Un événement qu'une version plus récente ajouterait s'affiche sous son nom technique. Un test exige une phrase, en français et en anglais, pour chaque événement du core.

### 2. Lire le journal laisse une trace

`POST /api/v1/audit/journal` écrit `audit.journal_read` avant de répondre : le thème, le texte cherché, le nombre d'entrées et leurs positions. Sans cet enregistrement, rien n'est montré. Le texte cherché peut nommer une personne : il est écrit par référence, comme un nom (ADR-0036). C'est un `POST`, pour que ce texte n'aille dans aucune adresse ni aucun journal de proxy.

Une réponse compte 50 entrées au plus et lit 4 000 enregistrements au plus, en 15 secondes au plus : au-delà, elle dit jusqu'où elle a lu, et la personne continue. Un texte rare sur une longue chaîne se cherche donc en plusieurs fois.

### 3. Qui garde le mot de passe

La fiche d'une destination dit, compte par compte, qui garde le secret : la passerelle, le coffre ou Windows LAPS, et permet d'en changer (`POST /api/v1/admin/destinations/{id}/accounts/custody`, rôle `admin`, authentification de moins de cinq minutes). C'est le geste d'`ostena core account source`, avec le même événement (`target_account.custody_set`).

**Le secret lui-même ne se saisit pas dans le portail** (ADR-0038) : ni le core ni le navigateur ne le voient. L'écran donne la commande à lancer sur le coffre, avec les identifiants déjà remplis. L'adresse et l'empreinte de la machine y restent à compléter **depuis un autre inventaire que celui du core** : si le core les fournissait, un core compromis choisirait où part le secret.

Changer de gardien avant d'avoir préparé la fiche, ou sans coffre relié, est expliqué et permis. Les sessions du compte sont alors refusées, et la vue d'ensemble le montre.

### 4. La vue d'ensemble

« Administration » ouvre une page qui dit d'abord ce qui demande une action, ce qui ne marche pas avant ce qui peut attendre : passerelle hors ligne, sans machine ou à mettre à jour, destination sans compte, compte qui attend un coffre absent, droits qui finissent dans les sept jours, revue en attente. Chaque ligne mène à la page où cela se règle. Sur une installation neuve, elle donne les premières étapes dans l'ordre.

Elle se calcule dans le navigateur, à partir des listes que les autres pages lisent déjà et des seuls rôles de la personne. Le core ne gagne ni route ni droit de lecture. Une liste que la personne ne peut pas lire n'est pas comptée, et n'est jamais présentée comme vide.

### 5. Les rôles restent séparés

Administrer ne donne pas le journal : il faut le rôle `audit`. La vue d'ensemble le dit et mène à la page de la personne, où un administrateur peut prendre ce rôle malgré le conseil contraire (ADR-0052). Le cumul est écrit dans l'audit.

## Alternatives écartées

- **Vérifier la chaîne pendant la lecture** : ce serait lent, et une page servie par le core ne prouverait rien contre un core compromis.
- **Un index de recherche** : une copie des noms à protéger et à effacer, pour une page lue quelques fois par semaine.
- **Saisir le mot de passe dans le portail** : écarté par l'ADR-0038.
- **Une route de synthèse pour la vue d'ensemble** : elle mêlerait les droits de quatre rôles en une seule réponse.

## Conséquences

- On répond à « qui a changé quoi » sans ligne de commande.
- Chercher dans une très longue chaîne prend plusieurs lectures. L'export reste l'outil des enquêtes.
- Les exigences d'accord et de supervision restent en ligne de commande (ADR-0039, ADR-0045).
