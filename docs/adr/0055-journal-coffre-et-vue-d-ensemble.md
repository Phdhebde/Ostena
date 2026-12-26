# ADR-0055 : Journal, gardien des mots de passe et vue d'ensemble dans le portail

- **Statut** : Accepté (étape 5 du plan d'administration, validé par le mainteneur le 2026-12-26). Aucune migration.
- **Date** : 2026-12-26
- **Révision** : 2026-12-26, le journal se cherche comme dans un SIEM, à la demande du mainteneur (sections 1 et 2)
- **Complète** : ADR-0012 (chaîne d'audit), ADR-0022 (rôles séparés), ADR-0036 (pseudonymes), ADR-0038 (coffre), ADR-0052 (conseiller sans bloquer), ADR-0053 (passerelles), ADR-0054 (destinations)

## Contexte

Tout ce qui se fait dans Ostena est écrit dans la chaîne d'audit, mais elle ne se lisait qu'exportée, sur le serveur. Confier un compte au coffre demandait deux machines et un guide. Et l'administration s'ouvrait sur une liste, sans dire ce qui n'allait pas.

## Décision

### 1. Le journal se lit, il ne prouve pas

La page « Journal » (rôle `audit`) montre les enregistrements de la chaîne, les derniers d'abord, une ligne chacun : l'heure, une phrase, qui l'a fait, sur quelle destination, depuis quelle adresse, et le détail à la demande.

- Elle se cherche comme un SIEM : une période (24 heures par défaut), un texte, et des filtres sur six facettes (résultat, thème, événement, auteur, destination, adresse), gardés ou exclus. Deux valeurs d'une même facette s'ajoutent, deux facettes se cumulent. Des recherches prêtes posent les filtres courants : refus et échecs, événements sensibles, connexions, changements.
- Une frise montre l'activité de la période et ce qui a été refusé ou a échoué ; un glissement y choisit un moment. Les valeurs de chaque facette sont comptées, 50 au plus, les plus fréquentes d'abord ; la page en montre 8, et les autres à la demande : dans un journal, le rare compte autant que le fréquent.
- « Suivre en direct » demande toutes les 10 secondes ce qui est arrivé depuis, tant que la page est visible.
- L'export CSV est fait par le navigateur, des seules lignes affichées, donc déjà consignées. Une cellule qu'un tableur prendrait pour une formule est rendue en texte.

- Les noms sont ceux d'aujourd'hui, à la place des identifiants. Une personne ou une destination se cherche aussi par son nom affiché. Un nom effacé (ADR-0033) reste effacé.
- Par défaut, tout est montré, sauf l'**activité automatique** : ce que le core et les passerelles font seuls à intervalle régulier, et les lectures du journal. Une case l'ajoute.
- La page ne vérifie ni les empreintes ni les signatures, et l'écrit. La preuve reste l'export et `ostena-verify`.
- Un événement qu'une version plus récente ajouterait s'affiche sous son nom technique. Un test exige une phrase, en français et en anglais, pour chaque événement du core.

### 2. Lire le journal laisse une trace

`POST /api/v1/audit/journal` écrit `audit.journal_read` avant de répondre : les thèmes, le texte cherché et les autres filtres, le nombre d'entrées et leurs positions. Sans cet enregistrement, rien n'est montré. Le texte et les filtres peuvent nommer une personne : ils sont écrits par référence, comme un nom (ADR-0036). C'est un `POST`, pour que ce texte n'aille dans aucune adresse ni aucun journal de proxy.

Seule exception : le suivi en direct qui ne trouve rien de nouveau ne montre rien, et n'écrit rien. Sinon, une page laissée ouverte remplirait la chaîne de ses propres lectures. L'exception ne vaut ni pour des comptages, ni au-delà des 1 000 derniers enregistrements : apprendre qu'un nom n'est nulle part dans le passé est une lecture.

Une réponse compte 100 entrées au plus et lit 20 000 enregistrements au plus, en 15 secondes au plus ; le core en prépare deux à la fois. Au-delà, elle dit jusqu'où elle a lu et compté, la page l'affiche, et la personne continue ou réduit la période. Un texte rare sur une longue chaîne se cherche donc en plusieurs fois.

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
- **Un index de recherche** : une copie des noms à protéger et à effacer, pour des recherches qui tiennent en une lecture de la période.
- **Saisir le mot de passe dans le portail** : écarté par l'ADR-0038.
- **Une route de synthèse pour la vue d'ensemble** : elle mêlerait les droits de quatre rôles en une seule réponse.

## Conséquences

- On répond à « qui a changé quoi » sans ligne de commande.
- Chercher dans une très longue chaîne prend plusieurs lectures, et les comptages ne portent alors que sur la partie lue. L'export reste l'outil des enquêtes, et la transmission au SIEM du client celui des alertes : cette page n'en envoie aucune.
- Les exigences d'accord et de supervision restent en ligne de commande (ADR-0039, ADR-0045).
