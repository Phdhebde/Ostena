# ADR-0052 : Administration des personnes et des droits dans le portail

- **Statut** : Accepté (écrans et règle « conseiller sans bloquer » validés par le mainteneur le 2026-12-26).
  - Lot 1 : personnes, rôles, invitations, groupes de personnes, migration 59.
  - Lot 2 : droits (liste, création, modification, vérification), droit sur demande, droit sans fin, revue de ses propres droits, migration 60.
- **Date** : 2026-12-26
- **Complète** : ADR-0020 (portail), ADR-0022 (PDP et rôles), ADR-0033 (conservation et effacement), ADR-0040 (revue des droits)
- **Amende** : ADR-0022 (cumul des rôles), ADR-0040, section 10 (relecteur de son propre droit)

## Contexte

Les personnes, leurs rôles, leurs groupes et leurs droits ne se géraient qu'en ligne de commande, sur la machine du core. Un premier essai du produit l'a montré : la personne qui l'installe cherche ces écrans dans le portail et ne les trouve pas.

La ligne de commande refuse aussi ce qui n'est que déconseillé : une seule personne ne peut pas administrer et lire les journaux, ni relire ses propres droits. Dans une petite équipe, cela arrête le travail ou pousse à partager un compte, ce qui détruit l'imputabilité.

## Décision

### 1. Conseiller sans bloquer

Ce qui est **recommandé** ne bloque pas. Le portail explique le risque, la personne décide, et l'audit écrit qu'elle a passé outre (champ `advice`, avec le code du conseil).

| Conseil | Code | Accord explicite demandé par le core |
|---|---|---|
| rôles incompatibles sur un même compte | `POL-E006` | oui |
| retirer le dernier compte qui administre | `ADV-E001` | oui |
| aucun relecteur pour une partie des droits | `RVW-E005` | oui |
| compte très privilégié (`root`, `administrator`…) sans accord préalable | `ADV-E002` | non : dit avant, écrit ensuite |
| droit sans fin | `ADV-E003` | non : dit avant, écrit ensuite |
| réseau très large pour une passerelle ([ADR-0053](0053-administration-des-passerelles.md)) | `ADV-E004` | non : dit avant, écrit ensuite |
| ouvrir la machine d'une passerelle ([ADR-0062](0062-machine-de-la-passerelle.md)) | `ADV-E005` | non : dit avant, écrit ensuite |

Avec « accord explicite », la requête faite sans `despite_advice` est refusée (409) avec le code ; la même requête avec `despite_advice: true` passe. Un client qui ignore le champ garde donc le comportement strict.

Ce qui **ne change pas** : une vérification qui protège contre un tiers (authentification récente, CSRF, rôle exigé, périmètre des passerelles, clé d'hôte, secrets saisis sur le coffre seulement) n'est pas une recommandation et refuse toujours. Une personne n'approuve toujours pas sa propre demande d'accès : qui tient le rôle `policy` peut se donner l'accès directement, ce qui se lit mieux dans l'audit.

**Cumul des rôles.** `user_role.accepted` note un rôle donné malgré le conseil. Au démarrage en production, un cumul accepté est journalisé (`admin.role_cumulation`) et n'arrête plus le core ; un cumul que personne n'a accepté l'arrête toujours. L'accord est nominatif, daté et audité, là où `core.admin.allow_role_cumulation` valait pour tout le monde ; l'option reste. Chaque usage reste consigné (`admin.role_cumulation_used`).

### 2. Invitations

L'administrateur ne choisit ni ne voit aucun mot de passe. Il crée un compte et reçoit un **lien à usage unique** qu'il transmet comme il veut : Ostena n'envoie pas de courriel et fonctionne sans Internet.

- Le jeton a 256 bits aléatoires. La base n'en garde que le SHA-256. Le lien le porte dans le fragment (`/#invitation/…`), que le navigateur n'envoie jamais au serveur : il n'entre dans aucun journal d'accès.
- Il vaut trois jours et une fois. Un nouveau lien remplace le précédent. Désactiver le compte le détruit.
- La personne choisit son mot de passe et relie son application TOTP dans la même page. Le secret TOTP naît avec l'invitation, scellé sous la clé du core, et n'est montré qu'au porteur du lien.
- Pour un compte existant (« nouveau lien de connexion »), mot de passe et TOTP actuels restent valables **jusqu'à ce que le lien serve**. Alors tous les facteurs sont remplacés, clés de sécurité comprises, et les sessions de connexion ouvertes sont révoquées.
- `POST /api/v1/invitation` et `POST /api/v1/invitation/accept` sont publiques, limitées comme les connexions, et répondent la même chose (`PPL-E001`) à un jeton inconnu, servi ou périmé.
- Une personne d'un annuaire ou d'un fournisseur d'identité n'a pas d'invitation : ses facteurs sont ceux de sa source.

**Risques acceptés** :

- Qui intercepte le lien avant la personne peut prendre le compte. Il n'est accepté qu'une fois, donc la personne le voit aussitôt (« ce lien ne marche plus »), et l'audit garde l'adresse. Les droits ne dépendent pas du lien : ils se donnent et se retirent à part.
- Un administrateur peut faire un nouveau lien pour le compte d'un autre et s'en servir lui-même, comme il le pouvait déjà par `set-password` et `totp-enroll`. L'audit le montre (`user.invited` par lui, puis `user.invitation_used` et son adresse), et la personne le découvre : ses facteurs ne marchent plus et ses sessions sont coupées.

### 3. Désactiver, réactiver

La désactivation garde son effet (sessions révoquées, facteurs effacés, ADR-0033) et admet un motif facultatif, montré sur la fiche ; l'audit en garde la longueur et l'empreinte, comme pour les autres motifs libres. La **réactivation** remet le compte actif avec ses rôles, ses groupes et ses droits ; comme les facteurs sont effacés, elle rend un nouveau lien. Un compte désactivé par sa source ne se réactive que par elle.

### 4. Groupes de personnes

Un groupe se crée dans le portail avec un nom libre (« Équipe systèmes ») ; son nom technique en est dérivé. Seuls les groupes créés ainsi (`created_by` renseigné) changent de membres dans le portail : un groupe alimenté par une source suit sa source.

### 5. Droits

- Le portail écrit des **règles** (ADR-0022), jamais des droits de l'ADR-0014, et liste les deux. Une règle ne change pas : la modifier crée la nouvelle et révoque l'ancienne dans la même transaction.
- **Sur demande** : une règle peut exiger l'accord d'une personne à chaque fois (`on_request`). Le PDP la lit comme une fenêtre toujours fermée : elle n'ouvre rien, le catalogue la propose en « Demander », et l'approbation existante fait le reste. Aucun nouvel ordre de décision. « Sur demande » et une fenêtre horaire s'excluent ; un accès d'urgence admis par la règle reste possible (ADR-0039).
- **Sans fin** : une autorisation finit dans les 366 jours, ou bien à l'instant réservé 253402300799 (31 décembre 9999), affiché « Sans fin ». Une valeur réservée plutôt que `NULL` : toutes les requêtes qui comparent une fin restent vraies, revues et droits dormants compris.
- **Vérifier un accès** interroge le même PDP que l'ouverture d'une session et explique la réponse. Rien n'est écrit : ce n'est ni un accès ni un refus.
- **Relire ses propres droits** : une campagne ouverte malgré `RVW-E005` le dit (`self_review`), et seul son relecteur unique décide alors des siens. La contrainte de la base reste pour toutes les autres campagnes. Sans aucun relecteur, l'ouverture est toujours refusée : il n'y a personne pour répondre.

### 6. Qui fait quoi

`admin` : personnes, rôles, groupes. `policy` : droits. Un administrateur peut se donner le rôle `policy` : c'est écrit dans l'audit. Tout changement qui accorde exige une authentification de moins de cinq minutes.

## Alternatives écartées

- **Courriel d'invitation** : une dépendance réseau et un secret de plus sur le bastion ; impossible en réseau isolé.
- **Mot de passe provisoire** choisi par l'administrateur : il le connaît, donc l'imputabilité est perdue jusqu'au changement.
- **Lever le contrôle au démarrage** pour tous : un cumul inséré à la main dans la base passerait inaperçu.

## Conséquences

- Les commandes gardent leur comportement strict par défaut ; `ostena core user role-grant --despite-advice` donne l'accord explicite.
- L'enregistrement d'un droit sans fin ou d'un cumul accepté se retrouve par le champ `advice` : un évaluateur peut lister tout ce qui s'écarte des conseils.
- Revenir avant la migration 60 ne laisse passer aucun droit de plus : une règle sur demande est révoquée, et un droit sans fin finit au plus tard 366 jours après son début.
- Un droit sans fin ne disparaît que par une révocation, une revue (ADR-0040) ou la détection des droits dormants, d'où le conseil.
