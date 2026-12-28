# ADR-0057 : Droits d'administration en détail : par action, par groupe, pour un temps

- **Statut** : Accepté (granularité demandée et choix délégués par le mainteneur le 2026-12-27). Migration 64.
- **Date** : 2026-12-27
- **Complète** : ADR-0022 (rôles d'administration), ADR-0052 (conseils, comptes, invitations), ADR-0056 (parcours)

## Contexte

Quatre rôles seulement : `admin`, `policy`, `audit`, `supervisor`. Donner à un support de quoi débloquer un compte lui donne aussi les machines, les passerelles et le droit de nommer un administrateur. Rien ne limite un rôle à une équipe ni à une durée. L'administration ne suit donc pas le moindre privilège que le produit impose aux accès.

## Décision

### 1. Un rôle est une liste de permissions

- Vingt-cinq permissions, une par sorte d'action (« inviter », « répondre aux demandes », « couper une session »). Chacune appartient à **un seul** des quatre rôles. La liste est dans `ostena-common::api::administration` et dans la vue SQL `admin_permission` ; un test vérifie qu'elles sont égales.
- Une ligne de `user_role` porte le rôle **entier** (colonne `permissions` nulle) ou une **partie**. Un rôle entier comprend aussi les permissions à venir ; une partie, non. Les rôles déjà donnés restent entiers : rien ne change à la mise à jour.
- Une permission d'agir entraîne celle de lire ce sur quoi elle agit.
- Aucun rôle nouveau n'est créé en base. Les rôles prêts du portail (support, gestionnaire de machines) sont des listes de permissions que le portail propose, et que l'on retouche.

La séparation des tâches (ADR-0022, ADR-0052) se juge toujours par rôle : une partie de `audit` avec une partie de `admin` reste déconseillée, et reste possible.

### 2. Un périmètre

- Un groupe de personnes limite `people.view`, `people.invite`, `people.unlock` et `people.disable`. Un groupe de comptes limite les accès, les demandes et les sessions en cours. Les autres permissions valent toujours partout : leur donner un périmètre est refusé plutôt que d'en laisser croire un.
- Hors du périmètre, tout est **inconnu** : listes filtrées, 404 pour le reste. Un accès donné à un groupe de comptes n'est dans le périmètre que si c'est ce groupe-là.
- Une personne invitée par quelqu'un de limité rejoint le groupe du périmètre.
- **Fermé par défaut** : une route qui ne sait pas appliquer un périmètre refuse une permission qui en a un (WEB-E004). L'oubli d'un filtre sur une route future ne montre donc rien de trop.

### 3. Une fin

`valid_until` est lu à chaque question : à l'instant dit, la permission n'ouvre plus rien, y compris aux sessions du portail déjà ouvertes. Un passage régulier retire ensuite la ligne et l'écrit dans l'audit (`user.role_revoked`, acteur `core`). Dernier administrateur (`ADV-E001`) : seul compte celui qui a `roles.give` sans fin.

### 4. Ce qu'une partie ne permet pas de devenir

- **`roles.give` vaut tout** : qui donne les permissions peut se les donner. Le portail le dit au moment de la cocher.
- Sans elle, on n'invite personne avec des droits d'administration, et on ne renouvelle le lien, ne désactive ni ne réactive le compte d'une personne qui administre (`PPL-E007`) : un nouveau lien serait son compte.
- Inviter dans un groupe demande `groups.change`, sauf le groupe de son périmètre : entrer dans un groupe donne ses accès.
- `groups.change` et `machines.accounts` changent ce que contiennent les groupes, donc ce qu'ouvrent les accès donnés à ces groupes et ce que couvre un périmètre. C'est pourquoi elles n'ont pas de périmètre, et le portail le dit.

### 5. La base vérifie aussi

Les fonctions de garde des approbations, des affichages de mots de passe et des accès d'urgence (migrations 34, 41 et 43) lisent la permission dans la vue `admin_permission`, avec sa fin, et non plus le nom du rôle.

### 6. API et commandes

- `POST /api/v1/admin/users/{id}/administration` remplace la route des rôles : la page envoie **tout** ce que la personne doit gérer, en une transaction. Une réponse perdue se rejoue sans effet double.
- `GET /api/v1/session` donne les permissions, celles qui ne valent que sur un groupe (`limited`) et les noms des périmètres, pour que le menu ne montre que ce qui s'ouvre. Le core décide toujours.
- `GET /api/v1/admin/scopes` donne les groupes de personnes et de comptes qui peuvent servir de périmètre, à qui a `roles.give`.
- `ostena core user role-grant <nom> <rôle>` donne toujours le rôle entier ; `--permission`, `--scope` et `--days` en donnent une partie.
- Audit : `user.role_granted` et `user.role_revoked` portent les permissions, la fin et le groupe.

### 7. Le portail

- **Administrateurs** : qui peut gérer quoi, sur quel groupe et jusqu'à quand. Une seule page, « Que peut gérer X ? », donne, change et retire : un rôle prêt d'un clic, le détail dessous, et une phrase qui dit en clair ce que la personne pourra faire.
- Choisir un groupe retire les actions qui valent toujours partout, et la page nomme ce qu'elle a retiré.
- Une page dont on n'a pas le droit dit lequel manque. Qui a `roles.give` se l'ajoute là, pour une heure, la journée ou sans fin, et continue ; les autres lisent à qui le demander.

## Conséquences

- Une partie d'un rôle ne s'additionne pas avec une autre du même rôle : une personne ne peut pas donner des accès sur deux groupes de comptes différents à deux conditions différentes. Un groupe qui réunit les deux suffit ; plusieurs lignes par rôle restent possibles plus tard.
- Revenir à la migration 63 retire les parties de rôle, plutôt que d'en faire des rôles entiers.
- Une nouvelle route d'administration choisit une permission, ou en ajoute une : au rôle, à la vue SQL, à l'OpenAPI et aux textes du portail.
