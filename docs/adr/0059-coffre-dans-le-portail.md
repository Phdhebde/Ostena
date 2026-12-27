# ADR-0059 : Le coffre dans le portail

- **Statut** : Accepté (demandé par le mainteneur le 2026-12-27, choix délégués). Aucune migration.
- **Date** : 2026-12-27
- **Complète** : ADR-0038 (coffre-fort, sections 4 et 12), ADR-0055 (gardien des mots de passe), ADR-0057 (droits d'administration), ADR-0058 (longues listes)

## Contexte

Le portail montrait les comptes gardés au coffre dans une liste de cent lignes au plus, avec des états difficiles à comprendre. Rien ne s'y faisait : après le départ d'une personne ou un doute, changer un mot de passe demandait d'ouvrir une session sur la machine du coffre. Relier un coffre ou y confier un compte se lisait dans le guide.

L'ADR-0038 pose qu'aucun rôle du core n'administre le coffre, pour qu'un core compromis ne donne pas les secrets. Cette règle reste.

## Décision

### 1. Suivre les comptes

- La page **Coffre** cherche, filtre et découpe au core, comme les autres listes. Le core ne demande au coffre que l'état des comptes de la page.
- « À regarder » et les nombres du tableau de bord demandent l'état de **tous** les comptes : cette tournée est gardée 30 secondes et s'arrête à 4 096 comptes.
- Coffre injoignable : la liste s'affiche quand même, et chaque compte dit que son état est inconnu.
- La fiche d'un compte dit ce qui se passe, ce qu'il y a à faire, et son histoire : dernier changement, dernier échec, qui a vu le mot de passe et qui l'a accepté.

### 2. Changer maintenant

`POST /api/v1/vault/accounts/change` demande le changement de 100 comptes au plus. Il faut le droit de gérer les comptes des destinations (`machines.accounts`) et une authentification récente. Le core écrit `vault.rotation_ordered` pour chaque compte, puis envoie le message `change` au coffre, qui l'écrit aussi dans son journal.

Le coffre garde le dernier mot, parce qu'un core compromis peut mentir. Un ordre du core :

- attend la fin des sessions qui emploient le mot de passe ; seul l'administrateur du coffre peut forcer ;
- ne touche pas à une fiche en incident, sans rotation ou désactivée ;
- compte une fois par minute et par fiche, pour ne pas verrouiller un compte à force d'essais.

La réponse dit, compte par compte : demandé, déjà en cours, pas de changement automatique, à traiter au coffre, ou absent du coffre. Elle ne porte jamais de mot de passe.

### 3. Confier un compte, relier un coffre

Deux parcours donnent les commandes à lancer sur le coffre, déjà remplies. Un secret ne se saisit **jamais** dans le portail. Le rythme des changements et le droit de voir un mot de passe se décident au coffre ; la page dit pourquoi et montre la commande.

### 4. Voir un mot de passe

Le chemin de l'ADR-0038 (section 13) ne change pas. L'écran rappelle qu'ouvrir la machine suffit souvent, et le mot de passe s'affiche en plein écran avec le temps qui reste.

## Écarté

- **Forcer depuis le portail** : un core compromis couperait les sessions à volonté.
- **Régler le rythme ou les destinations depuis le portail** : ce serait administrer le coffre avec les droits du core.

## Conséquences

- Un core compromis peut faire changer des mots de passe plus tôt. Il n'en apprend aucun ; le coffre et la cible gardent la trace. Des changements répétés chargent les cibles, dans la limite d'un par minute et par compte.
- **Le coffre se met à jour avant le core.** Un coffre plus ancien refuse le message `change`, et le portail répond qu'il est injoignable ; le suivi continue de marcher.
- Un ordre écrit au journal du core peut n'avoir pas atteint le coffre : c'est le journal du coffre qui dit ce qui a été fait.
