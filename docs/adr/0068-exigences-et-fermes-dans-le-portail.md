# ADR-0068 : Exigences d'accès et fermes RDS dans le portail

- **Statut** : Accepté (demande du mainteneur, 2026-12-30). Migration 70.
- **Date** : 2026-12-30
- **Complète** : ADR-0039 (approbations multiples et tickets), ADR-0042 (fermes RDS), ADR-0045 (supervision), ADR-0057 (droits d'administration)

## Contexte

Trois réglages courants ne se faisaient qu'avec la commande du core, sur son serveur : les deux accords et le ticket d'une demande, le superviseur exigé, et les hôtes d'une ferme RDS. L'ADR-0039 l'avait voulu pour les exigences : qui répond aux demandes ne doit pas pouvoir abaisser ce qui l'encadre.

## Décision

1. **Une permission à part.** `requirements.manage` appartient au rôle `admin`, non au rôle `policy` qui répond aux demandes. La raison de l'ADR-0039 est donc gardée. Elle vaut partout : un périmètre laisserait croire que l'exigence générale est hors d'atteinte. Un rôle `admin` entier la reçoit à la mise à jour, une partie de rôle non (ADR-0057).
2. **Une seule page, « Exigences ».** Une ligne par portée (partout, une destination, un groupe de comptes) réunit deux accords, ticket et superviseur. Le mécanisme ne change pas : mêmes tables, et la plus stricte des exigences l'emporte.
3. **Une écriture remplace toute la portée.** `POST /api/v1/admin/requirements` reçoit les trois réglages ; tout à l'habituel retire la ligne. Le mot de passe est redemandé, à la baisse comme à la hausse. Seul un réglage qui change est écrit, avec son événement. L'accord et la supervision sont deux transactions qui se suivent : si la seconde échoue, refaire la même demande achève le changement.
4. **La ferme est sur la fiche de la destination.** Il faut `machines.view` pour la lire et `machines.change` pour la changer. Ajouter un hôte ou changer l'information de répartition redemande le mot de passe ; retirer un hôte, qui ne fait que fermer, non. Le certificat se lit par l'essai de connexion existant, et l'administrateur le compare avant de l'enregistrer. Les règles de l'ADR-0042 (64 hôtes, empreinte obligatoire si celle de la destination est épinglée) restent jugées par le core.
5. **Audit.** Aucun événement nouveau : ceux des commandes, avec l'administrateur pour acteur au lieu du compte de la base.

## Conséquences

- Aucun réglage courant ne demande plus la ligne de commande, qui garde les mêmes gestes.
- Un compte qui tient à la fois `admin` et `policy` peut abaisser une exigence puis répondre. Le cumul reste déconseillé et tracé (ADR-0052), et le changement est dans l'audit.
- Un changement vaut pour les prochaines sessions. Une demande en attente suit une exigence durcie en nombre d'accords, jamais une exigence allégée (ADR-0039, section 2).
- La suppression d'un groupe de passerelles reste impossible, et les secrets du coffre se saisissent toujours sur le coffre (ADR-0038).
