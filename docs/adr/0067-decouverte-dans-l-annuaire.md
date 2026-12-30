# ADR-0067 : Découverte des machines et des comptes à privilèges dans l'annuaire

- **Statut** : Accepté (demande du mainteneur, 2026-12-30). Aucune migration.
- **Date** : 2026-12-30
- **Complète** : ADR-0021 (annuaires), ADR-0054 (destinations), ADR-0057 (droits d'administration)

## Contexte

Une destination se saisit à la main ou s'importe d'un fichier. L'annuaire connaît pourtant déjà les machines, et les comptes qui l'administrent. Le core le lit déjà, avec un compte de service en lecture seule.

## Décision

1. **Lire à la demande, ne jamais écrire.** Un administrateur demande la lecture ; elle emprunte la connexion LDAPS et le compte de service de la source. Aucune lecture n'est planifiée et aucune destination n'est créée sans un choix.
2. **Ne rien garder en base.** La liste reste trente minutes dans la mémoire du core, qui la cherche, la filtre et la découpe en pages, puis elle est effacée. Un redémarrage ou une bascule de paire demande de relire.
3. **Ce qui est lu.** Active Directory : les ordinateurs actifs du domaine, ou de `computer_base`, et les comptes actifs dont `adminCount` vaut 1. FreeIPA : les hôtes et les membres de `admins`. OpenLDAP n'a pas de schéma commun pour les machines : le portail le dit et propose l'import.
4. **Ce qui est déjà connu.** Une machine est « déjà dans Ostena » quand l'adresse d'une destination est son nom DNS ou son nom court. Une destination enregistrée par son adresse IP n'est pas reconnue : la résoudre ferait dépendre la page du DNS.
5. **Création par le chemin existant.** Les machines choisies deviennent des lignes, relues, puis créées une par une par la route des destinations : mêmes contrôles, même audit, même périmètre des passerelles. Windows s'ouvre en RDP, avec le nom DNS attendu, le reste en SSH. Cinq cents au plus par action.
6. **Droits.** Tout demande `machines.change`. Les comptes à privilèges ne sont montrés qu'à qui peut ajouter des destinations. Les lectures sont limitées comme les essais de connexion (`ACC-E009`).
7. **Audit.** `identity.discovered` est écrit avant que la lecture soit rendue, avec la source et des nombres, sans aucun nom.

## Conséquences

- 5 000 machines sont lues en moins d'une seconde contre l'annuaire de test, et une page est rendue en moins de 10 ms (`crates/ostena-core/tests/discovery.rs`). Un vrai domaine est plus lent : c'est la durée de l'annuaire qui compte.
- La mémoire du core grossit pendant trente minutes au plus, d'une liste par source.
- `adminCount` garde la trace d'anciens administrateurs, et `lastLogonTimestamp` est juste à deux semaines près : le portail aide à regarder, il ne prouve pas un droit.
- Le portail conseille un compte propre aux machines plutôt qu'un administrateur du domaine, sans l'interdire.
