# ADR-0044 : Signatures durables en double signature

- **Statut** : Proposé
- **Date** : 2026-12-24
- **Complète** : ADR-0009 (choix cryptographiques), ADR-0012 et ADR-0034 (chaîne d'audit), ADR-0038 (coffre-fort)
- **Portée** : la chaîne d'audit du core et celle du coffre (jalon M5, PR 1 et 2). Le manifeste et la clé de publication (PR 3) sont décrits dans l'amendement « double signature » de l'[ADR-0017](0017-signature-des-livrables.md). Les grants (PR 4) sont décrits dans la révision « format v3 » de l'[ADR-0004](0004-format-des-grants.md).

## Contexte

Une signature qui n'authentifie qu'un échange ne s'attaque pas après coup. Une tête de la chaîne d'audit, si : elle doit prouver dans dix ans ce qui s'est passé aujourd'hui. Qui saura alors calculer la clé P-256 du core pourra fabriquer une autre histoire, signée. L'ADR-0009 prévoit pour ces signatures ECDSA P-256 **et** ML-DSA-65 ; ce qui bloquait est levé depuis `aws-lc-rs` 1.18.

Contraintes :

- les chaînes existantes, signées en ECDSA seul, restent vérifiables, sans être réécrites ;
- une mise à jour ne demande aucun geste sur les clés, et le retour arrière reste possible ;
- un champ d'audit porte 256 octets au plus, la clé publique hybride en fait 2 025.

## Décision

1. **Une tête de version 2.** Même partie signée que la version 1 (118 octets), avec la version 2, l'algorithme 3 et un `kid` égal aux 8 premiers octets du SHA-256 de la clé hybride encodée. La signature est celle d'`ostena_crypto::hybrid::signature` (3 381 octets : ML-DSA-65, puis ECDSA P-256 sur le message et la signature ML-DSA), sous le contexte `ostena-audit-head-v2`. **Les deux doivent être valides.** La tête fait 3 499 octets. Le hash de tête a son propre domaine, `ostena-audit-head-hash-v2`. La forme texte est `ostena-audit-head-v2:` suivi de 6 998 chiffres hexadécimaux. Les enregistrements et l'export ne changent pas de format.

2. **La clé décide de la version.** `core.audit.signing_key` reçoit soit une clé P-256 (PKCS#8, comme avant), soit une clé hybride, fichier qui commence par `ostena-hybrid-private-key-v1`. `ostena ca key new --hybrid` la crée. Aucune option nouvelle, donc aucune combinaison incohérente à refuser.

3. **Jamais de retour.** Une chaîne passe de la version 1 à la version 2, pas l'inverse. Le core refuse de signer avec une clé P-256 après une tête v2 (`core.audit.signing_key` est nommée dans l'erreur ; la chaîne n'est pas déclarée rompue). Le vérificateur signale une tête v1 après une tête v2 : `AUD-E029`. Sans cette règle, une clé P-256 cassée suffirait à poursuivre la chaîne.

4. **La clé est annoncée dans la chaîne en huit champs**, `hybrid_public_1` à `hybrid_public_8` (256 octets, le dernier plus court), dans `audit.signing_started` et `audit.epoch_started`, à la place de `p256_public`. Élargir les champs aurait changé le format des enregistrements pour un seul usage ; n'annoncer qu'un condensat aurait empêché le core de contrôler une tête signée par la clé précédente.

5. **Rien n'est imposé.** Une installation neuve reçoit une clé hybride (guide). Une installation existante continue avec sa clé P-256, avec un avertissement à chaque démarrage (`audit.signing_classical`). La refuser en production aurait bloqué la mise à jour.

6. **Base** : la migration 47 admet les têtes de 3 499 octets. Son retour refuse s'il en existe une : l'ancienne version ne saurait ni la lire, ni poursuivre la chaîne. Jusqu'au changement de clé, le retour arrière d'une mise à jour reste donc entier.

7. **CEF** : une valeur admet 4 000 caractères au plus dans ces champs. Le texte d'une tête v2 est réparti entre `cs2` (`SignedHead`, 3 600 caractères) et `cs3` (`SignedHeadEnd`), à recoller. OCSF la porte entière.

8. **Le coffre tire sa clé lui-même**, scellée sous la clé maîtresse : il n'y a pas de fichier à remplacer. Un coffre neuf reçoit une clé hybride à sa première ouverture. Un coffre existant garde sa clé P-256, avec un avertissement à chaque ouverture (`vault.journal_signing_classical`), jusqu'à `ostena vault audit upgrade-key`, coffre ouvert. La nouvelle clé, son annonce (`audit.signing_started`, avec l'uid de l'appelant) et la première tête v2, qui contrôle la dernière tête de l'ancienne clé, sont écrites dans **une seule transaction** : pas d'enregistrement, pas de changement. L'ancienne clé est effacée. La forme scellée est liée à sa sorte : une clé P-256 remise dans la base n'ouvre pas à la place de l'hybride, et une clé P-256 après une tête v2 est une rupture (`VLT-E029`). Le rôle du service ne peut remplacer la moitié publique que dans ce sens, une fois : un déclencheur de la base refuse tout autre changement. La migration 10 du coffre et son retour suivent la règle du point 6.

## Conséquences

- **L'auditeur doit recevoir la nouvelle clé publique** par le même canal sûr que la première, et garder l'ancienne pour les têtes d'avant.
- **Limite** : la double signature ne protège que ce qu'elle couvre. Les têtes v1 déjà signées restent en ECDSA seul ; en revanche la première tête v2 couvre toute la chaîne qui la précède, par chaînage des hash (SHA-256). Un attaquant quantique qui a l'ancienne clé pourrait encore tronquer la chaîne **au point de bascule** et la poursuivre en v1 : il faut une tête v2 gardée ailleurs pour le voir (`AUD-E013`). D'où la consigne : en relever une le jour du changement, et ne plus donner l'ancienne clé pour vérifier ce qui suit.
- Une version d'`ostena` antérieure refuse une tête v2 (`AUD-E002`) : l'auditeur vérifie avec la version en service.
- Taille : au rythme par défaut (une tête toutes les 5 minutes au repos, une par minute en activité), 1 à 5 Mio par jour dans la base au lieu de 0,05 à 0,3. Un message syslog reste sous 8 192 octets.
- L'horodatage RFC 3161 et sa signature ECDSA dépendent de l'autorité du site : ils ne changent pas.
- Preuves : `crates/ostena-audit` (formes, bascule, retour refusé, graines de fuzz en v2), `crates/ostena-core/tests/audit.rs` (`a_chain_goes_hybrid_and_never_back`), `crates/ostena-cli/tests/audit.rs` (binaire réel, deux clés publiques), `crates/ostena-vault/tests/journal.rs` (`a_former_signing_key_is_replaced_once`). Le guide d'installation et le laboratoire Docker utilisent une clé hybride, l'essai du portail garde une clé P-256 : la CI joue les deux.
