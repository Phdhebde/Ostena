# ADR-0043 : Sauvegarde et restauration

- **Statut** : Proposé
- **Date** : 2026-12-24
- **Complète** : ADR-0011 (base du core), ADR-0012 et ADR-0034 (chaîne d'audit), ADR-0038 (coffre-fort)

## Contexte

La documentation demandait des sauvegardes chiffrées et laissait l'outil au choix. Trois manques :

- une sauvegarde lisible depuis la machine sauvegardée, ou depuis le serveur de stockage, donne à qui les compromet tout l'historique du bastion ;
- une base restaurée finit plus tôt que les têtes signées gardées ailleurs : c'est exactement ce que montre une chaîne tronquée (`AUD-E013`). L'auditeur ne pouvait pas les distinguer ;
- le coffre ne sait pas que sa base est ancienne : des mots de passe ont pu tourner depuis.

## Décision

1. **Une clé de récupération hors ligne.** `ostena backup key-new` la tire sur le poste de la cérémonie. Les machines n'ont que sa moitié publique. L'enveloppe est celle du coffre (P-256 et ML-KEM-768, ADR-0009), le contenu est en AES-256-GCM par morceaux, sous une clé tirée pour chaque fichier : morceaux déplacés, retirés ou fichier tronqué sont refusés. Tout est dans `ostena_crypto::backup`.

2. **La clé de récupération ne voyage pas.** `ostena backup unlock` lit l'en-tête sur le poste et rend la clé de **cette** sauvegarde. La machine qui restaure n'ouvre qu'elle.

3. **`pg_dump` et `pg_restore`, en flux.** `ostena core backup create` et `ostena vault backup create` tournent sous le compte des migrations, par le socket Unix seulement, et chiffrent la sortie de `pg_dump` à mesure : jamais de clair sur le disque. Un instantané partagé (`pg_export_snapshot`) fait que la fin de chaîne annoncée est exactement celle du contenu. Une sauvegarde physique ou continue (PITR) reste possible à côté ; elle n'est pas fournie. Aucune dépendance Rust ajoutée ; les outils sont ceux du paquet client de PostgreSQL, déjà installé avec le serveur.

4. **Le SHA-256 est exigé à la restauration.** Le chiffrement vers une clé publique ne prouve pas l'origine : qui a cette clé peut fabriquer une sauvegarde, et une sauvegarde s'exécute avec les droits du propriétaire de la base. L'empreinte part donc par une autre voie : `backup.created`, dans le journal du système et, pour le core, dans sa chaîne. Une signature par la machine n'apporterait rien contre elle-même, et ferait sortir une clé de plus.

5. **Vérifier, puis restaurer, dans une base vide.** Le fichier entier est contrôlé avant de toucher à la base, puis relu par le même descripteur. `pg_restore` travaille en une transaction. Une base non vide est refusée : rien n'est jamais remplacé.

6. **La restauration s'inscrit dans la chaîne.** `audit.restored` (identifiant, SHA-256, date de la sauvegarde, dernier enregistrement) suit immédiatement la fin restaurée, qui doit être celle annoncée ; aucune époque nouvelle n'est ouverte, la chaîne continue. `ostena backup check-chain` compare ensuite un export aux têtes gardées ailleurs. Une tête perdue est **expliquée** si une restauration occupe un numéro inférieur ou égal, est datée d'après elle, et porte un SHA-256 **que l'auditeur donne** ; sinon c'est une troncature. Sans cette dernière condition, un administrateur de la base pourrait écrire lui-même l'enregistrement qui l'excuse. `ostena audit verify` ne change pas.

7. **Conservation** : `--keep-days` (30 par défaut), sans jamais retirer la dernière. Les minuteries systemd sont livrées désactivées : elles demandent la clé publique.

## Conséquences

- Perdre la clé de récupération, c'est perdre les sauvegardes : deux supports, deux lieux.
- **Limite** : la création d'une sauvegarde du coffre n'est pas dans son journal scellé, seulement dans celui du système. Le service en marche refuse un enregistrement qu'il n'a pas écrit, et le compte des migrations n'a pas accès à son socket.
- **Limite** : les clés, les enregistrements et les configurations restent à sauvegarder à part.
- **Limite** : une base distante (TCP) n'est pas prise en charge.
- Une restauration ressuscite ce qui a été révoqué ou effacé depuis : le guide donne la liste à refaire. La durée des copies prolonge l'effacement (ADR-0033).
- Le coffre restauré se contrôle par `ostena vault rotation check --all` : un mot de passe changé depuis devient un incident.
- Preuves : `crates/ostena-cli/tests/backup.rs` (binaire réel, base perdue puis restaurée, troncature distinguée) et le job `backup`, qui joue le [guide](../exploitation/sauvegarde.md).
