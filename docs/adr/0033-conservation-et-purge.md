# ADR-0033 : Conservation et purge

- **Statut** : Accepté (décision du mainteneur du projet du 2026-12-07 : refus de démarrer en production sans durées de conservation ; durées suggérées)
  - PR R3 (jalon M3, lot RGPD, écart E1) : `[core.retention]`, `CFG-P034`, purge des enregistrements et des tables opérationnelles, `recording.purged` reconnu par `ostena audit verify --transcripts`, gel pour contentieux, migration 20.
  - PR R4 : purge de la chaîne d'audit par époques (ADR-0034), qui applique `audit_days`.
  - PR R5b (ADR-0035) : la purge détruit aussi la clé enveloppée d'un enregistrement chiffré, dans la transaction de `recording.purged` (`crypto_erased = true`) : effacement cryptographique de toutes les copies du fichier.
  - Amendement du 2026-12-22 : purge des demandes d'accès (§ 4), migration 30.
- **Date** : 2026-12-07
- **Complète** : ADR-0011 (rôles séparés de la base), ADR-0012 (chaîne d'audit, stockage en ajout seul), ADR-0016 (transcripts), ADR-0023 (enregistrements RDP)

## Contexte

Un bastion qui enregistre les sessions des administrateurs traite des données personnelles : qui s'est connecté, d'où, quand, vers quelle cible, et l'image ou le texte de ce qu'il a fait. Le RGPD (art. 5, 1, e) impose une durée de conservation limitée et choisie par le responsable de traitement ; l'art. 25 demande que le produit l'y pousse par défaut. L'évaluation de la branche `dev` du 2026-12-01 (écart E1 du lot RGPD du plan M3) constate :

- aucune durée de conservation n'existe dans la configuration ;
- les transcripts et enregistrements ne sont jamais supprimés : la procédure manuelle (`chattr -i` puis `rm`) laisse une absence que `ostena audit verify --transcripts` signale comme une rupture (`AUD-E017`) ;
- les tables opérationnelles (`access_session`, `access_grant`, `login_session`, `web_session`, `session_transcript`) ne sont jamais purgées ; seuls les flux SSO, les rejeux d'assertions et les autorisations de poste échus l'étaient déjà ;
- la chaîne d'audit est en ajout seul, sans rotation (traité par l'ADR-0034, époques).

Contraintes : la preuve d'intégrité ne doit pas s'affaiblir (une suppression doit rester distinguable d'une altération) ; le rôle du service n'obtient aucun droit de suppression sur la chaîne d'audit (ADR-0011, amendement des rôles séparés) ; une session visée par un contentieux doit pouvoir être conservée au-delà de sa durée.

## Décision

### 1. Configuration

Section `[core.retention]`, trois durées en jours, **toutes obligatoires** quand la section est présente : une durée est un choix du responsable de traitement, jamais une valeur par défaut du produit.

| Champ | Point de départ | Bornes |
|---|---|---|
| `recordings_days` | scellement du transcript ou de l'enregistrement | 1 à 1095 |
| `sessions_days` | fin de la session (fermeture, ou ouverture plus durée maximale si elle n'a pas été fermée), échéance du grant ou de la session de connexion | 1 à 1095 |
| `audit_days` | enregistrement de la chaîne | 30 à 3650, et au moins `recordings_days` et `sessions_days` |

`audit_days` est au moins la plus longue des deux autres durées : la chaîne prouve les sessions et scelle les enregistrements, elle ne doit pas disparaître avant ce qu'elle prouve. Hors bornes : `CFG-V012`.

**Production** : sans `[core.retention]`, le core refuse de démarrer (`CFG-P034`), comme les commandes d'administration qui valident la configuration. **Développement** : valeurs courtes (7 jours pour les enregistrements et les sessions, 30 pour la chaîne), journalisées et écrites dans l'audit (`config.waiver`) à chaque démarrage.

La documentation d'exploitation suggère **180 jours** (6 mois) pour les enregistrements et **365 jours** (1 an) pour le journal et les sessions, borne haute de la recommandation de la CNIL sur la journalisation. Ce sont des suggestions : le responsable de traitement fixe et justifie ses durées dans son registre.

### 2. Purge des enregistrements

Une tâche du core passe toutes les heures (la première une heure après le démarrage). Par lots de 500, dans une transaction qui prend un verrou consultatif partagé avec les gels :

1. chaque transcript ou enregistrement scellé (`sealed` ou `incomplete`) dont le scellement précède `maintenant - recordings_days`, et dont la session n'est pas gelée, est marqué purgé (`purged_at`) ;
2. pour chacun qui a un fichier, un enregistrement **`recording.purged`** est écrit dans la même transaction (accordant) : session, taille et SHA-256 du sceau, format (`mkv`, absent pour asciicast comme dans `transcript.sealed`), limite (`purged_before`) et durée (`retention_days`). Il scelle la suppression : identifiant, empreinte, date (celle de l'enregistrement) ;
3. après la validation, le fichier est retiré du stockage en ajout seul : l'attribut immuable est levé (`CAP_LINUX_IMMUTABLE`, déjà accordée au service pour le poser), le fichier supprimé, le répertoire synchronisé ; `removed_at` est alors renseigné.

L'enregistrement d'audit vient **avant** la suppression : un fichier n'est jamais absent sans le sceau de son retrait. Une suppression qui échoue (droits, système de fichiers) laisse la ligne purgée sans `removed_at` ; la passe suivante reprend le fichier (`retention.remove_failed` dans le journal en attendant). Un transcript sans fichier (incomplet, jamais créé) est marqué purgé sans enregistrement d'audit : il n'y a rien à sceller.

Le lecteur du portail et la liste des sessions ne proposent plus un enregistrement purgé.

### 3. Vérification hors ligne

`ostena audit verify --transcripts` lit les `recording.purged` de l'export. Un fichier scellé et absent du répertoire :

- n'est **pas une rupture** si un `recording.purged` **postérieur au sceau** nomme la même session, le même format et la même empreinte (taille et SHA-256) ; il est compté (« Transcripts purgés à échéance ») ; si cet enregistrement n'est pas encore couvert par une tête signée, `AUD-W010` ;
- **reste une rupture** (`AUD-E017`) sans un tel enregistrement : supprimé à la main, ou « purgé » sous une autre empreinte ou avant son sceau.

Un fichier purgé encore présent, intact, donne `AUD-W011` (suppression échouée ou pas encore faite) ; altéré, il reste `AUD-E018`. Un `recording.purged` mal formé n'excuse aucune absence : il est ignoré, et l'absence reste `AUD-E017`.

### 4. Purge des tables opérationnelles

Dans la même passe, par lots, avec le même verrou, et `retention.purged` (accordant, compteurs de sessions, grants, sessions de connexion et demandes d'accès supprimés, limite, durée) quand un lot a supprimé quelque chose :

1. les **sessions d'accès** finies avant `maintenant - sessions_days`, non gelées, dont l'enregistrement est retiré (`removed_at`) ou qui n'en ont pas, avec leur ligne `session_transcript` ;
2. les **grants** échus avant la limite qui n'ont pas (ou plus) de session ;
3. les **sessions de connexion** échues avant la limite qui n'ont plus de grant, avec leur session du portail (`web_session`) et leurs flux de fournisseur d'identité ;
4. les **demandes d'accès** (`access_request`, ADR-0031) terminées avant la limite, avec leurs motifs et la règle née de leur approbation. La fin est le refus, l'annulation, l'expiration ou, pour une demande approuvée, la fin de sa plage. Une demande reste tant qu'un grant émis sous sa règle existe : une session non purgée, ou gelée, garde ainsi le motif qui l'a permise.

Une session d'accès dont l'enregistrement n'est pas encore purgé (`sessions_days` plus court que `recordings_days`, ou core sans `[core.ssh]` qui ne peut pas retirer le fichier) est gardée : la ligne est l'index du fichier.

Droits (ADR-0011) : la migration 20 accorde `DELETE` au rôle `ostena_app` sur `access_session`, `access_grant`, `login_session`, `web_session` et `session_transcript`, qui ne sont pas la preuve des sessions (la chaîne l'est). La migration 30 y ajoute `access_request` et `access_rule` ; un déclencheur refuse la suppression d'une règle qui n'est pas née d'une approbation, ou dont la plage n'est pas finie : les règles d'un administrateur se révoquent, elles ne s'effacent pas. `audit_record` et `audit_head` gardent l'insertion seule : la purge ne les touche pas.

### 5. Gel pour contentieux

`ostena core retention hold add <session> --reason <motif>`, `hold remove <session> --reason <motif>`, `hold list`. Le motif est obligatoire (10 à 256 caractères, sans caractère de contrôle). Une session d'accès gelée garde son enregistrement, sa ligne, son grant, sa session de connexion et la demande approuvée sous laquelle elle a été ouverte tant que le gel existe. L'ajout et le retrait écrivent `retention.hold_added` et `retention.hold_removed` (accordants, acteur le compte de la base, avec le motif) ; la table `retention_hold` garde le motif, l'heure et l'auteur. Geler une session dont l'enregistrement est déjà purgé est permis (les lignes restent) et la commande le dit.

Le verrou consultatif partagé entre la purge et les gels garantit qu'un gel validé avant un lot est vu par ce lot, et qu'un lot en cours finit avant qu'un gel soit posé.

### 6. Hors du périmètre

- La chaîne d'audit n'est pas purgée ici : `audit_days` est validé et documenté, sa purge vient avec les époques (ADR-0034, PR R4), sous le compte propriétaire de la base.
- Les copies hors du bastion (export SIEM, sauvegardes, exports `ostena core audit export`) suivent leurs propres durées, fixées par l'exploitant (écart E9, PR R7).

## Conséquences

- Un déploiement en production ne démarre pas sans durées choisies ; une mise à jour exige d'ajouter la section avant `ostena core run` (et avant `ostena core migrate`, qui valide la même configuration).
- Les enregistrements disparaissent du disque à échéance sans affaiblir la vérification : l'absence d'un fichier purgé est prouvée par la chaîne, celle d'un fichier supprimé à la main reste une rupture.
- Le rôle du service peut supprimer des lignes opérationnelles : un compte du service compromis pourrait effacer des sessions de ces tables, mais pas leurs enregistrements `access.session_opened`, `transcript.sealed` ni `recording.purged` de la chaîne, ni contourner l'enregistrement accordant écrit avant chaque retrait de fichier.
- La passe horaire est bornée (lots de 500, une transaction par lot) ; elle ne touche pas aux chemins des sessions et n'ajoute aucune latence.
- Nouveaux événements : `recording.purged`, `retention.purged`, `retention.hold_added`, `retention.hold_removed` ; nouveaux codes : `CFG-P034`, `AUD-W010`, `AUD-W011`.
