# ADR-0033 : Conservation et purge

- **Statut** : Accepté (décision du mainteneur du projet du 2026-12-07 : refus de démarrer en production sans durées de conservation ; durées suggérées)
  - PR R3 (jalon M3, lot RGPD, écart E1) : `[core.retention]`, `CFG-P034`, purge des enregistrements et des tables opérationnelles, `recording.purged` reconnu par `ostena audit verify --transcripts`, gel pour contentieux, migration 20.
  - PR R4 : purge de la chaîne d'audit par époques (ADR-0034), qui applique `audit_days`.
  - PR R5b (ADR-0035) : la purge détruit aussi la clé enveloppée d'un enregistrement chiffré, dans la transaction de `recording.purged` (`crypto_erased = true`) : effacement cryptographique de toutes les copies du fichier.
  - Amendement du 2026-12-22 : purge des demandes d'accès (§ 4), migration 30.
  - Amendement du 2026-12-22 (R11, décision du mainteneur du projet) : effacement des comptes (§ 7), `accounts_days`, `ostena core user erase`, facteurs supprimés à la désactivation, `user.erased`, `user.factors_erased`, `CFG-W002`, migration 31.
  - Amendement du 2026-12-23 (jalon M4, PR 3, ADR-0039) : approbations et ticket d'une demande (§ 4, 5 et 7), migration 34.
  - Amendement du 2026-12-23 (jalon M4, PR 4, ADR-0040) : historique des droits (§ 4 et 7), migration 35.
  - Amendement du 2026-12-24 (jalon M4, PR 17, ADR-0040, section 10) : campagnes de revue et derniers usages (§ 4 et 7), migration 39.
  - Amendement du 2026-12-24 (jalon M4, PR 13b, ADR-0041) : la purge porte sur tous les fichiers d'un enregistrement repris, et sur leurs états (§ 4), migration 44.
  - Amendement du 2026-12-24 (jalon M4, PR 23, ADR-0036) : l'effacement supprime aussi les noms de la personne derrière la chaîne d'audit (§ 7), migration 45.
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

Section `[core.retention]`, quatre durées en jours, **toutes obligatoires** quand la section est présente : une durée est un choix du responsable de traitement, jamais une valeur par défaut du produit.

| Champ | Point de départ | Bornes |
|---|---|---|
| `recordings_days` | scellement du transcript ou de l'enregistrement | 1 à 1095 |
| `sessions_days` | fin de la session (fermeture, ou ouverture plus durée maximale si elle n'a pas été fermée), échéance du grant ou de la session de connexion | 1 à 1095 |
| `audit_days` | enregistrement de la chaîne | 30 à 3650, et au moins `recordings_days` et `sessions_days` |
| `accounts_days` (amendement du 2026-12-22) | désactivation du compte (`disabled_at`) | 1 à 3650 |

`audit_days` est au moins la plus longue des deux autres durées : la chaîne prouve les sessions et scelle les enregistrements, elle ne doit pas disparaître avant ce qu'elle prouve. Hors bornes : `CFG-V012`.

`accounts_days` plus court qu'`audit_days` n'est pas refusé, mais signalé à chaque démarrage (`CFG-W002`, `config.warning`) : les enregistrements de la chaîne qui ne portent que l'UUID de la personne ne se relient alors plus à un nom par la base.

**Production** : sans `[core.retention]`, le core refuse de démarrer (`CFG-P034`), comme les commandes d'administration qui valident la configuration. **Développement** : valeurs courtes (7 jours pour les enregistrements, les sessions et les comptes, 30 pour la chaîne), journalisées et écrites dans l'audit (`config.waiver`) à chaque démarrage.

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
4. les **demandes d'accès** (`access_request`, ADR-0031) terminées avant la limite, avec leurs motifs, leur numéro de ticket, toutes leurs approbations (`access_request_approval`, ADR-0039) et la règle née de la dernière. La fin est le refus, l'annulation, l'expiration ou, pour une demande approuvée, la fin de sa plage. Une demande reste tant qu'un grant émis sous sa règle existe : une session non purgée, ou gelée, garde ainsi le motif qui l'a permise ;
5. l'**historique des droits** (`access_history`, ADR-0040) : son début avance à la limite, première instruction du lot, et la base supprime les appartenances, rôles, désactivations, fuseaux et exigences terminés avant (compteur `purged_history`). Il suit `sessions_days` parce que ses réponses citent les demandes et les règles du point 4, purgées à ce terme. La règle d'une approbation ne part jamais avant que l'historique ne couvre plus sa plage ;
6. les **campagnes de revue** (`review_campaign`, ADR-0040, section 10) closes avant la limite, avec leurs listes et leurs décisions (compteur `purged_reviews`). Les suspensions qu'elles laissent restent avec la règle, comme le jour du dernier usage (`right_activity`).
7. les **accès d'urgence** (`emergency_access`, ADR-0039, section 11) terminés avant la limite **et revus**, avec leur motif, leur ticket, leur revue et la règle née de l'ouverture, une fois sans grant (compteur `purged_emergencies`). Tant que la revue n'est pas faite, l'accès, ses sessions et leurs enregistrements restent, au-delà des durées de `[core.retention]` : c'est la matière de la revue. L'alerte quotidienne `emergency.review_overdue` borne cette attente en pratique.

Une session d'accès dont l'enregistrement n'est pas encore purgé (`sessions_days` plus court que `recordings_days`, ou core sans `[core.ssh]` qui ne peut pas retirer le fichier) est gardée : la ligne est l'index du fichier.

Droits (ADR-0011) : la migration 20 accorde `DELETE` au rôle `ostena_app` sur `access_session`, `access_grant`, `login_session`, `web_session` et `session_transcript`, qui ne sont pas la preuve des sessions (la chaîne l'est). La migration 30 y ajoute `access_request` et `access_rule` ; un déclencheur refuse la suppression d'une règle qui n'est pas née d'une approbation, ou dont la plage n'est pas finie : les règles d'un administrateur se révoquent, elles ne s'effacent pas. `audit_record` et `audit_head` gardent l'insertion seule : la purge ne les touche pas.

### 5. Gel pour contentieux

`ostena core retention hold add <session> --reason <motif>`, `hold remove <session> --reason <motif>`, `hold list`. Le motif est obligatoire (10 à 256 caractères, sans caractère de contrôle). Une session d'accès gelée garde son enregistrement, sa ligne, son grant, sa session de connexion la demande approuvée sous laquelle elle a été ouverte, le compte de son utilisateur et celui de chaque approbateur, tant que le gel existe. L'ajout et le retrait écrivent `retention.hold_added` et `retention.hold_removed` (accordants, acteur le compte de la base, avec le motif) ; la table `retention_hold` garde le motif, l'heure et l'auteur. Geler une session dont l'enregistrement est déjà purgé est permis (les lignes restent) et la commande le dit.

Le verrou consultatif partagé entre la purge et les gels garantit qu'un gel validé avant un lot est vu par ce lot, et qu'un lot en cours finit avant qu'un gel soit posé.

### 6. Hors du périmètre

- La chaîne d'audit n'est pas purgée ici : `audit_days` est validé et documenté, sa purge vient avec les époques (ADR-0034, PR R4), sous le compte propriétaire de la base.
- Les copies hors du bastion (export SIEM, sauvegardes, exports `ostena core audit export`) suivent leurs propres durées, fixées par l'exploitant (écart E9, PR R7).

### 7. Effacement des comptes (amendement du 2026-12-22)

Jusqu'ici, un compte désactivé gardait sans limite sa fiche, l'empreinte de son mot de passe, son secret TOTP, ses clés WebAuthn, ses rôles, ses groupes et ses droits.

**À la désactivation, les facteurs partent.** `ostena core user disable`, la synchronisation LDAPS et la connexion fédérée suppriment l'empreinte du mot de passe, le secret TOTP et les clés WebAuthn dans la transaction de la désactivation (`user.factors_erased`, champ `factors`). Un compte réactivé par sa source n'a plus de second facteur : sa connexion est refusée jusqu'à un nouvel enrôlement. Restent utilisables les seconds facteurs qui ne sont pas dans le bastion (RADIUS, authentification forte attestée par le fournisseur). Les compteurs d'échecs et le verrouillage restent jusqu'à l'effacement. Un compte désactivé ne reçoit plus ni mot de passe ni TOTP.

**Trois jours de doute quand la source se tait.** La synchronisation désactive tout compte que l'annuaire ne montre plus. Une base de recherche déplacée, une réplique vide, un droit de lecture perdu ou un groupe vidé par erreur désactivent ainsi tout le monde à la fois ; quelqu'un qui peut verrouiller des comptes dans l'annuaire a le même effet. Supprimer aussitôt les facteurs rendrait cet incident irréversible : tous les administrateurs seraient à réenrôler, au moment où ils ont besoin du bastion. La règle distingue donc :

| Ce que dit la source | Compte et sessions | Facteurs |
|---|---|---|
| compte désactivé ou expiré ; `ostena core user disable` | désactivé, sessions coupées aussitôt | supprimés dans la même transaction |
| compte absent, verrouillé, ou sorti des groupes admis | désactivé, sessions coupées aussitôt | supprimés par la passe horaire **72 heures** après, sauf si la source le montre de nouveau entre-temps |

Les 72 heures couvrent une fin de semaine. Pendant ce délai, le compte est inactif et ses facteurs ne servent à rien. La passe horaire supprime aussi les facteurs des comptes désactivés avant la migration 31 : tout de suite pour ceux d'un administrateur du bastion, 72 heures après la migration pour ceux que leur source avait désactivés.

**À l'échéance, ou sur commande, le compte est effacé.** La passe horaire efface les comptes désactivés depuis plus de `accounts_days` ; `ostena core user erase <nom> --reason <motif>` le fait sans attendre. Dans une transaction, sous le verrou de la purge :

1. la fiche est réduite à son UUID : nom remplacé par l'UUID, nom d'affichage « compte effacé », source, identifiant externe, DN et dates effacés (`erased_at`) ;
2. facteurs, rôles, groupes, autorisations de poste, sessions du portail et flux de fournisseur d'identité sont supprimés, le motif de révocation des sessions de connexion aussi ;
3. droits, règles et demandes sont supprimés. Ceux sous lesquels un grant encore gardé a été émis restent, révoqués ; leurs motifs, et ceux des décisions prises par la personne, deviennent « motif effacé avec le compte », y compris ceux de ses approbations et des approbations de ses demandes ; le numéro de ticket de ses demandes est retiré (migration 34) ;
4. **`user.erased`** (accordant) est écrit : UUID, origine (`retention` ou `command`), jamais le nom.

La fiche vide n'existe que parce que des sessions, des grants ou des décisions encore gardés la désignent ; elle est supprimée dès que plus rien ne le fait (au plus tard avec `sessions_days`). Le nom est libre aussitôt : une personne de même nom reçoit un nouvel UUID, sans aucun lien avec l'ancien compte.

**Chaîne d'audit** (ADR-0036). La chaîne ne porte que des références aux noms, comptes, adresses et motifs. Ce qui les ouvre pour cette personne est supprimé dans la même transaction : elle n'est plus nommable depuis la chaîne ni ses exports. Les enregistrements antérieurs à la migration 45 gardent leurs noms en clair jusqu'au retrait de leur époque.

**Historique des droits** (ADR-0040). Les groupes, rôles et désactivations passés de la personne partent dans la même transaction. Une réponse sur un instant antérieur signale que des personnes peuvent manquer, sans dire lesquelles.

**Revue des droits** (ADR-0040, section 10). Les lignes de campagne, suspensions, derniers usages et signalements de la personne partent dans la même transaction. Ses décisions sur les droits d'autres personnes gardent son UUID jusqu'à la purge de la campagne ; sa fiche vide reste jusque-là. Un relecteur nommé effacé n'ouvre pas la campagne aux autres.

**Refus.** Un compte n'est pas effacé :

- tant qu'il est actif ;
- tant qu'une session gelée pour contentieux est la sienne, ou a été ouverte sous une demande qu'il a décidée ou approuvée ;
- tant que sa source peut encore le présenter comme actif : elle le recréerait, actif, alors qu'un administrateur l'avait bloqué. La synchronisation note depuis quand la source le refuse (`source_gone_at`, 72 heures plus tard en cas de doute). Une source qui n'est pas un annuaire synchronisé (fournisseur OIDC ou SAML, source retirée de la configuration) ne dit rien entre deux connexions : son silence pendant `accounts_days` en tient lieu.

**Motif de la commande.** Obligatoire (10 à 256 caractères), il n'est gardé nulle part : la chaîne a sa longueur et son empreinte à clé (`reason_hmac`, `kid`), HMAC-SHA-256 sous `core.ssh.command_mac_key`, domaine `ostena/erasure-reason/v1`, liée à l'UUID du compte. L'administrateur le note dans son registre, et l'empreinte permet de vérifier ce qu'il a noté. Sans `[core.ssh]`, seule la longueur est écrite.

**Droits** (migration 31) : `DELETE` sur `app_user`, `user_credential`, `webauthn_credential` et `access_right`, `UPDATE (reason)` sur `access_request`, chacun borné par un déclencheur. Le rôle du service ne peut vider qu'un compte désactivé et non gelé, ne supprime qu'une fiche déjà vidée, ne modifie plus une fiche vidée, ne supprime pas les facteurs d'un compte actif ni les droits d'un compte non effacé. La migration descendante garde les fiches vidées ; la remontée les reconnaît.

**Ce que l'effacement ne touche pas** :

- les enregistrements d'audit antérieurs à la migration 45, qui gardent le nom en clair jusqu'au retrait de leur époque (ADR-0034, ADR-0036) ;
- les enregistrements des sessions, soumis à `recordings_days` ;
- les noms de comptes cibles (`target_account.name`, `access_grant.account`), qui peuvent être nominatifs : ce sont des comptes des systèmes administrés ;
- le texte libre écrit par d'autres (motif d'un gel, motif et numéro de ticket de la demande d'un collègue) ;
- le nom du compte du système d'exploitation d'un administrateur qui a lancé une commande (`created_by`, `granted_by`, `revoked_by`) ;
- les copies hors du bastion (§ 6).

## Conséquences

- Un déploiement en production ne démarre pas sans durées choisies ; une mise à jour exige d'ajouter la section avant `ostena core run` (et avant `ostena core migrate`, qui valide la même configuration).
- Les enregistrements disparaissent du disque à échéance sans affaiblir la vérification : l'absence d'un fichier purgé est prouvée par la chaîne, celle d'un fichier supprimé à la main reste une rupture.
- Le rôle du service peut supprimer des lignes opérationnelles : un compte du service compromis pourrait effacer des sessions de ces tables, mais pas leurs enregistrements `access.session_opened`, `transcript.sealed` ni `recording.purged` de la chaîne, ni contourner l'enregistrement accordant écrit avant chaque retrait de fichier.
- La passe horaire est bornée (lots de 500, une transaction par lot) ; elle ne touche pas aux chemins des sessions et n'ajoute aucune latence.
- Nouveaux événements : `recording.purged`, `retention.purged`, `retention.hold_added`, `retention.hold_removed` ; nouveaux codes : `CFG-P034`, `AUD-W010`, `AUD-W011`.
- Amendement du 2026-12-22 : `accounts_days` est obligatoire ; une mise à jour l'ajoute à `[core.retention]` **avant** `ostena core migrate`, sinon la configuration est refusée. La première passe après la mise à jour supprime les facteurs des comptes déjà désactivés et efface ceux qui le sont depuis plus de `accounts_days`. Une personne désactivée puis réactivée s'enrôle de nouveau. Nouveaux événements : `user.factors_erased` (protecteur à la désactivation, accordant dans la passe horaire), `user.erased` ; nouveau code : `CFG-W002`.
