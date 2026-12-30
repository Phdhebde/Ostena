# Inventaire des données personnelles traitées par Ostena

> Ce n'est pas un avis juridique (voir le [README](README.md)). Les colonnes « base légale » et « destinataires » sont des suggestions à valider par le responsable de traitement.

Relevé sur la branche `dev` du 2026-12-22 : schéma PostgreSQL du core (`crates/ostena-core/migrations/`, migrations 1 à 31, et 45 pour les noms de la chaîne d'audit), journal du coffre (`crates/ostena-vault/migrations/`, migration 8), événements de la chaîne d'audit (`crates/ostena-audit/src/event.rs`), fichiers d'enregistrement ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md), [ADR-0029](../adr/0029-acces-vnc.md), [ADR-0030](../adr/0030-applications-web-par-proxy-isole.md)) et données de l'agent ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), [ADR-0016](../adr/0016-transcripts-des-sessions.md)).

## Légende

**Finalités** (une seule famille de traitement, voir le [registre](registre-des-traitements.md)) :

- **F1** contrôle d'accès : authentifier, autoriser et ouvrir les sessions d'administration ;
- **F2** traçabilité et preuve : journal d'audit scellé des connexions, décisions et actions d'administration ;
- **F3** enregistrement des sessions : image ou texte de ce que l'administrateur a vu, pour l'enquête après incident et la preuve ;
- **F4** gestion du dispositif : comptes, rôles, droits, demandes d'accès et leur approbation.

**Bases légales suggérées** (RGPD, art. 6) : **IL** intérêt légitime de l'organisme à sécuriser son système d'information (art. 6, 1, f), le plus souvent ; **OL** obligation légale (art. 6, 1, c), quand un texte impose la traçabilité des accès d'administration à l'organisme (opérateurs soumis à des obligations sectorielles de sécurité, par exemple) ; **CT** exécution du contrat (de travail ou de prestation) pour la seule gestion du compte. Le consentement n'est pas une base adaptée dans une relation de travail.

**Durées** : celles de `[core.retention]` ([ADR-0033](../adr/0033-conservation-et-purge.md)). Valeurs suggérées par la documentation d'exploitation : `recordings_days = 180`, `sessions_days = 365`, `audit_days = 365`, `accounts_days = 365`. Aucune n'a de valeur par défaut en production (`CFG-P034`) ; en développement seulement, 7 jours, et 30 pour la chaîne. `accounts_days` court à partir de la désactivation du compte ; un compte actif n'a pas de terme. La chaîne d'audit se retire par époques ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)) : un enregistrement reste entre `audit_days` et `audit_days` + `core.audit.epoch_days` (30 par défaut), plus le délai de la minuterie de retrait. Une session gelée pour contentieux (`ostena core retention hold add`) est gardée, avec son enregistrement, l'époque qui la nomme et les comptes de son utilisateur et de l'approbateur, tant que dure le gel.

**Destinataires** (rôles du bastion, [ADR-0022](../adr/0022-pdp-et-roles-d-administration.md)) : **P** la personne elle-même (portail, « Mes sessions », export de ses données) ; **AU** rôle `audit` (chaîne, sessions, enregistrements, export par personne) ; **AD** rôle `admin` (utilisateurs, groupes, inventaire) ; **PO** rôle `policy` (règles, droits, approbation des demandes) ; **SYS** administrateurs du système du core et propriétaire de la base (accès technique à tout ce qui est en clair sur la machine en marche, y compris, avec la clé maîtresse chargée dans le service, aux enregistrements) ; **SIEM** collecteurs de `[[audit.outputs]]`, s'ils sont configurés ; **IDP** sources d'identités de l'organisme (annuaire LDAPS, fournisseur OIDC/SAML, serveur RADIUS), qui reçoivent l'identifiant présenté.

**Protection** : **LUKS** volume chiffré exigé par la documentation d'exploitation pour `/var/lib/ostena` et les données de PostgreSQL ([installation du core](../exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes)) ; **R5** chiffrement par enregistrement AES-256-GCM, clé par enregistrement enveloppée par `core.ssh.recording_key` ([ADR-0035](../adr/0035-chiffrement-des-enregistrements.md)) ; **HMAC** empreinte à clé (HMAC-SHA-256 sous `core.ssh.command_mac_key`) à la place du texte ; **H** empreinte (SHA-256) ou dérivation de mot de passe ; **AEAD** chiffré par une clé du core ; **clair** en clair dans la base, sous LUKS seulement.

## 1. Identité et comptes (base du core)

| Donnée | Table, champ | Finalité | Base | Durée par défaut | Destinataires | Protection |
|---|---|---|---|---|---|---|
| Identifiant interne | `app_user.id` (UUID) | F1, F2, F4 | IL, CT | `accounts_days` après la désactivation, puis seul dans une fiche vide tant qu'une session, un grant ou une décision gardés le désignent (`sessions_days`) | AD, AU, SYS | clair |
| Identifiant de connexion | `app_user.name` (`nom`, ou `source/nom` pour un annuaire ou un fournisseur) | F1, F4 | IL, CT | `accounts_days` après la désactivation, ou `ostena core user erase` | AD, AU, PO, SYS | clair |
| Nom d'affichage | `app_user.display_name` (1 à 128 caractères, saisi ou lu dans l'annuaire) | F4 | CT | `accounts_days` après la désactivation | AD, AU, PO, SYS | clair |
| État du compte | `app_user.state`, `disabled_at`, `directory_disabled`, `source_gone_at`, `created_at` | F1, F4 | CT | `accounts_days` après la désactivation | AD, AU, SYS | clair |
| Source et identifiant dans la source | `app_user.source`, `external_id` (objectGUID, entryUUID, `sub`, NameID persistant), `directory_dn`, `synced_at` | F1 | IL | `accounts_days` après la désactivation | AD, AU, SYS | clair |
| Annonce du fournisseur (SCIM) | `scim_user` : `user_name` entier (souvent une adresse de courriel), `departed_at`, `deleted_at` ; rien d'autre de ce que le fournisseur envoie n'est gardé | F1 | IL | avec la fiche : `accounts_days` après la désactivation, ou `ostena core user erase` | AU, SYS, et le client SCIM de la source | clair |
| Mot de passe local | `user_credential.password_hash` | F1 | IL | jusqu'à la désactivation (72 heures de plus si la source ne fait que se taire) | SYS | H (PBKDF2-SHA-256 salé, `ostena_crypto::password`) |
| Secret TOTP | `user_credential.totp_secret` | F1 | IL | jusqu'à la désactivation (même règle) | SYS | AEAD (AES-256-GCM sous `core.login.totp_key`, donnée associée : l'utilisateur) |
| Historique d'authentification | `user_credential.password_changed_at`, `totp_enrolled_at`, `failed_attempts`, `last_failure_at`, `locked_until`, `last_success_at` | F1 | IL | `accounts_days` après la désactivation (les deux premières dates partent avec les facteurs) | AD, AU, SYS | clair |
| Invitation | `user_invitation` : empreinte SHA-256 du jeton, secret TOTP à venir, `created_at`, `created_by`, `expires_at` | F1 | IL | jusqu'à son usage, la désactivation du compte, ou trois jours | SYS ; dates : AD | H (jeton) ; AEAD (secret TOTP) |
| Motif de désactivation | `app_user.disabled_reason` (256 caractères au plus, facultatif) | F4 | IL | jusqu'à la réactivation ou l'effacement du compte | AD, SYS | clair |
| Clés WebAuthn | `webauthn_credential` : `credential_id`, `public_key`, `name` (nom donné par la personne), `created_at`, `last_used_at` | F1 | IL | jusqu'à la désactivation du compte (même règle) ; une clé retirée par la personne est désactivée et reste jusque-là | SYS ; nom et dates : P, AU | clair (clés publiques) |
| Rôles d'administration | `user_role` : `role`, `granted_at`, `granted_by`, `accepted` (cumul accepté) | F4 | IL | jusqu'au retrait du rôle, ou l'effacement du compte | AD, AU, SYS | clair |
| Groupes | `user_group_member` : groupe, `source`, `added_at` | F1 | IL | jusqu'au retrait par la synchronisation ou l'administrateur, ou l'effacement du compte | AD, PO, AU, SYS | clair |
| Droits et règles (hors règles nées d'une approbation) | `access_right` (personne, compte cible, protocole, validité, taille maximale par fichier, `created_by`, `revoked_by`) ; `access_rule` qui nomme la personne ou son groupe | F1, F4 | IL | effacement du compte ; ceux d'un grant encore gardé partent avec lui. Une règle de groupe ne désigne personne et reste | PO, AD, AU, SYS | clair |
| Historique des droits | `access_history` : anciens groupes, anciens rôles et désactivations levées d'une personne (son UUID), avec début et fin ; et, sans personne désignée, groupes de comptes, fuseaux, exigences d'approbation | F2, F4 | IL | `sessions_days` après la fin de la période ; effacement du compte | AU (`ostena audit access-at`, tracé), SYS | clair (UUID) |
| Revue des droits | `review_item` : personne, règle ou droit, décision, date, **relecteur** (UUID) ; `review_reviewer` : relecteurs nommés ; `review_campaign` : portée, dates, `opened_by` | F2, F4 | IL | `sessions_days` après la fin de la campagne ; effacement du compte (les décisions d'un relecteur gardent son UUID jusqu'à la purge de la campagne) | PO (relecteurs de la campagne), AD, SYS | clair (UUID) |
| Droits suspendus | `right_suspension` : personne, règle ou droit, origine (relecteur, échéance, inutilisé), date | F1, F4 | IL | jusqu'au rétablissement, ou autant que la règle ; effacement du compte ; la période passée suit l'historique des droits | AD, SYS | clair (UUID) |
| Dernier usage d'un droit | `right_activity` : personne, règle ou droit, **jour** de la dernière session et de la dernière confirmation (ni heure, ni cible, ni nombre) ; `dormant_right` : date du signalement | F4 | IL | autant que la règle, au-delà de `sessions_days` (c'est l'objet : savoir qu'un droit ne sert plus) ; effacement du compte | PO (pendant une revue), AD, SYS | clair (UUID) |
| Demandes d'accès | `access_request` : demandeur, compte, protocole, plage, **motif** (10 à 500 caractères, texte libre), **numéro de ticket** (format fixé par l'organisme), décideur, **motif de la décision** ; `access_request_approval` : chaque approbateur (un ou deux), date, **motif de l'accord** | F4 | IL | `sessions_days` après la fin de la demande (refus, annulation, expiration, ou fin de la plage approuvée), avec la règle née de l'approbation, une fois sans grant ; à l'effacement du demandeur, supprimées, ou motifs et ticket effacés si un grant en dépend ; à l'effacement d'un approbateur, ses motifs effacés | P, PO, AU, SYS | clair en base ; HMAC dans la chaîne (`reason_hmac`, `ticket_hmac`) |
| Accès d'urgence | `emergency_access` : personne, compte, protocole, dates, **motif** (10 à 500 caractères, texte libre), **numéro de ticket**, réponse de l'outil de tickets, qui y a mis fin, **relecteur**, conclusion et **note de revue** (texte libre) | F2, F4 | IL | `sessions_days` après la fin, **jamais avant la revue** (rappelée chaque jour une fois en retard ; sessions et enregistrements gardés d'ici là, effacement du compte différé) ; à l'effacement de la personne, supprimés, ou motif et ticket effacés si un grant en dépend ; à l'effacement du relecteur, sa note effacée | P (dont l'identité du relecteur et sa note), PO, SYS ; outil de tickets de l'organisme si configuré (numéro, compte, ressource ; nom de la personne avec `send_requester` seulement) | clair en base ; HMAC dans la chaîne (`reason_hmac`, `ticket_hmac`) |

## 2. Connexions et sessions (base du core)

| Donnée | Table, champ | Finalité | Base | Durée par défaut | Destinataires | Protection |
|---|---|---|---|---|---|---|
| Session de connexion | `login_session` : personne, canal (`cli`, `web`), début, échéance (8 h au plus), révocation (`revoked_by`, `revocation_reason`), empreinte du certificat | F1 | IL | `sessions_days` après l'échéance, une fois sans grant | P, AU, SYS | clair (certificat en H) |
| Session du portail | `web_session` : **adresse source** (IPv4, ou préfixe /64 en IPv6), `authenticated_at`, `last_activity_at`, empreinte du cookie, source et sujet du fournisseur d'identité (`idp_subject`, `idp_session`) | F1 | IL | avec sa session de connexion | AU, SYS | cookie en H ; le reste clair |
| Autorisation de poste (`ostena login --device`) | `device_authorization` : **adresse du client** (`client_addr`), code utilisateur, personne qui approuve, dates | F1 | IL | supprimée par la demande d'autorisation suivante, une fois échue | SYS | code du poste en H |
| Adresse d'une demande d'accès | `access_grant.client_addr` : **adresse IP** d'où l'accès a été demandé ou repris, pour décider de nouveau d'une session en cours (ADR-0064) | F1 | IL | effacée à la fermeture de la session, ou dans les deux heures si aucune n'a suivi | SYS | clair |
| Destination d'alerte | `alert_destination` : **adresses e-mail** de l'expéditeur et des destinataires (20 au plus), identifiant du serveur de messagerie, date du dernier envoi (ADR-0066) | F1 | IL | jusqu'à sa suppression par un administrateur | AD, SYS | clair ; mot de passe, adresse d'un canal et clé en AEAD |
| Comptes à privilèges de l'annuaire | aucune table : mémoire du core seulement, à la demande d'un administrateur (identifiant, nom d'affichage, groupes directs, dates de dernière connexion et de mot de passe ; ADR-0067) | F4 | IL | trente minutes, ou l'arrêt du core | AD | jamais écrit ; l'audit n'en garde que le nombre |
| Flux SSO en cours | `federated_flow` : source, type, personne (WebAuthn), dates | F1 | IL | supprimés une heure après leur échéance, à la création d'un flux suivant, ou avec leur session de connexion | SYS | secret du navigateur en H |
| Grant | `access_grant` : session de connexion, droit, cible, compte, protocole, émission, consommation | F1, F2 | IL | `sessions_days` après l'échéance, une fois sans session | AU, SYS | clair |
| Session d'accès | `access_session` : ouverture, fermeture, raison de fin, octets dans chaque sens | F1, F2 | IL | `sessions_days` après la fin, une fois l'enregistrement retiré | P, AU, SYS | clair |
| Index de l'enregistrement | `session_transcript` : état, sceau (taille, SHA-256), empreinte de la commande `exec` (`command_hmac`, `command_len`), clé enveloppée (`wrapped_key`, `key_kid`) | F2, F3 | IL | avec sa session d'accès ; clé enveloppée détruite à la purge de l'enregistrement (`key_destroyed_at`) | AU, SYS | commande en HMAC ; clé en AEAD |
| Gel pour contentieux | `retention_hold` : session, **motif** (10 à 256 caractères), `held_at`, `held_by` | F2 | IL, OL | jusqu'au retrait du gel | AU, SYS | clair |

## 3. Enregistrements des sessions (fichiers du core)

Répertoire `core.ssh.transcripts_dir` (par exemple `/var/lib/ostena/transcripts`, mode 0700), un fichier par session, en ajout seul puis immuable (`core.audit.worm`). Finalité F3, base IL (ou OL). Durée : `recordings_days` après le scellement, puis purge scellée par `recording.purged` et effacement cryptographique. Destinataires : P (ses propres sessions, dans le portail), AU (toute session, motif obligatoire pour celle d'autrui), SYS (avec la clé maîtresse chargée dans le service). Protection : R5 en production (`CFG-P035`), LUKS.

| Protocole | Fichier, format | Contenu | Ce qui n'est **pas** enregistré |
|---|---|---|---|
| SSH | asciicast v2 ([ADR-0016](../adr/0016-transcripts-des-sessions.md)) | ce que le terminal affiche, avec l'instant ; en-tête : taille, instant, `command` d'un `exec` (en clair dans le fichier), titre `ostena <session>`, `TERM` ; pour un transfert (`sftp`, `scp`, `rsync`), le texte de la commande, les noms de fichiers, leur taille et leur empreinte SHA-256 (sauf `rsync`) ([ADR-0010](../adr/0010-acces-ssh-natif.md)) | les frappes ; le contenu des fichiers transférés |
| RDP | Matroska H.264 ([ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md)) | l'image de l'écran | clavier, souris, tactile, ni même leurs instants ; presse-papiers et lecteurs redirigés |
| VNC | Matroska H.264, profil VNC ([ADR-0029](../adr/0029-acces-vnc.md), § 10) | l'image de l'écran, 5 images par seconde au plus | clavier, souris |
| Applications web | journal `web-jsonl-v1` ([format](../formats/web-jsonl-v1.md)) | par requête : instant, origine, méthode, **chemin** (sans requête ni fragment), statut, volumes, durée, code de refus | corps, valeurs d'en-tête, cookies, contenu du formulaire de connexion |
| Applications web en navigateur isolé | Matroska, images JPEG ([format](../formats/mkv-web.md)) | l'image de la page, 2 par seconde au plus, les lignes du journal ci-dessus, et par fichier échangé : **nom**, sens, taille, empreinte | clavier, souris ; corps, valeurs d'en-tête, cookies ; contenu des fichiers et du presse-papiers |

Un enregistrement repris par un autre core a un fichier par reprise, sous les mêmes règles. Pendant la session, un fichier d'état chiffré (`<session>.state`, 168 octets) l'accompagne sur les deux nœuds : positions, et 3 octets au plus de la sortie du terminal ; il est supprimé une fois l'enregistrement scellé.

**Index de recherche** ([ADR-0046](../adr/0046-recherche-dans-l-historique.md)) : tables `search_passage` et `search_period` de la base du core. Empreintes à clé, tronquées, des mots affichés par les sessions SSH et des chemins des sessions web, avec l'identifiant de la session et l'instant ; aucun mot, aucun nom. Même finalité, même durée et même purge que l'enregistrement. Destinataires : P (ses sessions), AU (toutes, avec un motif).

L'écran enregistré peut montrer des données personnelles de **tiers** (clients, usagers, salariés) affichées par les systèmes administrés, et des secrets affichés. C'est la donnée la plus sensible du dispositif : voir le [modèle d'AIPD](modele-aipd.md).

## 4. Chaîne d'audit (base du core, puis exports)

Tables `audit_record` et `audit_head` : un enregistrement par événement, en insertion seule pour le service. Finalité F2, base IL (ou OL). Durée : `audit_days` par époques. Destinataires : AU (lecture, export), SYS, SIEM (copie, sans les noms par défaut), P (ses événements dans l'export par personne). Protection : intégrité (chaîne HMAC, têtes signées ECDSA P-256, horodatage RFC 3161 en option) ; confidentialité : LUKS.

Depuis la migration 45 ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)), la chaîne ne porte plus aucun nom : un texte qui désigne une personne y est une **référence** de 32 octets, et la table `audit_name` (§ 4 bis) garde ce qui l'ouvre. Les enregistrements antérieurs restent en clair jusqu'au retrait de leur époque.

Champs qui désignent ou décrivent une personne (noms des champs de `crates/ostena-audit/src/event.rs`, module `field` ; classement dans `names.rs`). D = désigne directement, I = indirectement, L = texte libre :

| Champ | Contenu | Événements typiques |
|---|---|---|
| acteur (`actor`) | I : UUID de l'utilisateur, en clair ; D : compte du système d'un administrateur, I : adresse d'un pair, **par référence** | tous |
| `user_id`, `login_session`, `access_session` | I : identifiants (UUID) de la personne et de ses sessions | `login.succeeded`, `access.session_opened`, `recording.viewed`… |
| `name`, `display_name` | D : identifiant de connexion et nom d'affichage, **par référence** ; en clair s'ils nomment une ressource, un groupe de passerelles ou un nœud | `user.created`, `login.succeeded`, `identity.user_provisioned` |
| `name_hmac`, `length` | pour un identifiant **inconnu** au refus de connexion : empreinte et longueur seulement | `login.refused` |
| `client_addr`, `peer_addr`, `source` | I : adresse IP du poste ou du pair, **par référence** ; le port est à part (`client_port`, `peer_port`), en clair | `login.succeeded`, `login.refused`, `recording.viewed` |
| `directory_dn`, `principal` | D : nom dans l'annuaire, principal Kerberos ou du fournisseur, **par référence** | `identity.*`, `login.federated` |
| `identity_source` | source d'identité, en clair | `identity.*`, `login.federated` |
| `account` | D : compte cible, souvent nominatif, **par référence** | `access.ssh_granted`, `access.session_opened` |
| `resource`, `host`, `user_group`, `destination`… | machines et objets de l'inventaire, en clair : évitez d'y mettre le nom d'une personne | `access.*`, `right.*` |
| `command_hmac`, `length` | empreinte de la commande d'un `exec` SSH, jamais son texte | `access.ssh_exec` |
| `reason_hmac` | empreinte du motif d'une demande d'accès, d'une décision ou d'un effacement | `access_request.*`, `emergency.opened`, `emergency.reviewed`, `user.erased` |
| `ticket_hmac`, `ticket_length` | empreinte et longueur du numéro de ticket d'une demande, jamais le numéro | `access_request.created`, `emergency.opened` |
| `emergency_access`, `verdict`, `ticket_check` | accès d'urgence, avis du relecteur, réponse de l'outil de tickets ; les personnes n'y sont que par leur UUID | `emergency.*`, `access.session_opened` |
| `earlier_approvers` | UUID des personnes qui ont accepté avant la dernière | `access_request.approved` |
| `factors`, `origin` | facteurs supprimés (`password`, `totp`, `webauthn`) ; origine d'un effacement (`retention`, `command`) ; la personne n'y est que par son UUID | `user.factors_erased`, `user.erased` |
| `reason` | L : motif de rejeu de la session d'autrui, motif d'un gel, raisons techniques de refus, **par référence** ; en clair si la valeur vient d'une liste du produit | `recording.viewed`, `retention.hold_added`, `retention.hold_removed` |
| `query_hmac`, `passages` | empreinte à clé des mots d'une recherche, jamais leur texte ; nombre d'extraits montrés | `recording.searched`, `recording.excerpt_shown` |
| `role` | rôle exercé (`audit`) pour le rejeu de la session d'autrui | `recording.viewed` |
| `sha256`, `size` | sceau d'un enregistrement ou d'un export par personne | `transcript.sealed`, `recording.purged`, `user.data_exported` |

### 4 bis. Noms de la chaîne (`audit_name`, base du core)

| Colonne | Contenu | Durée |
|---|---|---|
| `text` | nom, identifiant, DN, compte, adresse ou motif | jusqu'à l'effacement du compte de `subject`, au plus tard jusqu'au retrait de la dernière époque qui l'emploie |
| `subject` | UUID de la personne concernée ; vide si l'événement n'en désigne aucune | idem |
| `reference`, `salt` | ce qui lie le texte à la chaîne | idem |
| `first_seq`, `last_seq` | enregistrements qui l'emploient | idem |

Finalité F2, base IL (ou OL). Destinataires : AU (affichage, export `--names`), P (ses événements), SYS, SIEM seulement avec `siem_names`. Le service ne peut supprimer que les lignes d'un compte effacé.

### 4 ter. Journal du coffre (base du coffre, puis exports)

Le [coffre](../exploitation/coffre-fort.md) a sa propre base et sa propre chaîne (`audit_record`, `audit_head`), au même format, avec sa table `audit_name`. Finalité F2, base IL (ou OL).

| Donnée | Contenu | Événements typiques |
|---|---|---|
| acteur administrateur | `uid:<n>` du compte du système qui lance la commande (0 avec `sudo`), par référence | parts, fiches, clés, exports |
| acteur pair | adresse IP de qui présente un jeton d'appairage, par référence | `vault.peer_refused`, `vault.peer_enrolled` |
| `account` | compte cible de la fiche, souvent nominatif, par référence | `secret.released`, `secret.rotated`, `secret.shown` |
| `user_id` | UUID, donné par le core, de la personne à qui un mot de passe est montré | `secret.shown` |
| `access_session`, `checkout` | identifiants de la session ou de la demande, à rapprocher du journal du core | `secret.released`, `secret.shown` |
| motif (`reason`) | mots du produit seulement, en clair : aucun texte libre | `vault.entry_erased`, `vault.rotation_ordered` (aussi dans le journal du core, avec la personne qui a demandé et le compte cible) |

- **Durée** : **aucune limite automatique**. Ce journal n'a ni époques ni purge, et l'effacement d'un compte dans le core ne l'atteint pas. Seul le propriétaire du schéma du coffre peut supprimer des lignes d'`audit_name` ; l'organisme fixe la règle `[[à fixer]]`.
- **Destinataires** : administrateurs du coffre et de sa base ; auditeurs, par export. Rien ne part vers le SIEM.

## 5. Agent passerelle

L'agent n'a pas de base de données et n'écrit aucun enregistrement sur son disque ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md)).

| Donnée | Où | Durée | Protection |
|---|---|---|---|
| Flux d'enregistrement en transit | mémoire : tampon de 1 Mio (SSH) pendant la grâce de reconnexion (`[agent.ssh] reconnect_grace_secs`, 60 s par défaut, 300 au plus) ; files bornées en RDP (8 Mio) et VNC (16 Mio) | jusqu'à l'accusé du core | mémoire du processus ; tunnel mTLS |
| Bilans de fin de session (raison, octets, hôte final d'une ferme RDS) | `reports.queue`, file sur disque de 1 024 bilans au plus ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), PR 11d) | jusqu'à l'accusé du core | AEAD (AES-256-GCM sous `reports.key`) |
| Mention d'information | mémoire, poussée par le core | — | non personnelle |

## 6. Copies hors de la base, sous la responsabilité de l'exploitant

Voir [conservation-hors-produit.md](conservation-hors-produit.md) : export SIEM, exports de la chaîne (`ostena core audit export`, époques retirées), exports par personne (`ostena audit user-export`), enregistrements emportés depuis le portail par un auditeur, sauvegardes de la base et de `/var/lib/ostena`, journaux du système (journald) du core et des agents. S'y ajoutent les **répertoires des noms** (`--names`), qui rendent les noms aux exports de la chaîne ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)). Dans le journal du système du core et du coffre, une ligne sur une personne connue ne porte que son UUID ; l'adresse reste pour un inconnu (connexion refusée, limitation de débit, par exemple `login.exchange_timeout`). Celui de l'agent peut porter l'adresse du poste et le nom de compte présentés à la RD Gateway.

## 7. Données non collectées

Ni courriel (hors destinataires des alertes, section 2), ni téléphone, ni photo, ni donnée de localisation autre que l'adresse IP du poste ; aucune frappe, aucune entrée clavier ou souris ; aucun contenu de fichier transféré ; aucun corps de requête web ; aucune télémétrie vers le projet ou un tiers (fonctionnement hors ligne).

## Limites connues

Constatées dans le code de `dev` du 2026-12-22, à prendre en compte dans le registre et l'AIPD :

1. **Ce qui reste après l'effacement d'un compte** ([ADR-0033](../adr/0033-conservation-et-purge.md), § 7) : son nom dans les enregistrements d'audit anciens (point 2) et dans le journal du coffre (§ 4 ter) ; ses enregistrements jusqu'à `recordings_days` ; un nom de compte cible s'il est nominatif (`target_account.name`, `access_grant.account`) ; le texte libre écrit par d'autres (motif d'un gel, motif et ticket de la demande d'un collègue) ; le nom du compte du système d'un administrateur qui a lancé une commande (`created_by`, `granted_by`, `revoked_by`) ; les copies hors du bastion (§ 6). Un compte **actif** n'a pas de terme : une revue périodique des comptes reste à la charge de l'organisme.
2. **Noms en clair dans les enregistrements d'audit antérieurs à la migration 45**, jusqu'au retrait de leur époque. Dans les suivants, une personne effacée n'est plus nommable ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)), sauf par ce qui n'est rattaché à aucun utilisateur : comptes du système des administrateurs, comptes cibles inscrits à l'inventaire, texte libre écrit par d'autres.
3. **Mention d'information** : affichée sur la page de connexion du portail, en bannière SSH native et en message de consentement par la RD Gateway. La porte RDP directe (`mstsc` sur l'écoute de l'agent) et VNC natif ne peuvent pas l'afficher, faute de message dans ces protocoles ; aucun grant de ces portes ne s'obtient hors du portail. Détail et moyens de compenser : [information des personnes](information-des-personnes.md#où-elle-saffiche).
4. **Aucun nom de poste, courriel ou téléphone** n'a de champ dans la chaîne ; un nom saisi dans un motif, un nom de ressource ou de groupe y entre pourtant comme texte.
