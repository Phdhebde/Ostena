# ADR-0003 : Format et validation de la configuration

- **Statut** : Accepté
- **Date** : 2026-11-11
- **Révisé** : 2026-11-11 — section `[agent]` (`CFG-V006` à `V010`, `CFG-P007` à `P010`) et `CFG-P006` sous Windows
- **Révisé** : 2026-11-25 — `CFG-P016`, droits du répertoire des transcripts (ADR-0016)
- **Révisé** : 2026-11-26 — `CFG-V020`, `CFG-P020` et `CFG-P021`, sources d'identités (ADR-0021)
- **Révisé** : 2026-11-26 — `CFG-V013` couvre `core.database.migration_user` et les rôles de groupe du schéma (ADR-0011, rôles séparés)
- **Révisé** : 2026-11-27 — `CFG-P024`, stockage en ajout seul des fichiers scellés désactivé (ADR-0012, suite)
- **Révisé** : 2026-11-27 — `CFG-V021`, réglages TLS d'une destination syslog (ADR-0012, export syslog TLS)
- **Révisé** : 2026-11-26 — `CFG-V019`, `CFG-P018` et `CFG-P019`, section `[core.web]` du portail (ADR-0020)
- **Révisé** : 2026-11-27 — `CFG-P022`, sessions Windows des cibles RDP laissées déconnectées (ADR-0026)
- **Révisé** : 2026-11-27 — `CFG-P023`, cumul des rôles d'administration (`[core.admin]`, ADR-0022)
- **Révisé** : 2026-11-30 — `CFG-P025` et `CFG-P026`, fournisseurs d'identité fédérés (ADR-0021, sources fédérées)
- **Révisé** : 2026-11-30 — `CFG-P025` accepté (ADR-0009) et étendu à `core.web.webauthn_rs256`
- **Révisé** : 2026-11-30 — `CFG-P027`, types AES-SHA1 des royaumes Kerberos (ADR-0009, ADR-0021)
- **Révisé** : 2026-11-30 — `CFG-V022` et `CFG-P028`, section `[agent.rdp]` et secrets des comptes de ressource (ADR-0019, raccordement)
- **Révisé** : 2026-12-07 — `CFG-V024`, `CFG-P029`, `CFG-P030` et `CFG-P031`, section `[agent.rdp_native]` du serveur RDP natif (ADR-0028, écarts acceptés le 2026-12-07)
- **Révisé** : 2026-12-07 — `CFG-P034`, durées de conservation absentes, et bornes de `[core.retention]` sous `CFG-V012` (ADR-0033)
- **Révisé** : 2026-12-07 — `CFG-V025`, `CFG-V026` et `CFG-P036`, sections `[agent.vnc]` et `[agent.vnc_native]` de l'écoute VNC native ; `CFG-P028` et `CFG-P029` s'y appliquent aussi (ADR-0029, PR 6b)
- **Révisé** : 2026-12-08 — `CFG-P032` et `CFG-P033`, section `[core.rdp_files]` des fichiers `.rdp` signés (ADR-0028, PR 8c2)
- **Révisé** : 2026-12-08 — `CFG-V027`, section `[agent.rd_gateway]` de la RD Gateway ; `CFG-P029` et `CFG-P030` s'y appliquent aussi (ADR-0028, PR 9b)
- **Révisé** : 2026-12-07 — `CFG-V023`, section `[core.notice]`, et premier code d'avertissement `CFG-W001` (lot RGPD du jalon M3, R1)
- **Révisé** : 2026-12-22 — `CFG-W002`, et `accounts_days` de `[core.retention]` sous `CFG-V012` (ADR-0033, § 7)
- **Révisé** : 2026-12-07 — `CFG-P035`, enregistrements en clair faute de `core.ssh.recording_key` (ADR-0035)
- **Révisé** : 2026-12-08 — `CFG-P036` retiré : l'écran des sessions VNC est enregistré (ADR-0029, section 10, PR 6d2) ; le code n'est pas réattribué
- **Révisé** : 2026-12-23 — `CFG-V028` et `CFG-P037`, section `[vault]` du coffre-fort ; `CFG-V013` et `CFG-P014` s'y appliquent aussi (ADR-0038, PR 7a)
- **Révisé** : 2026-12-23 — `CFG-V029` et `CFG-P039`, section `[pair]` du relais entre deux nœuds core (ADR-0041, PR 12a) ; `CFG-P038` reste réservé par l'ADR-0038
- **Révisé** : 2026-12-24 — `CFG-V029` et `CFG-P039` couvrent `[pair.witness]` et `[witness]`, la machine témoin d'une paire (ADR-0041, PR 12d)
- **Révisé** : 2026-12-24 — `CFG-V030`, section `[core.scim]` (ADR-0040, section 9)
- **Révisé** : 2026-12-24 — `CFG-P040`, sections `[core.approval.emergency]` et `[core.approval.ticket_webhook]`, dont les bornes relèvent de `CFG-V012` (ADR-0039, sections 11 et 12)
- **Révisé** : 2026-12-24 — `CFG-V028` couvre `vault.listen`, `[core.vault]` et `[agent.vault]` (ADR-0038, PR 8)
- **Révisé** : 2026-12-24 — `CFG-V028` couvre `[vault.limits]` et `agent.vault.via` (ADR-0038, PR 9a)
- **Révisé** : 2026-12-24 — `CFG-V028` couvre `[vault.rotation]` et `[vault.scope]` ; `CFG-P021` s'applique aussi à `vault.rotation.directory_tls_min_version` (ADR-0038, PR 11)
- **Révisé** : 2026-12-25 — `CFG-V022` couvre `[agent.rdp.laps]` ; `CFG-P021` s'applique aussi à `agent.rdp.laps.tls_min_version` (ADR-0049)
- **Révisé** : 2026-12-25 — `CFG-V022` couvre `[[agent.rdp.gateways]]` : `server` autre que nom:port, `account` hors d'un domaine de `[[agent.rdp.kerberos]]`, `networks` vide, de plus de 64 entrées ou invalide, plus de 16 passerelles ; `CFG-P021` s'applique aussi à leur `tls_min_version` (ADR-0049, section 2)
- **Révisé** : 2026-12-25 — `CFG-V022` couvre `[agent.rdp.entra]` : `tenant` ou `client_id` qui n'est pas un identifiant, `redirect_uri` autre que la page `/signin.html` en https, `authority` avec un chemin, `timeout_secs` hors de 1 à 30 ; `CFG-P021` s'applique aussi à son `tls_min_version` (ADR-0049, section 3)
- **Révisé** : 2026-12-24 — bornes de `[core.rights_review]` sous `CFG-V012` (ADR-0040, section 10)
- **Révisé** : 2026-12-24 — `core.audit.siem_names` ; avec `siem_pseudonym_key`, refusé sous `CFG-V012` (ADR-0036)
- **Révisé** : 2026-12-25 — `CFG-V031` et `CFG-P041`, sections `[webiso]` et `[agent.web.isolated]` du navigateur isolé (ADR-0013)
- **Révisé** : 2026-12-25 — `CFG-V032`, section `[metrics]` (ADR-0051)
- **Révisé** : 2026-12-25 — `CFG-V033`, section `[core.federation]` (ADR-0047)

## Contexte

Le bastion doit refuser de démarrer dans une configuration qui affaiblit sa sécurité, tout en restant utilisable en laboratoire. Une erreur de frappe dans un fichier de configuration ne doit pas passer inaperçue. Les secrets ne doivent jamais apparaître dans un journal. Une évaluation CSPN demandera de montrer ces garanties et leurs limites.

## Décision

### Format

- Un **fichier TOML unique**, lu par `ostena_common::config::load`.
- **Désérialisation stricte** : `deny_unknown_fields` sur toutes les structures, y compris les variantes des destinations de journaux. `Stdout` est une variante struct vide (`Stdout {}`), car serde ignore les champs inconnus sur une variante unitaire d'enum à tag interne. Pas de `#[serde(flatten)]`, qui désactive ce contrôle.
- **Défauts sûrs** : un fichier vide donne une configuration valide en production. Mode `production`, `ssh.host_key_verification = "strict"`, `rdp.certificate_validation = "pinned"`, pas de repli NTLM, grants `ecdsa-p256-sha256`, transport syslog `tls`.
- Les options dangereuses n'existent pas quand elles n'ont aucun usage légitime : par exemple, il n'y a pas de valeur `off` pour la vérification de clé hôte SSH.
- **Aucun secret dans la configuration.** Un secret est référencé par un chemin et chargé dans un `Secret<…>` à l'usage. `Config` reste donc `Debug` sans risque : un champ `Secret` ne pourrait pas y être ajouté sans casser `derive(Debug)`, ce que prouve un test trybuild.

### Validation à deux niveaux

- `Config::validate()` : règles de cohérence (`CFG-V…`), appliquées dans tous les modes.
- `Config::validate_for_production()` : cohérence plus refus des options qui affaiblissent la sécurité (`CFG-P…`).
- `load()` applique les deux selon le mode et ajoute le contrôle des droits du fichier (`CFG-P006`). En développement, les affaiblissements sont acceptés et retournés pour être journalisés en `warn`, avec l'événement `config.weakening` et le champ `code`.
- **Toutes les violations sont rapportées d'un coup**, dans l'ordre des règles, chacune avec un message en français qui nomme le champ en cause.
- **Aucune résolution DNS** pendant la validation : seule une adresse de boucle locale littérale (127.0.0.0/8, ::1, y compris sous la forme ::ffff:127.x) est considérée comme locale. `localhost` est traité comme distant.

### Codes stables

Les codes font partie de l'interface du produit. Ils ne sont jamais renumérotés ni réutilisés ; on en ajoute.

| Code | Niveau | Signification |
|---|---|---|
| `CFG-E001` | lecture | fichier illisible |
| `CFG-E002` | lecture | TOML invalide, champ inconnu ou valeur hors domaine |
| `CFG-V001` | cohérence | `certificate_validation = "pki"` sans `pki_ca_bundle` |
| `CFG-V002` | cohérence | `pki_ca_bundle` renseigné sans validation `pki` |
| `CFG-V003` | cohérence | chemin vide |
| `CFG-V004` | cohérence | algorithme de signature de grant inconnu |
| `CFG-V005` | cohérence | adresse syslog invalide |
| `CFG-P001` | production | vérification de clé hôte SSH non stricte (`accept-new`) |
| `CFG-P002` | production | certificat RDP des cibles ni épinglé ni validé par une PKI |
| `CFG-P003` | production | repli NTLM autorisé alors qu'un mot de passe est délégué |
| `CFG-P004` | production | algorithme de signature de grant autre qu'ECDSA P-256 / SHA-256 (`ecdsa-p256-sha256`, ADR-0004) |
| `CFG-P005` | production | journaux ou audit envoyés en clair (syslog UDP/TCP) vers une autre machine |
| `CFG-P006` | production | fichier de configuration ou son dossier modifiable par un autre compte que root ou le compte du service |
| `CFG-V006` | cohérence | `agent.gateway_group` n'est pas un UUID |
| `CFG-V007` | cohérence | adresse du core invalide (hôte:port attendu) : `agent.core_address` seul, ou `agent.core_addresses` (1 à 4, sans doublon), jamais les deux ; `agent.enrollment_address`, ou `agent.enrollment_addresses` (une par adresse du core). L'adresse d'enrôlement vaut par défaut l'hôte de chaque core sur le port 8444 |
| `CFG-V008` | cohérence | chemin de l'agent non absolu |
| `CFG-V009` | cohérence | délai d'arrêt (1 à 300 s) ou nombre de threads (1 à 64) hors bornes |
| `CFG-V010` | cohérence | déclaration d'infrastructure invalide, ou composants Ostena placés dans `agent.scope.infrastructure` au lieu de `[[agent.infrastructure]]` |
| `CFG-P007` | production | pas de CA dédiée au certificat du core (`agent.tls_core_ca`) |
| `CFG-P008` | production | clé privée de l'agent lisible ou modifiable par un autre compte que le service ou les administrateurs ; de même pour les clés SSH de `[agent.ssh]` (`host_key`, `target_key`) dès qu'elles existent |
| `CFG-P009` | production | dossier du journal anti-rejeu modifiable par un autre compte |
| `CFG-P010` | production | nom d'infrastructure, ou d'une adresse de `agent.core_addresses`, impossible à résoudre au démarrage de l'agent (vérifié avant le lien avec le core ; rafraîchi toutes les 5 minutes, un échec garde les adresses précédentes) |
| `CFG-V011` | cohérence | point de contrôle local de l'agent invalide |
| `CFG-V012` | cohérence | section `[core]` : valeur hors bornes (validité des certificats d'agent et des certificats d'hôte SSH 1 à 90 jours, threads 1 à 64, pool 1 à 64, délai de connexion 1 à 60 s, port nul) ou adresse d'enrôlement égale à celle du tunnel |
| `CFG-V013` | cohérence | nom de base, rôle (`user`, `migration_user`) ou hôte PostgreSQL invalide (minuscules, chiffres et `_`, 63 octets au plus), ou rôle de connexion qui reprend un rôle de groupe du schéma (`ostena_owner`, `ostena_app` ; ADR-0011) |
| `CFG-V014` | cohérence | nom de credential systemd invalide pour une clé du core |
| `CFG-V015` | cohérence | section `[agent.ssh]` : adresse d'écoute invalide ou absente, valeur hors bornes (`max_sessions` 1 à 256 si présent, `max_unauthenticated` et `max_unauthenticated_per_source` 1 à 256, `login_grace_secs` 5 à 120, `target_connect_timeout_secs` 1 à 30), ou clé d'hôte et clé vers les cibles dans le même fichier (ADR-0010) |
| `CFG-V016` | cohérence | deux clés privées du core désignent la même source (fichier ou *credential*) : TLS, émission, tête d'audit, signature des grants, autorités SSH (ADR-0014), chiffrement des secrets TOTP (ADR-0010) |
| `CFG-V017` | cohérence | section `[core.login]` (ADR-0010, ADR-0015) : valeur hors bornes (`session_max_hours` 1 à 8, `max_failures` 3 à 20, `lockout_minutes` 1 à 1440, `attempts_per_minute` 1 à 600, `max_connections` 1 à 1024, port nul), adresse égale à celle du tunnel ou de l'enrôlement, section `[core.ssh]` absente, `totp_issuer` invalide, `ssh_hosts` vide ou invalide, dont un motif fait seulement de jokers et de points (une `totp_key` de même source qu'une autre clé relève de `CFG-V016`) |
| `CFG-P011` | production | clé de la CA émettrice ou du serveur lisible au-delà du compte du service (ADR-0008) |
| `CFG-P012` | production, **dérogation datée** | clé du core lue en clair dans un fichier au lieu d'un credential systemd chiffré : accepté et journalisé (`config.waiver`) jusqu'au 2027-04-30 inclus, refusé ensuite (ADR-0011) |
| `CFG-P014` | production | PostgreSQL joint en TCP au lieu du socket Unix local avec l'authentification `peer` (ADR-0011) |
| `CFG-P015` | production, **écart accepté** | TOTP HMAC-SHA-1 (`core.login.totp_algorithm = "sha1"`, la valeur par défaut) : jamais refusé, journalisé (`config.waiver`) et écrit dans l'audit (`config.waiver`) à chaque démarrage, sans échéance (ADR-0009) ; `"sha256"` le supprime |
| `CFG-P016` | production | `core.ssh.transcripts_dir` accessible au-delà du compte du service : il doit appartenir à root ou au compte du service, sans aucun droit pour le groupe ni les autres (0700) ; tant qu'il n'existe pas, son parent ne doit être modifiable que par eux (ADR-0016) |

| `CFG-V018` | cohérence | section `[agent.sessions]` (ADR-0018) : valeur hors bornes (`max_sessions` 1 à 1 024, `max_sessions_per_user` et `max_sessions_per_target` 1 à 256, `idle_timeout_secs` 0 ou 60 à 86 400, `end_warning_secs` 0 à 300, ADR-0031, `desktop_grace_secs` 0 à 300, ADR-0041) |
| `CFG-P017` | production | `agent.sessions.idle_timeout_secs = 0` : sessions jamais coupées pour inactivité (ADR-0018) |
| `CFG-V019` | cohérence | section `[core.web]` (ADR-0020) : section `[core.login]` absente, adresse égale à celle de `ostena login`, du tunnel ou de l'enrôlement, `origin` qui n'est pas une origine exacte `https://<hôte>[:<port>]` en minuscules, valeur hors bornes (`session_max_hours` 1 à 8, `idle_minutes` 5 à 60, `max_connections` 1 à 4096, `connections_per_source` 1 à 256) |
| `CFG-P018` | production | `core.web.bind_source = false` : la session du portail n'est plus liée à sa source (ADR-0020) |
| `CFG-P019` | production | `core.web.tls_classic_fallback = true` : échange de clés classique `secp256r1` admis sur l'écouteur du portail (ADR-0009, amendement du 2026-11-26) |
| `CFG-V020` | cohérence | section `[core.identity]` (ADR-0021) : serveur en `ldap://` (LDAP en clair et StartTLS refusés) ou sous un autre schéma que `ldaps://`, de 1 à 8 serveurs, nom de source invalide, `local` ou répété, `default_source` inconnue, DN vide, trop long ou avec un caractère de contrôle, attribut de connexion invalide, suffixe invalide ou routé vers deux sources, `require_group` sans règle, nom de groupe invalide, fournisseur SAML en `sign_requests` sans `saml_signing_key`, valeur hors bornes (`check_interval_secs` 5 à 50, `sync_interval_secs` 60 à 86 400, délais 1 à 30 et 1 à 120 s, 16 sources, 256 règles) |
| `CFG-P020` | production | fichier du mot de passe d'une source d'identités lisible au-delà du compte du service, ou son dossier modifiable par un autre compte (ADR-0021) |
| `CFG-P021` | production, **écart accepté** | une source d'identités admet TLS 1.2 vers ses annuaires (`core.identity.ldap.tls_min_version = "1.2"`) : jamais refusé, journalisé (`config.waiver`) et écrit dans l'audit (`config.waiver`) à chaque démarrage, sans échéance (ADR-0009, amendement des annuaires LDAPS) ; chaque connexion en TLS 1.2 est en outre journalisée (`identity.tls12`) |
| `CFG-P022` | production | `rdp.disconnected_sessions = "keep"` : les sessions Windows du compte cible restent déconnectées et une connexion suivante peut s'y rattacher (ADR-0026) |
| `CFG-V021` | cohérence | réglages `tls` d'une destination syslog (`[[audit.outputs]]`, ADR-0012) : `tls` avec un transport en clair, `certificate` sans `private_key` ou l'inverse, `private_key` en fichier au lieu d'un credential systemd, chemin vide, `server_name` qui n'est ni un nom d'hôte ni une adresse IP |
| `CFG-P023` | production, **toléré avec justification** | `core.admin.allow_role_cumulation = true` : un même compte peut cumuler le rôle d'audit et un rôle qui élargit les accès (ADR-0022). Refusé en production sans `core.admin.role_cumulation_justification` d'au moins 20 caractères. Avec elle, accepté, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage, avec la justification |
| `CFG-P024` | production | `core.audit.worm = "disabled"` : transcripts et enregistrements scellés sans les attributs « ajout seul » puis « immuable » (ADR-0012, stockage en ajout seul) |
| `CFG-P025` | production, **écart accepté** (2026-11-30) | un fournisseur d'identité admet des signatures RSA (`core.identity.oidc.algorithms` avec `RS256` ou `PS256`, `core.identity.saml.algorithms` avec `RS256`), ou `core.web.webauthn_rs256 = true` admet les authentificateurs WebAuthn RS256 : jamais refusé, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage ; l'algorithme de chaque connexion est dans `login.federated`, celui de chaque authentificateur dans `webauthn.credential_registered` (ADR-0009, amendement des assertions des fournisseurs d'identité) |
| `CFG-P026` | production, **toléré avec justification** | `core.identity.saml.allow_idp_initiated = true` : un fournisseur SAML peut envoyer des réponses qui ne répondent à aucune demande du core (ADR-0021). Refusé en production sans `idp_initiated_justification` d'au moins 20 caractères. Avec elle, accepté, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage, avec la justification |
| `CFG-P027` | production, **écart accepté** | un royaume Kerberos admet les types `aes256-cts-hmac-sha1-96` et `aes128-cts-hmac-sha1-96` d'Active Directory (`[[core.identity.kerberos]]` sans `require_sha2 = true`, la valeur par défaut) : jamais refusé, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage (ADR-0009, ADR-0021) |
| `CFG-V022` | cohérence | section `[agent.rdp]` (ADR-0019) : `connect_timeout_secs` hors de 5 à 60, `workstation` vide, de plus de 15 caractères ou hors de `[A-Za-z0-9-]`, royaume Kerberos invalide ou en double (sans tenir compte de la casse), aucun KDC ou plus de 8, KDC qui n'est pas de la forme `hôte:port` ; un `accounts_dir` relatif donne `CFG-V008` |
| `CFG-P028` | production | `agent.rdp.secret_storage = "plain"` : les secrets des comptes de ressource sont écrits en clair sur le disque de l'agent, protégés par les seuls droits du fichier (ADR-0019, décision du 2026-11-30). Le répertoire `accounts_dir` et chaque fichier `*.cred` modifiables ou lisibles par d'autres que le service donnent `CFG-P008` |
| `CFG-V024` | cohérence | section `[agent.rdp_native]` (ADR-0028) : `listen` vide ou adresse qui n'est pas `ip:port` (un nom est refusé : l'écoute vise une interface explicite), `names` vide ou nom qui n'est pas un nom DNS, `max_unauthenticated` ou `max_unauthenticated_per_source` hors de 1 à 256, `login_grace_secs` hors de 5 à 120, ou section sans `[agent.rdp]` |
| `CFG-P029` | production | `agent.rdp_native.listen`, `agent.vnc_native.listen` ou `agent.rd_gateway.listen` sur une adresse non spécifiée (`0.0.0.0`, `::`) : l'écoute serait exposée aussi du côté des cibles (ADR-0028, section 1) |
| `CFG-P030` | toléré, journalisé | `agent.rdp_native.tls12_clients` ou `agent.rd_gateway.tls12_clients = true` : TLS 1.2 admis sur l'écoute native (écart accepté, ADR-0009, 2026-12-07) ; jamais refusé, signalé à chaque démarrage (`config.waiver`) |
| `CFG-P031` | toléré, journalisé | `[agent.rdp_native]` présent : porte directe `compte#cible`, NTLM côté client contre un grant à usage unique (écart accepté, ADR-0009, 2026-12-07) ; jamais refusé, signalé à chaque démarrage |
| `CFG-V025` | cohérence | section `[agent.vnc]` (ADR-0029) : `accounts_dir` ou `pki_ca_bundle` relatif ou vide (`CFG-V008`/`CFG-V003` selon la règle des chemins), `connect_timeout_secs` hors de 2 à 60. `secret_storage = "plain"` donne `CFG-P028`, comme pour `[agent.rdp]` |
| `CFG-V026` | cohérence | section `[agent.vnc_native]` (ADR-0029) : règles de `CFG-V024` (`listen` en `ip:port`, `names` en noms DNS, bornes des connexions non authentifiées, `login_grace_secs` de 5 à 120), section sans `[agent.vnc]`, ou même adresse que `agent.rdp_native.listen`. Une adresse non spécifiée donne `CFG-P029` |
| `CFG-P032` | production | `[core.rdp_files] sign = false` : fichiers `.rdp` du portail non signés (ADR-0028) |
| `CFG-P033` | toléré, journalisé | `[core.rdp_files] signature = "rsa"` : fichiers `.rdp` signés en RSA PKCS#1 v1.5 / SHA-256, 3072 à 4096 bits, repli accepté (ADR-0009, ADR-0028, 2026-12-07) ; jamais refusé, signalé à chaque démarrage |
| `CFG-V027` | cohérence | section `[agent.rd_gateway]` (ADR-0028) : règles de `CFG-V024` (`listen` en `ip:port`, `names` en noms DNS, bornes des connexions non authentifiées, `login_grace_secs` de 5 à 120), `max_parked` hors de 1 à 256, section sans `[agent.rdp]`, ou adresse déjà prise par `agent.rdp_native.listen` ou `agent.vnc_native.listen`. Une adresse non spécifiée donne `CFG-P029`, `tls12_clients = true` donne `CFG-P030` |
| `CFG-P034` | production | `[core.retention]` absente : aucune durée de conservation choisie pour les enregistrements, les sessions et la chaîne d'audit (ADR-0033, décision du mainteneur du projet du 2026-12-07). En développement, durées courtes (7 jours, 30 pour la chaîne), journalisées. Les bornes des quatre durées (`recordings_days` et `sessions_days` de 1 à 1095, `audit_days` de 30 à 3650 et au moins ces deux-là, `accounts_days` de 1 à 3650) relèvent de `CFG-V012` |
| `CFG-P035` | production | `[core.ssh]` sans `recording_key` : les enregistrements (transcripts SSH, enregistrements graphiques) seraient écrits en clair (ADR-0035, décision du mainteneur du projet du 2026-12-07). En développement, accepté, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage. `recording_previous_keys` (anciennes clés maîtresses, lecture seule) ne remplace pas `recording_key` |
| `CFG-P036` | — | **Retiré** (PR 6d2) : refusait `[agent.vnc_native]` en production tant que l'écran n'était pas enregistré (ADR-0029, section 10) ; l'écran est enregistré, le code n'est pas réattribué |
| `CFG-V028` | cohérence | section `[vault]` (ADR-0038) : `control_socket` directement à la racine, `database.max_connections` hors de 2 à 32, `connect_timeout_secs` hors de 1 à 60, port nul, `listen` sur toutes les interfaces ou au port 0. Sections `[core.vault]` et `[agent.vault]` : `address` autre que `hôte:port`, `authority_fingerprint` autre que 64 chiffres hexadécimaux, `[agent.vault]` sans `[[agent.infrastructure]]` de rôle `vault`, `agent.vault.address` absente, ou présente avec `via = "core"`. `[vault.limits]` : plafond nul ou trop grand, plafond par heure sous celui par minute, ou plafond de tous les agents sous celui d'un seul. Les noms de la base et de ses comptes relèvent de `CFG-V013`, un chemin vide ou relatif de `CFG-V003` et `CFG-V008` |
| `CFG-P037` | production | `[vault]` avec `[core]` ou `[agent]` dans le même fichier : le coffre vit sur une machine à part (ADR-0038). Un coffre et un autre rôle installés sur la même machine avec deux fichiers ne sont pas encore détectés (PR 20) |
| `CFG-V029` | cohérence | section `[pair]` (ADR-0041) : sans `[core]`, `node` ou `peer_node` hors de 1 à 40 minuscules, chiffres et tirets, ou identiques, `listen` de port nul ou déjà pris par un écouteur du core, `peer_address` hors de la forme `hôte:port`, `peer_fingerprints` hors d'une ou deux empreintes SHA-256 distinctes, `max_connections` hors de 2 à 16, `connect_timeout_secs` hors de 1 à 30, `state_dir` relatif, `socket_dir` à la racine, égal à celui de PostgreSQL ou trop long pour un socket, `postgresql_account` ou `core_account` invalide, `private_key` égale à une clé du core, ou `core.database.tcp` présent. `[pair.witness]` : mêmes règles de nom, d'adresse et d'empreintes, et rien de commun avec l'autre nœud. `[witness]` : mêmes règles, avec exactement deux `nodes` distincts entre eux et du témoin, `port` non nul, et aucune section `[core]`, `[agent]` ni `[vault]` à côté |
| `CFG-P039` | production | `pair.private_key` ou `witness.private_key` lue dans un fichier : un credential systemd chiffré est exigé (ADR-0041) |
| `CFG-P040` | production | `[core.approval.emergency]` sans collecteur syslog TLS dans `[[audit.outputs]]` (personne ne serait alerté), ou sans `[core.ssh]` (ni enregistrement, ni empreinte des motifs) (ADR-0039) |
| `CFG-V030` | cohérence | section `[core.scim]` (ADR-0040) : `listen` déjà pris par un autre écouteur du core, `url` qui n'est pas une origine `https://`, aucune source OIDC ni SAML, `requests_per_minute` hors de 60 à 6 000, `max_users` hors de 1 à 100 000, `departures_percent` hors de 1 à 50, `departures_floor` hors de 1 à 100 |
| `CFG-V031` | cohérence | section `[webiso]` (ADR-0013) : sous Windows, à côté d'un autre rôle, `agent_account` vide, `max_browser_age_days` hors de 1 à 365, `max_sessions` hors de 1 à 64, `memory_max_mib` hors de 512 à 16 384, `cpu_max_percent` hors de 10 à 1 600 ; section `[agent.web.isolated]` : sous Windows, ou `service_dir` et `egress_dir` identiques |
| `CFG-P041` | production | `webiso.allow_jit = true` : JavaScript compilé à la volée dans le navigateur isolé (ADR-0013) |
| `CFG-V032` | cohérence | section `[metrics]` (ADR-0051) : adresse hors de la boucle locale, port 0, ou à côté de `[webiso]` ou `[witness]`, qui n'ont pas de métriques |
| `CFG-V033` | cohérence | section `[core.federation]` (ADR-0047) : pas de portail, `listen` sans `issuer` ou l'inverse, `listen` déjà pris par un autre écouteur du core, `issuer` qui n'est pas une origine `https://` ou qui est celle du portail, plus de 4 `published_keys`, chemin de `logout_ca_bundle` relatif |

| `CFG-V023` | cohérence | section `[core.notice]` : texte et fichier donnés pour une même langue, aucun texte français (`fr` ou `fr_file`), texte vide après retrait des blancs, de plus de 4 096 octets, ou avec un caractère de contrôle autre que la fin de ligne ou une marque bidirectionnelle ou invisible ; au démarrage du core, fichier illisible ou contenu refusé par les mêmes règles (un chemin relatif ou vide donne `CFG-V008` ou `CFG-V003`) |
| `CFG-W001` | avertissement | mention d'information des personnes enregistrées non personnalisée : le texte modèle, ou un texte qui garde un blanc `[[…]]`, est en vigueur. Jamais refusé : journalisé à chaque démarrage en production (`config.warning`, champ `code`), pas écrit dans l'audit |
| `CFG-W002` | avertissement | `core.retention.accounts_days` plus court qu'`audit_days` : un compte est effacé avant les enregistrements d'audit qui le désignent par son UUID, que la base ne relie alors plus à un nom (ADR-0033, § 7). Jamais refusé : journalisé à chaque démarrage (`config.warning`), pas écrit dans l'audit |

**Niveau avertissement** (`CFG-W…`, depuis le 2026-12-07) : une configuration valide et sûre, mais incomplète pour l'exploitant (obligation légale plutôt que sécurité). Le core la signale en production à chaque démarrage par l'événement `config.warning`, sans la refuser ; un code `CFG-W…` n'est ni une cohérence ni un affaiblissement (`Code::is_weakening` est faux).

`CFG-P013` (credential non lié au TPM 2.0, ADR-0008) est réservé : il n'est pas encore contrôlé, ce qui sera fait avec la lecture des credentials chiffrés après M1.

`CFG-P006` sous Unix : le fichier (après résolution des liens symboliques) et son dossier doivent appartenir à root ou au compte du service, sans droit d'écriture pour le groupe ni pour les autres. Le compte du service est le propriétaire de `/proc/self`, ce qui évite un appel FFI `unsafe`. S'il est indisponible, seul root est accepté.

`CFG-P006` sous Windows : le propriétaire et la DACL du fichier et de son dossier sont lus par `ostena-platform` (API Win32, seul crate autorisé à contenir de l'`unsafe`). Seuls SYSTEM, les Administrateurs, TrustedInstaller et le compte du service (`NT SERVICE\OstenaAgent`) peuvent en être propriétaires ou y écrire ; les entrées de refus et celles qui ne s'appliquent qu'aux enfants sont ignorées ; une DACL nulle ou un type d'entrée inconnu est refusé. Les comptes intégrés sont identifiés par leur SID, jamais par leur nom (traduit selon la langue de Windows). La vérification est injectée par un trait (`PermissionChecker`) : `load()` garde la vérification par défaut, qui refuse sous Windows, et l'agent utilise `load_with(chemin, ostena_platform::permission_checker())`.

**Section `[agent]`** (détails dans l'ADR-0007) : `ostena agent enroll` lit le fichier avec `load_for_enrollment`, qui ne vérifie que la cohérence : la clé et le certificat n'existent pas encore ; identifiant du groupe de passerelles, adresse du core, certificat, clé privée (chargée dans un `Secret`) et CA dédiée du core, journal anti-rejeu, délai d'arrêt, threads de travail (par défaut min(4, cœurs)), politique de périmètre et composants Ostena. Les types de données de la politique de périmètre vivent dans `ostena-common` pour que tout le fichier soit analysé en une seule passe stricte ; `ostena-scope` les réexporte et les compile. `CFG-P008` et `CFG-P009` passent par le même `PermissionChecker` : la clé privée doit être réservée au compte du service (Unix : mode 600 au plus), le dossier du journal ne doit être modifiable que par lui.

### Secrets et journaux

- `Secret<T>` enveloppe `secrecy::SecretBox` (valeur sur le tas, effacée à la libération). Il n'implémente ni `Debug`, ni `Display`, ni `Clone`, ni `Serialize`, ni conversion vers `String`. Des tests trybuild prouvent que `{}`, `{:?}`, `.to_string()`, `String::from`, `.into()`, `tracing::info!(x = ?s)`, `%s`, `.clone()` et `derive(Debug)` sur un type qui contient un secret ne compilent pas.
- `expose_secret` et `expose_secret_mut` sont des `disallowed-methods` de clippy. Chaque usage porte `#[expect(clippy::disallowed_methods)]` juste sous un commentaire `// SECRET-EXPOSURE: raison`. `cargo xtask check-secrets`, lancé en CI, refuse une exemption sans justification, un `allow` au lieu d'un `expect`, et un attribut interne de portée module.
- Les journaux sont écrits en JSON par une couche `tracing` maison, sans `env-filter` ni `regex`. Elle remplace par `[REDACTED]` la valeur de tout champ d'événement ou de span dont le nom contient un fragment sensible (`password`, `secret`, `token`, `key`, `credential`, `authorization`, `cookie`, `private`, `session_id`, `otp`, `pin`…), quel que soit son type.
- Un test canari fait passer un secret reconnaissable par les chemins protégés et vérifie qu'il n'apparaît jamais dans la sortie. Ces chemins sont : un champ au nom sensible (événement et span), une structure contenant un secret journalisée sous un nom anodin (avec un `Debug` manuel qui utilise `Secret::redacted()`), et le `Debug` de `Config`.

## Conséquences

### Limites assumées

- **On ne peut pas garantir qu'aucun secret n'apparaît jamais dans les journaux.** Une valeur sortie par `expose_secret()` puis journalisée sous un nom de champ anodin, ou insérée dans le texte du message (`info!("… {}", valeur)`), est écrite en clair. Le masquage par nom ne voit pas les valeurs. Un test (`known_limit_exposed_value_under_harmless_name_is_not_redacted`) fige cette limite ; s'il échoue un jour, la protection a progressé et cet ADR doit être mis à jour. Les garde-fous sont la revue de chaque `SECRET-EXPOSURE` et `check-secrets`.
- `check-secrets` lit le code ligne à ligne, ce n'est pas un analyseur syntaxique : c'est une aide à la revue. L'interdiction elle-même est appliquée par clippy.
- Le masquage par nom produit des faux positifs (`pinned`, `keyboard_…`) : on préfère masquer trop que pas assez.
- `CFG-P002` porte sur la politique globale. Les empreintes épinglées par cible vivront dans l'inventaire du core, et le driver RDP devra refaire le contrôle à l'exécution.
- `CFG-P005` ne voit pas un fichier de journal posé sur un montage réseau non chiffré (NFS, SMB).
- `CFG-P006` ne contrôle que le fichier et son dossier immédiat, pas toute l'arborescence. Si le processus n'est pas « dumpable », `/proc/self` appartient à root : seul un fichier appartenant à root est alors accepté (refus par défaut).
- **Windows** : `CFG-P006` est implémenté dans `ostena-platform` (voir plus haut). Sans le vérificateur de la plateforme, `load()` refuse toujours la production sous Windows.
- Les destinations syslog sont validées mais pas encore implémentées. L'initialisation des journaux renvoie `LOG-E002` tant qu'`ostena-audit` n'existe pas.

### Autres conséquences

- Les dépendances ajoutées (`serde`, `toml`, `tracing`, `tracing-subscriber` limité à `registry`, `serde_json`, `secrecy`, `zeroize`, `thiserror`) imposent l'exception de licence `Unicode-3.0` pour `unicode-ident` (voir `deny.toml`). La fonctionnalité `attributes` de `tracing` est désactivée (pas de `#[instrument]`) pour éviter une seconde version majeure de `syn`.
- Les fichiers `.stderr` de trybuild dépendent de la version du compilateur. Ils sont à régénérer (`TRYBUILD=overwrite`) et à relire à chaque montée de toolchain.
