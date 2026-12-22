# ADR-0021 : Identités multi-sources

- **Statut** : Proposé (jalon M2, PR 9, lot L3)
- **Date** : 2026-11-26
- **Amendement** : 2026-11-30, Kerberos SPNEGO pour le portail (PR 15b, section « Kerberos »)
- **Amendement** : 2026-11-30, second facteur RADIUS (PR 15b, section « RADIUS »)
- **Amendement** : 2026-11-30, Kerberos : types AES-SHA1 d'Active Directory admis, `require_sha2` par royaume (décision du responsable du projet, ADR-0009 ; section « Kerberos »)
- **Amendement** : 2026-11-30, `ostena login --device` confirmé dans le portail, RFC 8628 (PR 15b, section « Autorisation de poste »)
- **Révision** : 2026-11-30, sources fédérées : fournisseurs OIDC et SAML 2.0, WebAuthn, second facteur selon l'attestation de la source (jalon M2, PR 15)

## Contexte

Jusqu'ici, le core ne connaît que des comptes locaux (ADR-0010) : un nom, un mot de passe PBKDF2 et un TOTP, administrés par `ostena core user …`. Les clients ont déjà leurs annuaires (Active Directory, souvent en plusieurs forêts, OpenLDAP, FreeIPA) et attendent que le bastion s'y adapte, pas l'inverse. Ce que l'annuaire décide doit s'appliquer vite : un compte désactivé dans AD perd ses accès et voit ses sessions coupées **en moins de 60 s**.

Contraintes :

- LDAPS seulement : ni LDAP en clair ni StartTLS, refusés à la configuration ;
- toute la cryptographie passe par `ostena-crypto` (ADR-0009) ; les annuaires du client ne proposent ni ML-KEM ni, pour les plus anciens, TLS 1.3 ;
- deux annuaires actifs à la fois ne fusionnent jamais leurs utilisateurs : le même identifiant dans deux sources donne deux identités ;
- le core reste utilisable quand un annuaire tombe : des comptes locaux de secours restent joignables ;
- un message LDAP est une entrée réseau non fiable : analyseur borné et *fuzzable* ;
- peu de dépendances, aucune dépendance réseau au build.

## Décision

### Client LDAP : une crate maison, `ostena-ldap`

Un client LDAPv3 minimal, sans dépendance hors de l'espace de travail (tokio, thiserror, zeroize), qui s'exécute sur n'importe quel flux : le core lui passe le flux TLS ouvert par `ostena-crypto`.

- **Sous-ensemble BER strict** : étiquettes sur un octet, longueurs définies sur quatre octets au plus (la forme `0x84` d'Active Directory est admise), entiers bornés, message de 4 Mio au plus, 200 000 entrées au plus par recherche.
- **Opérations** : liaison simple, recherche paginée (contrôle `1.2.840.113556.1.4.319`, 500 entrées par page), abandon de connexion (*unbind*), avis de déconnexion. Les références (*referrals*) sont ignorées : le core ne suit jamais une adresse que l'annuaire lui donne.
- **Liaison** : un nom ou un mot de passe vide est refusé avant tout envoi (`LDAP-E008`). Un mot de passe vide ferait une liaison non authentifiée, qu'Active Directory accepte comme un succès. Le tampon qui porte le mot de passe est dimensionné une fois et effacé (`zeroize`) après l'envoi.
- **Filtres** : construits en arbre, jamais par concaténation, si bien qu'un identifiant saisi ne peut pas injecter de filtre. Les filtres de la configuration (`user_filter`) sont lus par un analyseur RFC 4515 strict.
- **Fuzzing** : deux cibles, `ldap_message` (décodeur des réponses) et `ldap_filter` (analyseur de filtres), avec leurs corpus rejoués en test.
- **Serveur de test** (fonctionnalité `testing`) : un annuaire en mémoire qui répond à ce client, avec `LDAP_MATCHING_RULE_IN_CHAIN`, la règle de ET bit à bit d'AD et la pagination.

Alternative écartée : `ldap3`. Sa licence (MIT/Apache) conviendrait, mais elle tire `nom`, `lber`, `native-tls` ou un `rustls` à elle selon les fonctionnalités, et un client complet (SASL, StartTLS, référence suivie, modifications) dont le core n'utilise presque rien. Son analyseur n'a pas de cible de fuzzing dans ce dépôt, et le TLS devrait passer par `ostena-crypto` au prix d'adaptations. Le client maison fait quelque 2 000 lignes hors tests, moins que cet arbre de dépendances.

### TLS vers les annuaires : un profil de plus dans `ostena-crypto`

`ostena_crypto::tls::directory` :

- **TLS 1.3 seulement** par défaut, suite `TLS13_AES_256_GCM_SHA384` seulement, ni reprise de session ni 0-RTT ;
- groupes : `SecP256r1MLKEM768` d'abord, puis P-256 et P-384 (échange classique quand l'annuaire ne propose pas ML-KEM, ce qui est le cas des annuaires actuels) ;
- certificat et signatures de la poignée de main : RSA de 2 048 à 8 192 bits (PKCS#1 v1.5, PSS) ou ECDSA P-256, comme le profil des cibles RDP ;
- validation : chaîne vers le seul fichier d'autorités de la source (`ca_bundle`), nom du serveur exigé, aucune autorité système.

C'est un écart au profil du tunnel, consigné dans l'ADR-0009 (« Annuaires LDAPS ») et accepté par le responsable du projet le 2026-11-26.

**TLS 1.2, option par source.** Par défaut, un annuaire qui ne propose que TLS 1.2 (Active Directory sur Windows Server 2016 ou 2019) est refusé (`IDN-E002`, « TLS 1.3 non proposé par le serveur »). `tls_min_version = "1.2"` l'admet pour une source, et pour elle seule :

- TLS 1.3 reste proposé en premier et retenu quand l'annuaire le parle ;
- en TLS 1.2 : suites ECDHE AES-256-GCM seulement (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`), *extended master secret* exigé, mêmes groupes, signatures et validation qu'en TLS 1.3 : le profil TLS 1.2 des cibles RDP ;
- écart accepté, admis en production : `CFG-P021` journalisé et écrit dans l'audit à chaque démarrage, avertissement `identity.tls12` (source, serveur) à chaque connexion qui négocie TLS 1.2.

### Sources et noms

```toml
[core.identity]
default_source = "corp"        # nom nu : cette source ; absent : compte local
check_interval_secs = 20       # contrôle des utilisateurs connectés, 5 à 50
sync_interval_secs = 900       # passe complète, 60 à 86 400

[[core.identity.ldap]]
name = "corp"
kind = "active-directory"      # ou "openldap", "freeipa"
servers = ["ldaps://dc01.corp.example", "ldaps://dc02.corp.example:636"]
ca_bundle = "/etc/ostena/corp-ca.pem"
# tls_min_version = "1.2"     # TLS 1.2 admis (écart accepté, CFG-P021) ; défaut "1.3"
bind_dn = "CN=svc-ostena,OU=Services,DC=corp,DC=example"
bind_password = { credential = "corp-ldap.password" }
user_base = "OU=Utilisateurs,DC=corp,DC=example"
suffixes = ["corp.example"]
groups = [{ directory = "CN=Admins-Bastion,OU=Groupes,DC=corp,DC=example", group = "admins" }]
```

- **Nom d'une identité** : un compte local garde son nom (`alice`) ; un utilisateur d'annuaire est `source/identifiant` (`corp/jdupont`). Le même identifiant dans deux sources donne deux utilisateurs, jamais fusionnés. La base l'impose : un nom d'annuaire commence par le nom de sa source, et `(source, external_id)` est unique.
- **Identifiant stable** : `objectGUID` (AD, en hexadécimal), `entryUUID` (OpenLDAP), `ipaUniqueID` (FreeIPA). Un renommage dans l'annuaire renomme l'utilisateur ; ses droits, sessions et enregistrements d'audit le suivent.
- **Routage** à la connexion : `source/nom` désigne la source (`local/nom` un compte local) ; `nom@suffixe` va à la source de ce suffixe ; un nom nu va à `default_source`, ou à un compte local. Un suffixe ou une source inconnus valent un nom inconnu (`AUTH-E001`). Le choix « à l'écran » du portail se ramène à la forme `source/nom`.
- **Comptes de secours** : les comptes locaux restent joignables par `local/nom` quand un annuaire est indisponible, ou quand `default_source` désigne un annuaire.
- **Bascule** : les serveurs d'une source sont essayés dans l'ordre, en commençant par le dernier qui a répondu (`identity.server_failover`). Un compte de service refusé arrête tout de suite (`IDN-E003`) : le même compte sert sur tous les serveurs, et insister le verrouillerait.
- **Secret du compte de service** : lu d'un *credential* systemd ou d'un fichier lisible du seul service (`CFG-P020` sinon), gardé dans un `SecretString`, jamais journalisé.
- **Adresses de métadonnées** : le nom d'un serveur est résolu par le core, et une adresse de métadonnées cloud du plancher de l'ADR-0005 (`169.254.169.254`, `fd00:ec2::/64`, etc.) est refusée avant toute connexion (`IDN-E002`) ; le serveur suivant est essayé.

### Connexion d'un utilisateur d'annuaire

La phase 1 de la connexion (ADR-0010) lit l'utilisateur dans sa source avec le compte de service, applique ce que dit l'annuaire au core (création, mise à jour, désactivation), puis vérifie le mot de passe par une liaison sous le nom de l'utilisateur, sur la même connexion. Elle tient un des créneaux de hachage pendant ce temps, ce qui borne les liaisons simultanées. Un compte refusé par l'annuaire n'est jamais lié. La phase 2 est celle des comptes locaux, sans empreinte stockée : compte actif, TOTP confirmé, code vérifié, session ouverte.

- Le **TOTP reste exigé** : l'annuaire donne le premier facteur, le core le second. Un utilisateur d'annuaire est enrôlé comme un compte local (`ostena core user totp-enroll`) une fois créé par la synchronisation.
- Son mot de passe est celui de l'annuaire : `ostena core user password` le refuse.
- Un annuaire injoignable donne `AUTH-E006` (le core ne peut pas décider), pas un refus.

### Synchronisation

En lecture seule, par le compte de service :

- **à chaque connexion** de l'utilisateur ;
- **toutes les `check_interval_secs`** (20 s par défaut, 50 au plus) : les utilisateurs de la source qui ont une session de connexion ouverte, relus par leur identifiant, par lots de 50 ;
- **toutes les `sync_interval_secs`** (15 min par défaut) : une passe complète, paginée, sur `user_base` et le filtre de la source.

Ce que l'annuaire refuse :

| Annuaire | Désactivé | Mot de passe changé |
|---|---|---|
| Active Directory | `userAccountControl` & 2, ou `accountExpires` passé | `pwdLastSet` |
| OpenLDAP | `pwdAccountLockedTime` présent | `pwdChangedTime` |
| FreeIPA | `nsAccountLock = TRUE` | `krbLastPwdChange` |

Un utilisateur désactivé, supprimé, sorti du filtre, ou qui n'est plus dans aucun groupe des règles (avec `require_group`, la valeur par défaut) est **désactivé** dans le core : ses sessions de connexion sont révoquées dans la même transaction. Le core prévient les agents (`Notice::LoginRevoked`, comme pour `ostena core user disable`), qui coupent les sessions, et aucun grant n'est plus émis pour lui. Un mot de passe changé dans l'annuaire révoque les sessions ouvertes avant le changement. Le délai est donc d'au plus `check_interval_secs` plus le temps d'une recherche : mesuré à 0,84 s avec un contrôle par seconde contre le serveur de test.

La source ne lève que ce qu'elle a posé : `directory_disabled` distingue une désactivation par l'annuaire d'une désactivation par un administrateur. Seule la première est levée quand l'annuaire réactive le compte (`identity.user_reenabled`). Une source injoignable ne désactive personne.

### Groupes

Chaque source porte des règles « groupe de l'annuaire → groupe d'utilisateurs du core ». Les groupes du core (`user_group`, `user_group_member`) sont créés par les règles et nourris par la synchronisation, pour la décision d'accès (PR 10).

- **Active Directory** : une recherche par règle, `memberOf:1.2.840.113556.1.4.1941:=<DN>` (`LDAP_MATCHING_RULE_IN_CHAIN`), qui suit les groupes imbriqués côté serveur.
- **OpenLDAP, FreeIPA** : lecture des groupes de `group_base` (`member`, `uniqueMember`), fermeture transitive calculée par le core, 32 niveaux au plus.

### Base (migration `0009_identity_sources`)

`app_user` gagne `source`, `external_id`, `directory_dn`, `directory_disabled` et `synced_at`, avec leurs contraintes. Les tables `user_group` et `user_group_member` sont créées. Le rôle du service reçoit `SELECT, INSERT` sur `user_group` (un groupe n'est ni modifié ni supprimé) et `SELECT, INSERT, DELETE` sur `user_group_member`. La migration descendante garde chaque utilisateur d'annuaire comme compte local désactivé nommé `source.identifiant`, pour que ses sessions, droits et enregistrements d'audit le désignent toujours.

### Événements d'audit

| Événement | Classe | Quand |
|---|---|---|
| `identity.user_provisioned` | accordant | utilisateur créé depuis sa source |
| `identity.user_reenabled` | accordant | utilisateur réactivé par sa source |
| `user.disabled` | protecteur | désactivé par sa source (motif : `reason`, source : `identity_source`) |
| `user.factors_erased` | protecteur | facteurs supprimés avec la désactivation, ou 72 heures après si la source ne fait que se taire ; un compte réactivé s'enrôle de nouveau (ADR-0033, § 7, amendement du 2026-12-22) |
| `login_session.revoked` | protecteur | session révoquée par la source (`revoked_by` `core:identity/<source>`) |
| `user_group.created` | accordant | groupe d'utilisateurs créé par une règle |
| `user_group.member_added` | accordant | appartenance donnée par une règle |
| `user_group.member_removed` | protecteur | appartenance retirée |
| `identity.sync_completed` | au mieux | passe complète : vus, créés, mis à jour, désactivés, sessions révoquées, durée |
| `identity.source_unavailable` | au mieux | la source ne répond plus (code `IDN-…`) |
| `identity.source_restored` | au mieux | la source répond de nouveau |

Champs nouveaux : `identity_source`, `user_group`, `directory_dn`, `server`, `users_seen`, `users_created`, `users_updated`, `users_disabled`, `duration_ms`.

### Codes

| Code | Sens |
|---|---|
| `IDN-E001` | aucun serveur de la source ne répond (connexion, délai, ou TLS refusé par tous) |
| `IDN-E002` | serveur refusé : autorité, nom, TLS 1.2 seulement (sans l'option), suite ou groupe hors profil, adresse de métadonnées cloud |
| `IDN-E003` | compte de service refusé |
| `IDN-E004` | recherche en échec |
| `IDN-E005` | source inutilisable : fichier d'autorités, filtre, adresse |
| `LDAP-E001` à `LDAP-E009` | client LDAP : message mal formé, trop long, connexion interrompue, réponse inattendue, opération refusée (avec le code LDAP), avis de déconnexion, trop d'entrées, liaison sans nom ou sans mot de passe, filtre invalide |
| `CORE-E015` | source d'identités inutilisable (porte le code `IDN-…`) |
| `CFG-V020` | section `[core.identity]` invalide (ADR-0003) |
| `CFG-P020` | mot de passe d'une source lisible au-delà du service (ADR-0003) |
| `CFG-P021` | TLS 1.2 admis vers les annuaires d'une source, écart accepté, journalisé à chaque démarrage (ADR-0003, ADR-0009) |

Journal seul (pas d'audit) : `identity.tls12`, avertissement à chaque connexion d'une source qui négocie TLS 1.2 ; `identity.server_failover`, bascule vers un autre serveur.

### Tests

- Serveur LDAP de test servi en TLS 1.3 par une PKI de test : deux annuaires à la fois, même identifiant dans deux sources, groupes imbriqués des deux sortes, bascule, LDAP en clair refusé sans qu'aucune liaison parte, autorité étrangère, autre nom, TLS 1.2 refusés, TLS 1.2 admis avec l'option, compte de service refusé.
- Sur PostgreSQL : création, connexion d'un utilisateur d'annuaire avec TOTP, désactivation coupée en moins de 60 s, suppression, sortie des groupes, désactivation par un administrateur jamais levée, mot de passe changé.
- De bout en bout, chaque nuit, contre l'AD du laboratoire (ADR-0025, `identities-lab.yml`) : lecture en TLS 1.3, liaison, compte désactivé vu en moins de 60 s, refus du port 389 et d'une autre autorité.

### Kerberos : SPNEGO pour le portail (amendement du 2026-11-30, PR 15b)

Un administrateur déjà connecté à son domaine ouvre le portail sans retaper son mot de passe : le navigateur présente un ticket Kerberos (`Authorization: Negotiate`, RFC 4559). Le ticket remplace le **mot de passe** ; le second facteur reste exigé.

```toml
[[core.identity.kerberos]]
directory = "corp"                          # source [[core.identity.ldap]] des utilisateurs
realm = "CORP.EXAMPLE"
service_principal = "HTTP/bastion.corp.example"
keytab = { credential = "corp-http.keytab" }
# client_realms = ["CORP.EXAMPLE", "FILIALE.EXAMPLE"]   # défaut : realm seul
# max_skew_secs = 300                                  # 30 à 600
# require_sha2 = false                                 # true : RFC 8009 seul (sinon CFG-P027)
```

- **Plusieurs royaumes**, 16 au plus, chacun avec son principal de service et **son keytab**, lu une fois au démarrage dans un `SecretBytes` (*credential* systemd, ou fichier lisible du seul service : `CFG-P020` sinon). Le royaume qui accepte est celui que nomme le ticket (royaume et principal de service).
- **Rattachement** : chaque royaume est lié à une source LDAPS (`directory`). Le client `jdupont@CORP.EXAMPLE` est l'utilisateur `corp/jdupont` : le core le lit dans l'annuaire avec le compte de service (création, mise à jour, désactivation, groupes, comme à une connexion par mot de passe), **sans liaison**. Un compte désactivé dans l'annuaire, hors des groupes ou inconnu est refusé même avec un ticket valide, et la coupure en moins de 60 s s'applique aux sessions ouvertes ainsi. Un royaume sans annuaire n'existe pas : le core n'aurait aucun moyen de savoir qu'un compte est désactivé avant l'expiration du ticket (10 h).
- **Second facteur** : celui de l'utilisateur, comme pour le mot de passe : TOTP, ou code RADIUS si son annuaire est servi par une source RADIUS (section suivante).
- **NTLM refusé**, brut (`NTLMSSP`) ou proposé en premier dans SPNEGO (`KRB-E002`). Le core n'accepte qu'un `NegTokenInit` dont le **premier** mécanisme est Kerberos (OID standard ou celui des clients Windows) avec son jeton optimiste, ou un jeton Kerberos nu ; il ne demande jamais de second aller-retour.
- **Contrôles** (RFC 4120 § 3.2.3) : royaume et principal de service ; type de chiffrement et version de clé (`kvno`) présents dans le keytab ; ticket déchiffré et intègre, ni marqué invalide, ni expiré, ni pas encore valide (tolérance d'horloge, 5 min par défaut) ; clé de session d'un type admis ; authentifiant déchiffré, au nom du client du ticket, dans la tolérance d'horloge, avec la somme GSS (`0x8003`) ; authentifiant jamais vu (**cache anti-rejeu** en mémoire, 65 536 entrées au plus, chaque entrée gardée deux fois la tolérance) ; royaume du client admis (`client_realms`) ; client d'un seul composant (un utilisateur, pas un service) dont le nom en minuscules est un identifiant valide.
- **Authentification mutuelle** : si le client la demande, la réponse `200` porte `WWW-Authenticate: Negotiate <NegTokenResp>` avec l'`AP-REP` (`ctime`, `cusec`, numéro de séquence aléatoire, chiffré par la clé de session).
- **Cryptographie** (ADR-0009, dans `ostena-crypto::kerberos`), dans l'ordre de préférence de l'agent RDP (ADR-0019), RFC 8009 en tête :
  - `aes256-cts-hmac-sha384-192` (RFC 8009), sans écart ;
  - `aes256-cts-hmac-sha1-96` puis `aes128-cts-hmac-sha1-96` (RFC 3962), les types d'Active Directory : écart accepté le 2026-11-30, journalisé à chaque démarrage (`CFG-P027`) tant que le royaume n'a pas `require_sha2 = true`, qui les refuse pour le ticket comme pour la clé de session ;
  - **RC4 et DES jamais** (`KRB-E004`), quelle que soit l'option ; leurs clés de keytab sont ignorées.

  Le type d'un ticket est choisi par le KDC selon les clés du principal de service : pour qu'Active Directory délivre de l'AES-256, le compte du principal doit l'annoncer (`msDS-SupportedEncryptionTypes`) et le keytab en porter la clé (procédure dans `docs/exploitation/kerberos.md`). Au démarrage, le journal `identity.kerberos_realm` liste les types gardés du keytab, préféré en tête.
- **Pas de liaison de canal TLS** : le champ `Bnd` de la somme GSS n'est pas vérifié (les navigateurs ne le remplissent pas en HTTP). Un ticket intercepté ne sert pas deux fois (anti-rejeu), et TLS 1.3 protège le transport.

**Choix d'implémentation : une crate maison, `ostena-kerberos`.** Un accepteur minimal, sans dépendance hors de l'espace de travail : DER strict (étiquettes d'un octet, longueurs minimales sur quatre octets au plus), SPNEGO, `AP-REQ`, `Ticket`, `EncTicketPart`, `Authenticator`, `AP-REP`, keytabs au format `0x0502`, jeton de 64 Kio au plus. Deux cibles de fuzzing, `kerberos_token` et `kerberos_keytab`, avec un corpus rejoué en test (dont un jeton et un keytab réels de MIT Kerberos). Un KDC simulé (fonctionnalité `testing`) délivre keytabs et jetons pour les tests.

Alternatives écartées :

- **`sspi`** (déjà utilisée par le driver RDP) : elle sait jouer l'accepteur Kerberos, mais apporte sa propre cryptographie (`picky-krb`, RustCrypto, SHA-1, DES, RC4), dont l'usage est un écart confiné à `ostena-rdp` (ADR-0009, ADR-0019) ; l'étendre au core, qui détient les keytabs, élargirait cet écart. Elle tire aussi `picky`, une version préliminaire, et un client complet (NTLM, CredSSP, cartes à puce) dont l'accepteur HTTP n'a pas l'usage.
- **GSSAPI du système** (MIT ou Heimdal, par FFI) : du code C et du `unsafe` dans le core, une dépendance du système à l'exécution, et une cryptographie hors d'`ostena-crypto`.

**Route** : `POST /api/v1/session/negotiate` (publique, contrôles CSRF de toute méthode non `GET`), corps `{"totp": "…"}`. Sans en-tête `Authorization: Negotiate` (ou illisible, ou de plus de 64 Kio décodés) : `401` `WEB-E010` avec `WWW-Authenticate: Negotiate`, sans compter de tentative. Ensuite, la limite des tentatives de la connexion par mot de passe s'applique, et tout refus est `AUTH-E001` après le même plancher de durée, sans défi `Negotiate` (le navigateur ne boucle pas). Le tampon d'en-têtes de l'écouteur web passe de 16 à 96 Kio pour les tickets Windows qui portent beaucoup de groupes ; il ne grandit qu'à la demande.

**Événements d'audit.** `login.succeeded` porte désormais `auth_method` (`password` ou `kerberos`) pour le canal `web`, et, pour Kerberos, `principal` (`nom@ROYAUME`) et `enctype`, le type du ticket (`ticket/session` quand la clé de session est d'un autre type) : une connexion par un type SHA-1 se voit ainsi dans l'audit, connexion par connexion. Un ticket refusé donne `login.refused` (au mieux, sans utilisateur connu) avec la cause et le code `KRB-…` dans `reason` ; un code TOTP faux après un ticket valide compte comme un échec du compte, comme pour le mot de passe.

| Code | Sens |
|---|---|
| `KRB-E001` | jeton mal formé (DER, SPNEGO, GSS, `AP-REQ`, parties déchiffrées) |
| `KRB-E002` | NTLM, ou aucun mécanisme Kerberos en premier |
| `KRB-E003` | royaume ou principal de service inconnu |
| `KRB-E004` | type de chiffrement non admis, ou clé de cette version absente du keytab |
| `KRB-E005` | ticket ou authentifiant indéchiffrable ou altéré |
| `KRB-E006` | ticket expiré, pas encore valide, invalide, ou horloge du client hors tolérance |
| `KRB-E007` | authentifiant rejoué |
| `KRB-E008` | client refusé : royaume non admis, service, nom hors syntaxe |
| `KRB-E009` | keytab inutilisable (version, troncature, aucune clé du principal) : le core ne démarre pas (`CORE-E006`, qui porte le code `KRB-E009`) |
| `KRB-E010` | cache anti-rejeu plein |
| `WEB-E010` | ticket attendu (`WWW-Authenticate: Negotiate`) |
| `CFG-P027` | un royaume admet les types AES-SHA1 (sans `require_sha2`), écart accepté, journalisé à chaque démarrage (ADR-0009) |

**Tests.** KDC simulé : jeton accepté (SPNEGO standard, OID Windows, jeton nu, avec et sans authentification mutuelle), plusieurs royaumes, NTLM, rejeu, validité et tolérance, royaume du client, client de deux composants, types AES-SHA1 (ticket et clé de session 17 ou 18) acceptés puis refusés sous `require_sha2`, RC4 et DES refusés (ticket, clé de session, keytab), clés du keytab gardées dans l'ordre de préférence, autre `kvno`, somme GSS absente, autre clé de service, chaque octet altéré, keytab sans la clé. Sur PostgreSQL avec l'annuaire de test : `corp/jdupont` ouvre une session par ticket et TOTP ; code faux, rejeu, NTLM, utilisateur inconnu ou hors groupes, utilisateur désactivé dans l'annuaire refusés, avec leurs causes dans l'audit. Contre un vrai KDC MIT Kerberos 1.20 (test `real_kdc`, sur demande, procédure dans `docs/exploitation/kerberos.md`) : jeton de `curl --negotiate` accepté ; `AP-REP` accepté par la GSS-API MIT du client, en SPNEGO et en Kerberos nu, et refusé une fois altéré. Même preuve en AES-SHA1 contre MIT Kerberos 1.20.1 : tickets de types 18 et 17 (clé de session 18) acceptés, `AP-REP` accepté par le client ; keytab SHA-1 seul refusé sous `require_sha2`.

**Reste à prouver au laboratoire.** Un ticket délivré par le contrôleur de domaine AD du laboratoire (ADR-0025), en `aes256-cts-hmac-sha1-96`, depuis un poste Windows joint au domaine (Edge ou Chrome, OID Windows de SPNEGO) : les types sont ceux que MIT Kerberos produit et que les tests rejouent, mais les tickets Windows portent un PAC volumineux et le mécanisme Windows ; la preuve de bout en bout contre AD reste à faire au laboratoire.
### Sources fédérées : OIDC, SAML 2.0 et WebAuthn (amendement du 2026-11-30, PR 15)

Le portail accepte aussi les fournisseurs d'identité du client : plusieurs fournisseurs OpenID Connect et SAML 2.0 à la fois, à côté des annuaires et des comptes locaux. `ostena login` (CLI) n'en profite pas encore : le *device flow* est l'objet de la PR 15b.

Livraison en quatre parties (branches `m2/identities-sso-a` à `-d`) : **partie 1** (ce socle : vérification des assertions dans `ostena-crypto`, crate `ostena-authn` pour JOSE et OIDC, configuration, cet amendement), **partie 2** (parcours OIDC du core et du portail, second facteur, migration `0012`), **partie 3** (SAML 2.0), **partie 4** (WebAuthn).

#### Principes communs

- **Une source fédérée est une source** : un nom (`[a-z0-9][a-z0-9-]{0,31}`, pas `local`, unique parmi toutes les sources), des utilisateurs `source/identifiant`, un identifiant stable (`external_id`) : `sub` pour OIDC, le `NameID` persistant pour SAML. Un renommage chez le fournisseur renomme l'utilisateur, comme pour un annuaire ; deux sources ne fusionnent jamais leurs utilisateurs.
- **Création à la première connexion** (`identity.user_provisioned`), mise à jour à chaque connexion (nom d'affichage, groupes). Les **règles de groupes** associent une valeur de la revendication ou de l'attribut de groupes (un nom ou un identifiant d'objet) à un groupe du core ; `require_group` (par défaut) refuse un utilisateur sans groupe admis. Un fournisseur ne dit rien entre deux connexions : la désactivation passe par le refus du fournisseur à la connexion suivante, par la déconnexion propagée, par l'administrateur, et par la durée bornée des sessions (8 h au plus).
- **Aucune découverte imposée** : chaque point d'accès est écrit dans la configuration (`authorization_endpoint`, `token_endpoint`, `jwks_uri` ou `jwks_file` ; pour SAML, l'entité, les services et les clés de signature en fichier, sans métadonnées lues ni servies). Une installation hors ligne fournit les clés en fichier. Les points d'accès joints par le core (jeton, JWKS) sont des URL `https://` de la configuration, validées par le profil TLS des annuaires et par le seul fichier d'autorités du fournisseur (`ca_bundle`).
- **Algorithmes** : ES256 par défaut ; RS256 et PS256 par fournisseur, écart accepté de l'ADR-0009 (décision du 2026-11-30) (« Assertions des fournisseurs d'identité »), `CFG-P025` à chaque démarrage. L'algorithme d'un jeton est contrôlé contre la liste du fournisseur avant toute vérification.
- **Analyseurs** : JWS compact (16 Kio), JWKS (256 Kio, 64 clés), réponses du point de jeton (64 Kio), XML SAML et CBOR/COSE WebAuthn sont dans `ostena-authn`, sans réseau ni base, bornés, stricts (un membre JSON en double est refusé à toute profondeur), *fuzzés* : `oidc_jws`, `oidc_jwks`, puis `saml_xml` et `webauthn_cbor`.

#### OIDC : flux du code avec PKCE

```toml
[[core.identity.oidc]]
name = "entra"
label = "Compte de l'entreprise"
issuer = "https://login.corp.example/<tenant>/v2.0"
client_id = "…"
client_secret = { credential = "entra-client" }
authorization_endpoint = "https://login.corp.example/<tenant>/oauth2/v2.0/authorize"
token_endpoint = "https://login.corp.example/<tenant>/oauth2/v2.0/token"
jwks_uri = "https://login.corp.example/<tenant>/discovery/v2.0/keys"   # ou jwks_file
ca_bundle = "/etc/ostena/entra-ca.pem"
algorithms = ["ES256", "RS256"]      # RS256 : écart, CFG-P025 ; défaut ["ES256"]
groups_claim = "groups"
strong_amr = ["mfa"]                 # attestations d'authentification forte
groups = [{ claim = "5f2c…", group = "admins" }]
```

1. `GET /api/v1/sso/oidc/start?source=entra` tire 256 bits pour le navigateur, posés dans le cookie `__Host-ostena_sso` (`Secure`, `HttpOnly`, `SameSite=Lax`, dix minutes) ; le core ne garde que leur SHA-256, avec la source et un identifiant de flux, qui sert de `state`. Le vérificateur PKCE et le `nonce` sont dérivés du secret du cookie par HKDF-SHA-256 (étiquettes distinctes) : le core ne les stocke pas, et un `state` volé ne sert à rien sans le cookie.
2. Le navigateur est renvoyé (303) vers `authorization_endpoint` avec `response_type=code`, `client_id`, `redirect_uri` (`<core.web.origin>/api/v1/sso/oidc/callback`), `scope`, `state`, `nonce`, `code_challenge` (S256) et, si configurés, `acr_values` et `max_age`.
3. Au retour (`GET /api/v1/sso/oidc/callback`, seule route `GET` qui a un effet : le fournisseur y renvoie le navigateur par une navigation ; elle répond toujours `303`, vers `/?sso=ok` avec le cookie de session ou vers `/?sso_error=<code>`, et efface le cookie du flux), le flux doit exister, ne pas être consommé ni expiré, et le cookie présenté doit être le sien ; il est consommé une fois pour toutes. Le core échange le code au point de jeton (`client_secret_basic`, `code_verifier`), garde le seul jeton d'identité (le jeton d'accès n'est ni gardé ni journalisé) et le vérifie : signature par une clé du JWKS et un algorithme admis, `typ`, `iss` exact, `aud` et `azp`, `exp`, `iat` (dix minutes au plus) et `nbf` à la tolérance d'horloge près (`clock_skew_secs`, 60 s par défaut, 300 au plus), `nonce`, `sub`, `auth_time` si `max_age`.
4. **JWKS en cache** : lu au démarrage (fichier, puis point d'accès), gardé en mémoire ; un `kid` inconnu provoque une seule relecture, au plus une par minute et par fournisseur, ce qui suit les rotations de clés sans permettre de faire marteler l'IdP.
5. **Déconnexion propagée** : l'IdP peut révoquer les sessions par le canal arrière (*Back-Channel Logout* 1.0) : `POST /api/v1/sso/oidc/backchannel-logout?source=…`, jeton de déconnexion signé et vérifié comme un jeton d'identité, sans `nonce`, avec l'événement attendu et un `jti` refusé s'il a déjà servi ; les sessions de ce `sid`, ou de ce `sub` sans `sid`, sont révoquées (`login_session.revoked`, `revoked_by` `idp:<source>`). À la déconnexion d'une session OIDC, le portail renvoie le navigateur vers `end_session_endpoint` s'il est configuré (`client_id`, `post_logout_redirect_uri`).

#### Second facteur selon l'attestation de la source

Le core exige son second facteur (TOTP ou WebAuthn) **sauf** si la source atteste d'une authentification forte : `acr` dans `strong_acr` ou une valeur d'`amr` dans `strong_amr` (OIDC), `AuthnContextClassRef` dans `strong_authn_contexts` (SAML). Les listes sont vides par défaut : sans configuration, le second facteur est toujours exigé. Quand il l'est, la session du portail s'ouvre **en attente** : seules `GET /api/v1/session`, `DELETE /api/v1/session` et `POST /api/v1/session/second-factor` lui répondent (`WEB-E009` sinon) ; le code TOTP est vérifié comme à la connexion par mot de passe (verrouillage du compte après `max_failures` échecs, pas de rejeu d'un pas), et le cookie de session change de valeur quand l'attente est levée. Un utilisateur fédéré sans second facteur enrôlé ne peut pas lever l'attente : il est enrôlé comme un utilisateur d'annuaire, une fois créé (`ostena core user totp-enroll`). Un utilisateur fédéré sans second facteur enrôlé alors qu'il est dû est refusé dès le retour du fournisseur (`SSO-E010`), avant toute session. Une action sensible (`WEB-E011`) se confirme par le second facteur sur la même route, ou auprès de la source (voir « Ré-authentification auprès de la source ») : l'utilisateur fédéré n'a pas de mot de passe pour `reauthenticate`, et une session sans source d'identité n'a accès à aucune des deux routes (`WEB-E006`).

#### SAML 2.0 (PR 15, partie 3)

```toml
[[core.identity.saml]]
name = "adfs"
label = "Annuaire de l'entreprise"
idp_entity_id = "https://sts.corp.example/adfs/services/trust"   # unique parmi les fournisseurs SAML
sso_url = "https://sts.corp.example/adfs/ls/"                    # HTTP-Redirect
slo_url = "https://sts.corp.example/adfs/ls/"                    # facultatif : déconnexion propagée
idp_certificate = "/etc/ostena/adfs-signing.pem"                 # certificats ou clés publiques PEM
algorithms = ["ES256", "RS256"]       # RS256 : écart, CFG-P025 ; défaut ["ES256"]
# username_attribute = "…"           # défaut : le NameID
groups_attribute = "http://schemas.xmlsoap.org/claims/Group"
groups = [{ claim = "Ostena-Admins", group = "admins" }]
strong_authn_contexts = ["urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor"]
# allow_idp_initiated = false        # true : CFG-P026, justification exigée en production
```

- *Web Browser SSO* : `GET /api/v1/sso/saml/start?source=…` tire 256 bits pour le navigateur, posés dans le cookie `__Host-ostena_saml` (`Secure`, `HttpOnly`, dix minutes, **`SameSite=None`** : la réponse revient par un POST intersite, qui ne porte pas un cookie `Lax`) ; le core ne garde que leur SHA-256. L'`ID` de l'`AuthnRequest` est dérivé du secret du cookie par HKDF-SHA-256 : le core ne le stocke pas. La demande part par HTTP-Redirect (DEFLATE en blocs stockés, sans dépendance), la réponse revient par HTTP-POST sur `POST /api/v1/sso/saml/acs`, service unique du core : le fournisseur est désigné par l'`Issuer` du message, d'où l'unicité d'`idp_entity_id`, puis tout est vérifié avec ses clés et ses règles. Une réponse doit répondre à la demande du flux de **ce** navigateur (`InResponseTo`, flux consommé une fois). L'entité du core est `<core.web.origin>/api/v1/sso/saml/metadata` par défaut (`sp_entity_id` sinon) ; le service de consommation est `<core.web.origin>/api/v1/sso/saml/acs`.
- **Le parcours initié par l'IdP est désactivé par défaut** : une réponse sans `InResponseTo` est refusée (`SSO-E002`). L'activer (`allow_idp_initiated = true`) exige une justification écrite d'au moins vingt caractères (`idp_initiated_justification`), journalisée à chaque démarrage (`CFG-P026`, toléré) ; sans elle, refus en production (`CFG-P026`). Même activé, une réponse qui porte un `InResponseTo` exige le flux de son navigateur.
- **Signature XML exigée** sur l'assertion ou sur la réponse qui la contient : ECDSA-SHA256 (signature au format fixe *r‖s*) ou, en écart `CFG-P025`, RSA-SHA256 ; empreinte SHA-256 ; canonicalisation exclusive sans commentaires (`xml-exc-c14n#`, avec `InclusiveNamespaces`) ; transformations exactement *enveloped-signature* puis exc-c14n. La clé est celle du fichier de la configuration (certificats, dont seule la clé compte, ou clés publiques), jamais la `KeyInfo` du message ; au démarrage, une clé au moins doit convenir à un algorithme admis.
- **Pas d'emballage de signature (XSW)** : l'analyseur XML est maison et minimal (`ostena-authn::xml` : pas de DTD, pas d'entité autre que les cinq prédéfinies et les références numériques, pas de CDATA ni d'instruction de traitement, 256 Kio, profondeur 48, 4 096 éléments, 64 attributs) ; la signature doit être un enfant direct de l'élément signé, une seule par élément, avec une seule référence qui désigne par son `ID` cet élément même ; les `ID` sont uniques dans le document ; le core ne lit que l'arbre vérifié, jamais le document d'origine. L'assertion est ensuite contrôlée : statut `Success`, `Destination`, émetteur, audience (chaque `AudienceRestriction`), confirmation *bearer* avec `Recipient`, `NotOnOrAfter` et `InResponseTo`, `NotBefore`/`NotOnOrAfter` des conditions à la tolérance près ; l'`ID` de l'assertion est gardé dans `federated_replay` jusqu'à son échéance plus cinq minutes et refusé s'il revient (`SSO-E008`). Une assertion chiffrée (`EncryptedAssertion`) est refusée (`SSO-E005`) : le canal est TLS jusqu'au navigateur, et le core n'a pas de clé de déchiffrement.
- **Déconnexion propagée** (*Single Logout*) : une `LogoutRequest` signée de l'IdP, **par HTTP-POST** sur `POST /api/v1/sso/saml/slo`, à usage unique, dont la `Destination`, si elle est présente, est exactement l'URL de ce service (une demande signée pour un autre fournisseur de services du même IdP est refusée), révoque les sessions de son `NameID` (et de ses `SessionIndex`, s'il en nomme) (`login_session.revoked`, `revoked_by` `idp:<source>`) ; le navigateur repart vers `slo_url` avec la `LogoutResponse` du core. La liaison HTTP-Redirect d'une demande de l'IdP (signature dans la requête, message compressé) n'est pas prise en charge. À la déconnexion d'une session SAML, le portail envoie le navigateur vers `slo_url` avec une `LogoutRequest` (`NameID`, `SessionIndex`) ; la réponse de l'IdP revient sur `/api/v1/sso/saml/slo` (`GET` ou `POST`) et mène au portail, sans contrôle : la session est déjà fermée.
- **Demandes du core signées à la demande de l'IdP** : `sign_requests = true` sur un fournisseur signe ses `AuthnRequest`, `LogoutRequest` et `LogoutResponse` avec la clé SAML du core, `core.identity.saml_signing_key` (ECDSA P-256, PKCS#8, dans un credential systemd comme les autres clés du core ; une clé, un usage : `CFG-V016` sur les sources, refus au démarrage d'une clé identique à une autre). La signature suit la liaison HTTP-Redirect (`SigAlg` = `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, `Signature` = `r‖s` en base64, sur la requête telle qu'envoyée) : rien n'est ajouté au XML. Seul ECDSA P-256 / SHA-256 est employé, aucun algorithme n'est négociable par l'IdP. `sign_requests` sans clé est refusé à la validation (`CFG-V020`) ; sans `sign_requests`, les demandes partent non signées comme avant. `ostena ca key new --certificate-out … --certificate-name …` écrit en plus un certificat autosigné de la clé, pour un IdP qui la prend dans un certificat : seule la clé compte pour lui, il ne s'agit pas d'une autorité.
- Sous les routes du portail, `POST /api/v1/sso/saml/acs` et `POST /api/v1/sso/saml/slo` sont exemptées des contrôles CSRF (ADR-0020) : postées par la page de l'IdP, signées, à usage unique, et liées au navigateur pour la connexion.

#### WebAuthn/FIDO2 (PR 15, partie 4)

Second facteur au même titre que le TOTP : une clé de sécurité (ou un authentificateur de plateforme) remplace le code TOTP dans la même requête, sans rien changer au premier facteur ni au verrouillage du compte.

- **Enregistrement** depuis une session du portail fraîchement authentifiée (`WEB-E007` sinon) : `POST /api/v1/webauthn/credentials/challenge` donne les options (défi de 32 octets, `rpId`, identifiant de l'utilisateur, algorithmes admis, authentificateurs déjà enregistrés à exclure), puis `POST /api/v1/webauthn/credentials` porte la réponse de `navigator.credentials.create`. Attestation `none` : l'authentificateur est rattaché à un compte déjà authentifié, aucune chaîne de fabricant n'est vérifiée. Le cookie de session change de valeur (nouveau moyen d'authentification), `webauthn.credential_registered` est écrit avec l'algorithme. 16 authentificateurs actifs au plus par utilisateur, nommés de 1 à 64 caractères. La liste (`GET /api/v1/webauthn/credentials`) et le retrait (`DELETE /api/v1/webauthn/credentials/{id}`, frais) ne montrent et ne touchent que ceux de l'utilisateur de la session ; un retrait désactive sans effacer.
- **Assertion** : `POST /api/v1/webauthn/challenge` (public, compté par le limiteur de tentatives) donne un défi sans aucune liste d'authentificateurs : les clés sont découvrables, et la réponse ne dit rien d'aucun compte. L'assertion part ensuite dans le champ `webauthn` de `POST /api/v1/session`, de `POST /api/v1/session/reauthenticate` ou de `POST /api/v1/session/second-factor`, à la place de `totp` (exactement l'un des deux, `WEB-E006` sinon). Elle est vérifiée dans la transaction de la connexion, verrous pris : défi consommé quel que soit le résultat (y compris avec un mauvais mot de passe), authentificateur actif **de cet utilisateur** (`userHandle`, s'il est donné, égal à son identifiant), `type`, défi et origine exacts dans `clientDataJSON`, empreinte du `rpId` (l'hôte de `core.web.origin`), présence **et** vérification de l'utilisateur (`UP` et `UV`), signature, compteur qui avance. Le champ `second_factor` de `login.succeeded` vaut `webauthn`.
- **Défi lié au navigateur** : comme un flux OIDC, un défi n'est valable qu'avec le cookie `__Host-ostena_webauthn` posé par la route qui l'a émis (256 bits, `SameSite=Strict`, deux minutes) ; le core ne garde que l'empreinte SHA-256 du cookie, dans `federated_flow` (`webauthn-login`, `webauthn-register` lié à l'utilisateur). Le premier usage le consomme.
- **Algorithmes** : ES256 ; RS256 en plus avec `core.web.webauthn_rs256 = true`, écart accepté `CFG-P025` de l'ADR-0009, journalisé à chaque démarrage et à chaque enregistrement RSA. EdDSA est refusé (`WAN-E003`).
- **Clone** : un compteur qui ne progresse pas (alors que l'un des deux n'est pas nul) désactive l'authentificateur (`webauthn.credential_disabled`, protecteur, motif `WAN-E005`) ; la connexion est refusée, sans compter un échec du compte : rien n'a été deviné.
- **Le TOTP reste la base** : WebAuthn s'ajoute, il ne remplace pas l'enrôlement TOTP (ni le second facteur RADIUS d'un annuaire, pour lequel une assertion tient lieu de code : RADIUS n'est alors pas interrogé). Un utilisateur qui perd ses clés se connecte avec son code. La connexion Kerberos (`/api/v1/session/negotiate`) reste au code TOTP.
- **Origine** : la `Permissions-Policy` du portail passe `publickey-credentials-get` et `publickey-credentials-create` à `(self)`.
- **Portail** : la page de connexion propose, après « Se connecter », « Se connecter avec une clé de sécurité » (mot de passe et clé, sans code ; l'ordre de tabulation identifiant, mot de passe, code reste inchangé) ; l'attente du second facteur d'une session fédérée se lève aussi par une clé. La vue « Clés de sécurité » liste, enregistre (nom de 1 à 64 caractères) et retire les clés de l'utilisateur. Sur `WEB-E007` ou `WEB-E011`, la vue concernée (administration, clés) demande une authentification récente dans un même formulaire : mot de passe et code ou clé pour une session locale ; code, clé ou source d'identité (`POST /api/v1/sso/reauthenticate`, retour sur la vue quittée) pour une session fédérée ; puis rejoue le changement une fois. Le portail ne vérifie rien lui-même : il transmet les réponses de l'authentificateur en base64url. Le test de bout en bout (`portal/e2e/tests/keys.spec.ts`) passe par un authentificateur virtuel de Chromium (protocole DevTools) : enregistrement, connexion par clé, retrait après ré-authentification ; Firefox n'a pas d'authentificateur virtuel pilotable et le saute.

#### Ré-authentification auprès de la source (PR 15, partie 4)

Une session ouverte par une source fédérée n'a pas de mot de passe local : une action sensible (`WEB-E011`, ADR-0020) se confirme soit par le second facteur (`POST /api/v1/session/second-factor`, code TOTP ou assertion WebAuthn), soit **auprès de la source elle-même** :

- `POST /api/v1/sso/reauthenticate` (session non en attente, `WEB-E006` pour une session sans source) enregistre un flux lié à la session courante (`federated_flow.login_session_id`, migration `0015_federated_reauthentication`) et renvoie l'URL du fournisseur de la session (`{"redirect_url": …}`) avec le cookie du flux : OIDC avec `prompt=login` et `max_age=0`, SAML avec `ForceAuthn="true"`. Le portail y envoie le navigateur.
- Au retour (callback OIDC ou ACS SAML), toutes les vérifications d'une connexion s'appliquent, puis : l'instant d'authentification (`auth_time` OIDC, contrôlé par `max_age` ; `AuthnInstant` SAML) doit être postérieur au début du flux, à la tolérance d'horloge près (`SSO-E007` sinon : un fournisseur qui ignore `prompt=login` ou `ForceAuthn` ne rafraîchit rien) ; la session doit être de la même source, du même sujet, ni en attente, ni révoquée, ni expirée (`SSO-E009` sinon). Aucune nouvelle session n'est ouverte : l'empreinte du cookie change, l'authentification est datée de maintenant, et `web_session.reauthenticated` est écrit (`identity_source`, `second_factor` = `source`) ; le navigateur revient sur `/?sso=ok`.
- Le second facteur n'est pas redemandé : le fournisseur vient d'authentifier de nouveau la personne, et la session avait déjà levé son attente.

#### Base (migration `0012_federated_identities`, PR 15, partie 2)

- `app_user` : `directory_dn` devient facultatif pour une source non locale (un utilisateur fédéré n'a pas de DN).
- `federated_flow` : flux en cours (OIDC, SAML, défis WebAuthn) : source, empreinte du cookie, échéance, consommation ; un flux n'est consommé qu'une fois.
- `federated_replay` : identifiants déjà vus (`jti` d'un jeton de déconnexion, identifiant d'assertion SAML) jusqu'à leur échéance.
- `web_session` : `second_factor_pending`, `identity_source`, `idp_subject`, `idp_session` (pour la déconnexion propagée).
- `webauthn_credential` : authentificateurs enregistrés (identifiant, clé COSE, algorithme, compteur).
- Migration `0015_federated_reauthentication` (partie 4) : `federated_flow.login_session_id`, la session qu'un flux de ré-authentification confirme (absente pour une connexion).

#### Événements d'audit

| Événement | Classe | Quand |
|---|---|---|
| `login.federated` | accordant | une source fédérée a authentifié l'utilisateur ; session ouverte, en attente du second facteur ou non (`identity_source`, `signature_algorithm`, `second_factor`) |
| `login.succeeded` | accordant | session pleinement authentifiée (second facteur levé ou attesté par la source) |
| `login.refused` | protecteur ou au mieux | assertion refusée (motif et code `SSO-…` dans l'audit seul), second facteur faux |
| `login_session.revoked` | protecteur | déconnexion propagée par la source (`revoked_by` `idp:<source>`) |
| `identity.logout_propagated` | au mieux | déconnexion envoyée à la source |
| `webauthn.credential_registered` | accordant | authentificateur enregistré (`authenticator_id`, `signature_algorithm`) |
| `web_session.reauthenticated` | accordant | session fédérée ré-authentifiée par sa source ou par le second facteur (`identity_source`, `second_factor`) |
| `webauthn.credential_disabled` | protecteur | authentificateur retiré par son utilisateur, ou compteur qui recule (`authenticator_id`, `reason`) |

#### Codes

| Code | Sens |
|---|---|
| `SSO-E001` | source inconnue ou non fédérée |
| `SSO-E002` | flux inconnu, expiré, déjà consommé ou lié à un autre navigateur ; réponse SAML non sollicitée sans `allow_idp_initiated` |
| `SSO-E003` | erreur renvoyée par la source (`error`, statut SAML) |
| `SSO-E004` | point d'accès de la source injoignable ou en erreur (jeton, JWKS) |
| `SSO-E005` | assertion mal formée (JWS, JSON, XML) |
| `SSO-E006` | signature invalide, clé inconnue, algorithme non admis |
| `SSO-E007` | revendication refusée : émetteur, audience, `nonce`, période de validité, destinataire |
| `SSO-E008` | rejeu d'un identifiant d'assertion ou de jeton |
| `SSO-E009` | utilisateur refusé : hors des groupes admis, désactivé, verrouillé, nom invalide ou déjà pris |
| `SSO-E010` | second facteur exigé et aucun TOTP enrôlé |
| `WEB-E009` | second facteur exigé avant cette action |
| `WAN-E001` | WebAuthn : défi absent, inconnu, expiré, déjà consommé ou lié à un autre navigateur |
| `WAN-E002` | WebAuthn : type de cérémonie, origine ou `rpId` étrangers |
| `WAN-E003` | WebAuthn : algorithme non admis (EdDSA, RS256 sans `webauthn_rs256`) ou clé COSE invalide |
| `WAN-E004` | WebAuthn : données mal formées, signature invalide, présence ou vérification de l'utilisateur absente |
| `WAN-E005` | WebAuthn : compteur de signatures qui recule (clone possible) : authentificateur désactivé |
| `WAN-E006` | WebAuthn inactif sur ce core, authentificateur déjà enregistré, ou 16 déjà actifs (409) |
| `CFG-P025` | un fournisseur admet des assertions RSA, ou `core.web.webauthn_rs256` : écart accepté, journalisé à chaque démarrage (ADR-0009) |
| `CFG-P026` | parcours SAML initié par l'IdP sans justification, refusé en production ; avec elle, journalisé à chaque démarrage |

### Autorisation de poste : `ostena login --device` (amendement du 2026-11-30, PR 15b)

`ostena login` demande le mot de passe et le code TOTP. Un utilisateur qui entre dans le portail par un ticket Kerberos, ou par une source fédérée, n'a pas forcément de mot de passe que le core connaisse. L'autorisation de poste de la RFC 8628 (*device authorization grant*) lui ouvre quand même une session de terminal : le poste demande un code, l'utilisateur le confirme dans le portail où il est déjà connecté.

1. Le poste génère sa clé de session (comme `ostena login`) et appelle `POST /v1/device/authorize` (API de connexion, ADR-0015) avec la clé publique et une durée facultative. Le core répond un **code de poste** (256 bits aléatoires, base64url, secret porteur du poste ; le core n'en garde que le SHA-256), un **code utilisateur** de 8 lettres de `BCDFGHJKLMNPQRSTVWXZ` (affiché `BCDF-GHJK` : ni voyelle ni chiffre, donc ni mot ni confusion `0`/`O`), l'adresse de la vue « Autoriser un poste » du portail (`core.web.origin` suivie de `/#device`), la durée de vie (600 s) et l'intervalle d'interrogation (5 s). Sans `[core.web]`, `AUTH-E006`.
2. Le terminal affiche le code utilisateur, l'adresse du portail et l'**empreinte de la clé** (`SHA256:…`, comme `ssh-keygen -l`).
3. Dans le portail, l'utilisateur saisit le code (`POST /api/v1/device/lookup`) et voit l'adresse du poste, l'heure de la demande et l'empreinte de la clé ; il les compare à son terminal, puis approuve ou refuse (`POST /api/v1/device/decision`, authentification de moins de 5 minutes exigée, `WEB-E007`). L'approbation lie l'autorisation à son compte. Une adresse `verification_uri_complete` (code dans l'URL) n'est pas proposée : un lien reçu tout fait est le vecteur d'hameçonnage de ce flux.
4. Le poste interroge `POST /v1/device/token` avec son code de poste. Réponses : en attente (`AUTH-E007`, `authorization_pending`), trop tôt (`AUTH-E008`, `slow_down` : l'intervalle s'allonge de 5 s), expiré, inconnu ou déjà utilisé (`AUTH-E009`, `expired_token`), refusé (`AUTH-E010`, `access_denied`). Approuvée, l'interrogation suivante **consomme** l'autorisation et ouvre, dans la même transaction, la session de connexion de l'utilisateur pour la clé donnée à l'étape 1 : même certificat, même durée bornée, mêmes fichiers qu'`ostena login`. L'utilisateur est verrouillé (`FOR SHARE`) et revérifié actif juste avant : désactivé entre l'approbation et l'interrogation, rien ne s'ouvre.

**Bornes.** 1 024 autorisations en attente au plus, 5 par adresse de poste (`AUTH-E002` au-delà) ; les expirées sont effacées à chaque nouvelle demande. Avec 2^34,6 codes possibles, deviner un code en attente demande en moyenne 2^24 essais : le portail en accorde 5 par utilisateur, puis un toutes les 30 s (`AUTH-E002`), lectures et décisions comprises. Les interrogations ne consomment pas les tentatives de l'adresse (le code de poste n'est pas devinable et le core impose l'intervalle), sinon un poste en attente épuiserait celles de ses voisins derrière la même adresse. Un code utilisateur mal formé est `WEB-E006` ; inconnu, expiré ou décidé, `WEB-E005`.

**Pas de second facteur sur le poste.** La session du portail qui approuve a déjà passé les deux facteurs (ou l'attestation de sa source), et depuis moins de 5 minutes. `login.succeeded` porte `auth_method = device`, `second_factor = portal` et `device_request`, l'identifiant de l'autorisation, qui relie la session aux enregistrements `device.*`.

**Base (migration `0013_device_authorization`).** Table `device_authorization` : SHA-256 du code de poste (unique), code utilisateur (unique), clé publique, durée demandée, adresse du poste, dates de demande, d'expiration et de prochaine interrogation permise, état (`pending`, `approved`, `denied`, `consumed`), utilisateur et date de la décision (présents exactement hors de `pending`). Le rôle du service y a `SELECT`, `INSERT`, `UPDATE` et `DELETE` (effacement des expirées).

**Événements d'audit.** `device.requested` (accordant, acteur l'adresse du poste ; empreinte de la clé, expiration), `device.approved` (accordant, écrit dans la transaction de l'approbation : pas d'enregistrement, pas d'approbation), `device.denied` (protecteur : le refus tient même si l'enregistrement échoue), avec l'utilisateur, `device_request`, l'adresse du poste, celle du navigateur (`source`) et l'empreinte. Le journal porte `device.rate_limited` (agrégé) quand un utilisateur dépasse la limite des codes.

**Tests.** Sur PostgreSQL : flux complet (demande, en attente, `slow_down`, lecture, approbation, certificat de la clé du poste, durée demandée, une seule session, code consommé), refus, expiration, code inconnu, utilisateur désactivé après l'approbation, clé invalide, bornes par adresse et effacement des expirées, sans portail. Par l'écouteur web : lecture du code tapé en minuscules avec espace, approbation, code décidé inconnu, limite par utilisateur, décision refusée sans authentification récente. Côté poste : `ostena login --device` contre un core simulé (en attente, `slow_down`, certificat, fichiers écrits, empreinte affichée égale à celle de la clé). Les messages sont dans la cible de fuzzing `login_messages`.

### RADIUS : second facteur (amendement du 2026-11-30, PR 15b)

Beaucoup de clients ont déjà un serveur d'OTP (jetons matériels, application mobile, notification) joignable en RADIUS. Pour les utilisateurs des annuaires qu'une source RADIUS sert, le core lui confie le **second facteur** : le code saisi à la place du code TOTP lui est envoyé, et son verdict décide. Le premier facteur ne change pas (mot de passe de l'annuaire ou ticket Kerberos).

```toml
[[core.identity.radius]]
name = "otp"
directories = ["corp"]                           # annuaires dont les utilisateurs passent par RADIUS
servers = ["radsec://otp1.corp.example", "radsec://otp2.corp.example:2083"]
ca_bundle = "/etc/ostena/otp-ca.pem"             # seule confiance pour les serveurs
certificate = "/etc/ostena/otp-client.pem"       # certificat présenté par le core (TLS mutuel)
private_key = { credential = "otp-client.key" }
# server_name = "otp.corp.example"               # nom vérifié, défaut : l'hôte de chaque serveur
# nas_identifier = "ostena"
# timeout_secs = 5                               # par serveur, 1 à 30
```

- **RADIUS/1.1 (RFC 9765) sur `RadSec` (RFC 6614), et rien d'autre.** TLS 1.3 sur le profil figé du tunnel (`SecP256r1MLKEM768`, ECDSA P-256, AES-256-GCM, ni reprise ni 0-RTT), comme l'export syslog : c'est au serveur de s'adapter. Le core présente toujours son certificat (RFC 6614 § 2.3) et n'offre que l'ALPN `radius/1.1` ; un serveur qui ne le choisit pas est refusé (`RAD-E003`). Il n'y a donc **ni secret partagé, ni MD5** : pas d'authentificateur de réponse, pas d'obscurcissement de `User-Password` (envoyé en clair dans TLS, RFC 9765 § 5.1), pas de `Message-Authenticator` (jamais envoyé, ignoré s'il est reçu, § 5.2). L'attaque BlastRADIUS (contrefaçon de l'authentificateur MD5) n'a rien à contrefaire, et TLS protège l'intégrité de chaque paquet.
- **RADIUS classique (UDP, MD5) n'existe pas** dans le core : une adresse doit être `radsec://` (`CFG-V020` sinon, en tout mode), et le champ `secret` est inconnu. L'admettre serait un nouvel écart cryptographique (MD5), non décidé (ADR-0009).
- **Requête** : `Access-Request` avec `User-Name` (l'identifiant de l'utilisateur dans son annuaire, `jdupont`), `User-Password` (le code), `NAS-Identifier` ; un jeton aléatoire de 32 bits, que la réponse doit reprendre. Une connexion TLS par requête : aucun état entre deux connexions, une poignée de main de quelques millisecondes face à un budget de connexion en secondes.
- **Verdict** : `Access-Accept` valide le second facteur ; `Access-Reject` est un code faux, compté comme un échec du compte (verrouillage après `max_failures`) ; `Access-Challenge` n'est pas pris en charge (`RAD-E005`, refus non compté). Un serveur injoignable, muet dans le délai ou sans RADIUS/1.1 laisse la place au suivant ; une réponse mal formée ou `Protocol-Error` est finale. Quand aucun serveur ne décide, la connexion est refusée (`AUTH-E001`) **sans compter d'échec** : la panne n'est pas celle de l'utilisateur.
- **Ordre** : le code part vers RADIUS seulement quand le premier facteur tient (mot de passe lié à l'annuaire, ou ticket accepté et compte actif), hors de toute transaction et de tout créneau de hachage. Le verrouillage et l'état du compte sont ensuite vérifiés sous verrou, comme pour le TOTP ; un compte verrouillé est refusé même si RADIUS accepte, sans que la réponse le distingue.
- **Pas d'enrôlement** : un utilisateur servi par RADIUS n'a pas besoin de TOTP ; sa ligne `user_credential` (sans secret) est créée à la première tentative pour porter les compteurs d'échec. Un TOTP enrôlé auparavant est ignoré tant que la source RADIUS le sert.
- **Comptes locaux** : toujours TOTP. Une source RADIUS ne sert que des annuaires (16 sources au plus, un annuaire dans une source au plus, 8 serveurs par source).

**Choix d'implémentation : une crate maison, `ostena-radius`.** Codec de paquets RADIUS/1.1 (longueurs strictes, 4 096 octets au plus), client asynchrone sur `tokio-rustls` avec la configuration TLS d'`ostena-crypto::tls::radius`, aucune dépendance nouvelle. Une cible de fuzzing, `radius_packet`, avec un corpus rejoué en test, et un serveur `RadSec` de test (fonctionnalité `testing`). Les crates RADIUS existantes implémentent RADIUS classique (MD5) et non RADIUS/1.1.

**RADIUS comme source d'identités** (premier facteur, attributs de groupe) : non retenu. Un serveur RADIUS ne permet ni de lire un utilisateur hors connexion ni de savoir qu'il est désactivé : la coupure en moins de 60 s (ADR-0021) n'y aurait pas de prise. Les utilisateurs restent ceux d'un annuaire LDAPS.

**Événements d'audit.** `login.succeeded` porte `second_factor` (`totp` ou `radius`), pour les canaux `cli` et `web`. Un code refusé donne `login.refused` avec la raison « code refusé par le serveur RADIUS » ; un serveur qui ne décide pas, la raison et le code `RAD-…`. Le journal porte `login.radius_unavailable` avec le code et le serveur.

| Code | Sens |
|---|---|
| `RAD-E001` | réponse mal formée, autre jeton ou code inattendu |
| `RAD-E002` | aucun serveur joignable (TCP, TLS, certificat) |
| `RAD-E003` | le serveur ne propose pas RADIUS/1.1 |
| `RAD-E004` | pas de réponse dans le délai |
| `RAD-E005` | `Access-Challenge`, non pris en charge |
| `RAD-E006` | `Protocol-Error` du serveur |
| `RAD-E007` | réglages inutilisables (au démarrage) |
| `RAD-E008` | requête impossible : nom ou code vide ou trop long (128 octets) |

**Tests.** Serveur `RadSec` de test : verdicts, repli sur le serveur suivant (fermé, muet), RADIUS classique refusé, réponse finale mal formée, autre jeton, `Protocol-Error`, autre autorité, poignée de main du profil (TLS mutuel, ALPN, clé RSA refusée). Sur PostgreSQL avec l'annuaire de test : `corp/mmartin`, sans TOTP, se connecte avec son mot de passe et un code accepté ; mot de passe faux sans requête RADIUS, code refusé compté, défi refusé sans être compté, `second_factor = radius` dans l'audit.

**Reste à prouver.** Aucun serveur RADIUS/1.1 n'était disponible pour un test réel (FreeRADIUS 3.2.5 installé sur le poste de développement ne connaît pas RFC 9765, et son OpenSSL n'offre pas `SecP256r1MLKEM768`). L'interopérabilité est à vérifier au laboratoire avec un serveur qui implémente RADIUS/1.1 sur TLS 1.3 avec le groupe hybride.

## Conséquences

- Le bastion se branche sur plusieurs annuaires sans fusionner leurs comptes. Les comptes locaux restent le recours quand les annuaires tombent.
- La coupure en moins de 60 s coûte une recherche par source toutes les 20 s, limitée aux utilisateurs connectés, plus une passe complète tous les quarts d'heure.
- **Écart TLS**, accepté (ADR-0009) : échange de clés classique et certificats RSA vers les annuaires, et TLS 1.2 (ECDHE, AES-256-GCM, EMS) pour les seules sources qui l'admettent. Une source TLS 1.2 se voit dans les journaux à chaque démarrage et à chaque connexion.
- **Pas de contrôle de périmètre complet** (ADR-0005) sur les serveurs d'annuaire : ce sont des adresses de la configuration, pas d'une cible ni d'un grant, et la connexion vient du core. Seules les adresses de métadonnées cloud du plancher sont refusées. À reconsidérer si une source pouvait être désignée par un utilisateur.
- Un client LDAP maison est à maintenir. Il est petit, sans dépendance et fuzzé, mais il ne parle que le sous-ensemble utile : pas de SASL (Kerberos, GSSAPI), pas d'écriture dans l'annuaire, pas de référence suivie.
- Le TOTP reste administré dans le core, utilisateur par utilisateur. Une source fédérée peut en dispenser ses utilisateurs en attestant d'une authentification forte (`acr`, `amr`, `AuthnContextClassRef`), selon une liste écrite dans la configuration (amendement du 2026-11-30).
- Les utilisateurs fédérés ne sont relus qu'à leur connexion : sans synchronisation, un compte supprimé chez le fournisseur garde ses sessions ouvertes jusqu'à leur fin, sauf déconnexion propagée. Rattacher une source fédérée à un annuaire synchronisé (même `external_id`) est une évolution possible.
- Les groupes du core existent avant la décision d'accès qui les lira (PR 10).
- **Kerberos** (amendement du 2026-11-30) : l'authentification unique du portail repose sur un accepteur maison de moins de 2 000 lignes, tests et KDC simulé compris, fuzzé, sans dépendance nouvelle. Elle préfère les tickets RFC 8009 et admet, en écart accepté le 2026-11-30, les types AES-SHA1 d'Active Directory (ADR-0009), refusables par royaume (`require_sha2`) ; RC4 et DES restent refusés, ce qui exclut les comptes de service Active Directory sans clé AES.
- **Autorisation de poste** (amendement du 2026-11-30) : `ostena login --device` ouvre une session de terminal à qui n'entre que par le portail, sans dépendance nouvelle. Sa sûreté repose sur l'utilisateur, qui compare l'empreinte de clé affichée par son terminal à celle du portail avant d'approuver : une approbation inattentive donnerait une session au poste d'un autre. D'où l'authentification récente exigée, l'empreinte et l'adresse montrées, et l'absence de lien tout fait.
- **RADIUS** (amendement du 2026-11-30) : second facteur confié aux serveurs d'OTP des clients, en RADIUS/1.1 sur `RadSec` seulement, sans écart. Les serveurs qui ne parlent que RADIUS classique (UDP, MD5) ou TLS sans groupe hybride ne sont pas joignables ; les admettre serait un écart à décider (ADR-0009).
