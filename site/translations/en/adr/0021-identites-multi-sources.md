<!-- source: 92efa8b5f2ab -->
# ADR-0021: Multi-source identities

- **Status**: Proposed (milestone M2, PR 9, work package L3)
- **Date**: 2026-11-26
- **Amendment**: 2026-11-30, Kerberos SPNEGO for the portal (PR 15b, section "Kerberos")
- **Amendment**: 2026-11-30, RADIUS second factor (PR 15b, section "RADIUS")
- **Amendment**: 2026-11-30, Kerberos: AES-SHA1 types of Active Directory admitted, `require_sha2` per realm (decision of the maintainer of the project, ADR-0009; section "Kerberos")
- **Amendment**: 2026-11-30, `ostena login --device` confirmed in the portal, RFC 8628 (PR 15b, section "Device authorisation")
- **Revision**: 2026-11-30, federated sources: OIDC and SAML 2.0 providers, WebAuthn, second factor according to the attestation of the source (milestone M2, PR 15)

## Context

Until now, the core knows only local accounts (ADR-0010): a name, a PBKDF2 password and a TOTP, administered by `ostena core user …`. Customers already have their directories (Active Directory, often in several forests, OpenLDAP, FreeIPA) and expect the bastion to adapt to them, not the reverse. What the directory decides must apply quickly: an account disabled in AD loses its accesses and sees its sessions cut **in less than 60 s**.

Constraints:

- LDAPS only: neither LDAP in clear nor StartTLS, refused at configuration;
- all the cryptography goes through `ostena-crypto` (ADR-0009); the customer's directories offer neither ML-KEM nor, for the oldest, TLS 1.3;
- two directories active at the same time never merge their users: the same identifier in two sources gives two identities;
- the core remains usable when a directory falls: local emergency accounts remain reachable;
- an LDAP message is an untrusted network input: a bounded and *fuzzable* parser;
- few dependencies, no network dependency at build.

## Decision

### LDAP client: an in-house crate, `ostena-ldap`

A minimal LDAPv3 client, without a dependency outside the workspace (tokio, thiserror, zeroize), which runs on any stream: the core passes it the TLS stream opened by `ostena-crypto`.

- **Strict BER subset**: tags on one byte, definite lengths on four bytes at most (the `0x84` form of Active Directory is admitted), bounded integers, message of 4 MiB at most, 200,000 entries at most per search.
- **Operations**: simple bind, paged search (control `1.2.840.113556.1.4.319`, 500 entries per page), *unbind*, notice of disconnection. The *referrals* are ignored: the core never follows an address that the directory gives it.
- **Bind**: an empty name or password is refused before anything is sent (`LDAP-E008`). An empty password would make an unauthenticated bind, which Active Directory accepts as a success. The buffer that carries the password is sized once and erased (`zeroize`) after the sending.
- **Filters**: built as a tree, never by concatenation, so that an identifier typed cannot inject a filter. The filters of the configuration (`user_filter`) are read by a strict RFC 4515 parser.
- **Fuzzing**: two targets, `ldap_message` (decoder of the responses) and `ldap_filter` (parser of filters), with their corpora replayed in tests.
- **Test server** (feature `testing`): an in-memory directory that answers this client, with `LDAP_MATCHING_RULE_IN_CHAIN`, the bitwise AND rule of AD and the paging.

Alternative rejected: `ldap3`. Its licence (MIT/Apache) would suit, but it pulls in `nom`, `lber`, `native-tls` or a `rustls` of its own depending on the features, and a complete client (SASL, StartTLS, referral followed, modifications) of which the core uses almost nothing. Its parser has no fuzz target in this repository, and TLS would have to go through `ostena-crypto` at the cost of adaptations. The in-house client is some 2,000 lines without the tests, less than this dependency tree.

### TLS to the directories: one more profile in `ostena-crypto`

`ostena_crypto::tls::directory`:

- **TLS 1.3 only** by default, suite `TLS13_AES_256_GCM_SHA384` only, neither session resumption nor 0-RTT;
- groups: `SecP256r1MLKEM768` first, then P-256 and P-384 (classical exchange when the directory does not offer ML-KEM, which is the case of the current directories);
- certificate and signatures of the handshake: RSA from 2,048 to 8,192 bits (PKCS#1 v1.5, PSS) or ECDSA P-256, like the profile of the RDP targets;
- validation: chain to the authority file of the source alone (`ca_bundle`), name of the server required, no system authority.

It is a deviation from the profile of the tunnel, recorded in ADR-0009 ("LDAPS directories") and accepted by the maintainer of the project on 2026-11-26.

**TLS 1.2, option per source.** By default, a directory that offers only TLS 1.2 (Active Directory on Windows Server 2016 or 2019) is refused (`IDN-E002`, "TLS 1.3 not offered by the server"). `tls_min_version = "1.2"` admits it for a source, and for it alone:

- TLS 1.3 remains offered first and retained when the directory speaks it;
- in TLS 1.2: ECDHE AES-256-GCM suites only (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`), *extended master secret* required, same groups, signatures and validation as in TLS 1.3: the TLS 1.2 profile of the RDP targets;
- accepted deviation, admitted in production: `CFG-P021` logged and written in the audit at each start, warning `identity.tls12` (source, server) at each connection that negotiates TLS 1.2.

### Sources and names

```toml
[core.identity]
default_source = "corp"        # bare name: this source; absent: local account
check_interval_secs = 20       # check of the signed-in users, 5 to 50
sync_interval_secs = 900       # complete pass, 60 to 86,400

[[core.identity.ldap]]
name = "corp"
kind = "active-directory"      # or "openldap", "freeipa"
servers = ["ldaps://dc01.corp.example", "ldaps://dc02.corp.example:636"]
ca_bundle = "/etc/ostena/corp-ca.pem"
# tls_min_version = "1.2"     # TLS 1.2 admitted (accepted deviation, CFG-P021); default "1.3"
bind_dn = "CN=svc-ostena,OU=Services,DC=corp,DC=example"
bind_password = { credential = "corp-ldap.password" }
user_base = "OU=Utilisateurs,DC=corp,DC=example"
suffixes = ["corp.example"]
groups = [{ directory = "CN=Admins-Bastion,OU=Groupes,DC=corp,DC=example", group = "admins" }]
```

- **Name of an identity**: a local account keeps its name (`alice`); a directory user is `source/identifier` (`corp/jdupont`). The same identifier in two sources gives two users, never merged. The database imposes it: a directory name starts with the name of its source, and `(source, external_id)` is unique.
- **Stable identifier**: `objectGUID` (AD, in hexadecimal), `entryUUID` (OpenLDAP), `ipaUniqueID` (FreeIPA). A renaming in the directory renames the user; their rights, sessions and audit records follow them.
- **Routing** at sign-in: `source/name` designates the source (`local/name` a local account); `name@suffix` goes to the source of this suffix; a bare name goes to `default_source`, or to a local account. An unknown suffix or source is worth an unknown name (`AUTH-E001`). The choice "on the screen" of the portal comes down to the form `source/name`.
- **Emergency accounts**: the local accounts remain reachable through `local/name` when a directory is unavailable, or when `default_source` designates a directory.
- **Failover**: the servers of a source are tried in order, starting with the last one that answered (`identity.server_failover`). A refused service account stops at once (`IDN-E003`): the same account serves on all the servers, and insisting would lock it.
- **Secret of the service account**: read from a systemd *credential* or from a file readable by the service alone (`CFG-P020` otherwise), kept in a `SecretString`, never logged.
- **Metadata addresses**: the name of a server is resolved by the core, and a cloud metadata address of the floor of ADR-0005 (`169.254.169.254`, `fd00:ec2::/64`, etc.) is refused before any connection (`IDN-E002`); the next server is tried.

### Sign-in of a directory user

Phase 1 of the sign-in (ADR-0010) reads the user in their source with the service account, applies what the directory says to the core (creation, update, deactivation), then verifies the password by a bind under the name of the user, on the same connection. It holds one of the hashing slots during this time, which bounds the simultaneous binds. An account refused by the directory is never bound. Phase 2 is that of the local accounts, without a stored hash: active account, confirmed TOTP, code verified, session opened.

- The **TOTP remains required**: the directory gives the first factor, the core the second. A directory user is enrolled like a local account (`ostena core user totp-enroll`) once created by the synchronisation.
- Their password is that of the directory: `ostena core user password` refuses it.
- An unreachable directory gives `AUTH-E006` (the core cannot decide), not a refusal.

### Synchronisation

Read only, by the service account:

- **at each sign-in** of the user;
- **every `check_interval_secs`** (20 s by default, 50 at most): the users of the source who have an open sign-in session, read again by their identifier, in batches of 50;
- **every `sync_interval_secs`** (15 min by default): a complete pass, paged, over `user_base` and the filter of the source.

What the directory refuses:

| Directory | Disabled | Password changed |
|---|---|---|
| Active Directory | `userAccountControl` & 2, or `accountExpires` past | `pwdLastSet` |
| OpenLDAP | `pwdAccountLockedTime` present | `pwdChangedTime` |
| FreeIPA | `nsAccountLock = TRUE` | `krbLastPwdChange` |

A user disabled, deleted, out of the filter, or who is no longer in any group of the rules (with `require_group`, the default value) is **disabled** in the core: their sign-in sessions are revoked in the same transaction. The core warns the agents (`Notice::LoginRevoked`, as for `ostena core user disable`), which cut the sessions, and no grant is issued for them any more. A password changed in the directory revokes the sessions opened before the change. The delay is therefore at most `check_interval_secs` plus the time of a search: measured at 0.84 s with one check per second against the test server.

The source lifts only what it has set: `directory_disabled` distinguishes a deactivation by the directory from a deactivation by an administrator. Only the first is lifted when the directory reactivates the account (`identity.user_reenabled`). An unreachable source disables nobody.

### Groups

Each source carries rules "group of the directory → user group of the core". The groups of the core (`user_group`, `user_group_member`) are created by the rules and fed by the synchronisation, for the access decision (PR 10).

- **Active Directory**: one search per rule, `memberOf:1.2.840.113556.1.4.1941:=<DN>` (`LDAP_MATCHING_RULE_IN_CHAIN`), which follows the nested groups on the server side.
- **OpenLDAP, FreeIPA**: reading of the groups of `group_base` (`member`, `uniqueMember`), transitive closure computed by the core, 32 levels at most.

### Database (migration `0009_identity_sources`)

`app_user` gains `source`, `external_id`, `directory_dn`, `directory_disabled` and `synced_at`, with their constraints. The tables `user_group` and `user_group_member` are created. The role of the service receives `SELECT, INSERT` on `user_group` (a group is neither modified nor deleted) and `SELECT, INSERT, DELETE` on `user_group_member`. The down migration keeps each directory user as a disabled local account named `source.identifier`, so that their sessions, rights and audit records still designate them.

### Audit events

| Event | Class | When |
|---|---|---|
| `identity.user_provisioned` | granting | user created from their source |
| `identity.user_reenabled` | granting | user reactivated by their source |
| `user.disabled` | protective | disabled by their source (reason: `reason`, source: `identity_source`) |
| `user.factors_erased` | protective | factors deleted with the deactivation, or 72 hours after if the source merely falls silent; a reactivated account enrols again (ADR-0033, § 7, amendment of 2026-12-22) |
| `login_session.revoked` | protective | session revoked by the source (`revoked_by` `core:identity/<source>`) |
| `user_group.created` | granting | user group created by a rule |
| `user_group.member_added` | granting | membership given by a rule |
| `user_group.member_removed` | protective | membership withdrawn |
| `identity.sync_completed` | best effort | complete pass: seen, created, updated, disabled, sessions revoked, duration |
| `identity.source_unavailable` | best effort | the source no longer answers (code `IDN-…`) |
| `identity.source_restored` | best effort | the source answers again |

New fields: `identity_source`, `user_group`, `directory_dn`, `server`, `users_seen`, `users_created`, `users_updated`, `users_disabled`, `duration_ms`.

### Codes

| Code | Meaning |
|---|---|
| `IDN-E001` | no server of the source answers (connection, delay, or TLS refused by all) |
| `IDN-E002` | server refused: authority, name, TLS 1.2 only (without the option), suite or group outside the profile, cloud metadata address |
| `IDN-E003` | service account refused |
| `IDN-E004` | search failed |
| `IDN-E005` | unusable source: authority file, filter, address |
| `LDAP-E001` to `LDAP-E009` | LDAP client: malformed message, too long, connection interrupted, unexpected response, operation refused (with the LDAP code), notice of disconnection, too many entries, bind without a name or without a password, invalid filter |
| `CORE-E015` | unusable identity source (carries the code `IDN-…`) |
| `CFG-V020` | invalid section `[core.identity]` (ADR-0003) |
| `CFG-P020` | password of a source readable beyond the service (ADR-0003) |
| `CFG-P021` | TLS 1.2 admitted to the directories of a source, accepted deviation, logged at each start (ADR-0003, ADR-0009) |

Log only (no audit): `identity.tls12`, warning at each connection of a source that negotiates TLS 1.2; `identity.server_failover`, failover to another server.

### Tests

- Test LDAP server served in TLS 1.3 by a test PKI: two directories at once, same identifier in two sources, nested groups of both kinds, failover, LDAP in clear refused without any bind leaving, foreign authority, other name, TLS 1.2 refused, TLS 1.2 admitted with the option, service account refused.
- On PostgreSQL: creation, sign-in of a directory user with TOTP, deactivation cut in less than 60 s, deletion, leaving the groups, deactivation by an administrator never lifted, password changed.
- End to end, every night, against the AD of the laboratory (ADR-0025, `identities-lab.yml`): reading in TLS 1.3, bind, disabled account seen in less than 60 s, refusal of port 389 and of another authority.

### Kerberos: SPNEGO for the portal (amendment of 2026-11-30, PR 15b)

An administrator already signed in to their domain opens the portal without typing their password again: the browser presents a Kerberos ticket (`Authorization: Negotiate`, RFC 4559). The ticket replaces the **password**; the second factor remains required.

```toml
[[core.identity.kerberos]]
directory = "corp"                          # [[core.identity.ldap]] source of the users
realm = "CORP.EXAMPLE"
service_principal = "HTTP/bastion.corp.example"
keytab = { credential = "corp-http.keytab" }
# client_realms = ["CORP.EXAMPLE", "FILIALE.EXAMPLE"]   # default: realm alone
# max_skew_secs = 300                                  # 30 to 600
# require_sha2 = false                                 # true: RFC 8009 only (otherwise CFG-P027)
```

- **Several realms**, 16 at most, each with its service principal and **its keytab**, read once at start into a `SecretBytes` (systemd *credential*, or file readable by the service alone: `CFG-P020` otherwise). The realm that accepts is the one the ticket names (realm and service principal).
- **Attachment**: each realm is bound to an LDAPS source (`directory`). The client `jdupont@CORP.EXAMPLE` is the user `corp/jdupont`: the core reads them in the directory with the service account (creation, update, deactivation, groups, as at a password sign-in), **without a bind**. An account disabled in the directory, outside the groups or unknown is refused even with a valid ticket, and the cut in less than 60 s applies to the sessions opened this way. A realm without a directory does not exist: the core would have no means to know that an account is disabled before the expiry of the ticket (10 h).
- **Second factor**: that of the user, as for the password: TOTP, or RADIUS code if their directory is served by a RADIUS source (next section).
- **NTLM refused**, raw (`NTLMSSP`) or offered first in SPNEGO (`KRB-E002`). The core accepts only a `NegTokenInit` whose **first** mechanism is Kerberos (standard OID or that of the Windows clients) with its optimistic token, or a bare Kerberos token; it never requests a second round trip.
- **Checks** (RFC 4120 § 3.2.3): realm and service principal; encryption type and key version (`kvno`) present in the keytab; ticket decrypted and intact, neither marked invalid, nor expired, nor not valid yet (clock tolerance, 5 min by default); session key of an admitted type; authenticator decrypted, in the name of the client of the ticket, within the clock tolerance, with the GSS checksum (`0x8003`); authenticator never seen (in-memory **anti-replay cache**, 65,536 entries at most, each entry kept twice the tolerance); realm of the client admitted (`client_realms`); client of a single component (a user, not a service) whose name in lower case is a valid identifier.
- **Mutual authentication**: if the client requests it, the `200` response carries `WWW-Authenticate: Negotiate <NegTokenResp>` with the `AP-REP` (`ctime`, `cusec`, random sequence number, encrypted by the session key).
- **Cryptography** (ADR-0009, in `ostena-crypto::kerberos`), in the order of preference of the RDP agent (ADR-0019), RFC 8009 first:
  - `aes256-cts-hmac-sha384-192` (RFC 8009), without a deviation;
  - `aes256-cts-hmac-sha1-96` then `aes128-cts-hmac-sha1-96` (RFC 3962), the types of Active Directory: deviation accepted on 2026-11-30, logged at each start (`CFG-P027`) as long as the realm does not have `require_sha2 = true`, which refuses them for the ticket as for the session key;
  - **RC4 and DES never** (`KRB-E004`), whatever the option; their keytab keys are ignored.

  The type of a ticket is chosen by the KDC according to the keys of the service principal: for Active Directory to deliver AES-256, the account of the principal must announce it (`msDS-SupportedEncryptionTypes`) and the keytab must carry its key (procedure in `docs/exploitation/kerberos.md`). At start, the log `identity.kerberos_realm` lists the types kept from the keytab, the preferred one first.
- **No TLS channel binding**: the `Bnd` field of the GSS checksum is not verified (browsers do not fill it over HTTP). An intercepted ticket does not serve twice (anti-replay), and TLS 1.3 protects the transport.

**Implementation choice: an in-house crate, `ostena-kerberos`.** A minimal acceptor, without a dependency outside the workspace: strict DER (one-byte tags, minimal lengths on four bytes at most), SPNEGO, `AP-REQ`, `Ticket`, `EncTicketPart`, `Authenticator`, `AP-REP`, keytabs in the `0x0502` format, token of 64 KiB at most. Two fuzz targets, `kerberos_token` and `kerberos_keytab`, with a corpus replayed in tests (including a real token and keytab of MIT Kerberos). A simulated KDC (feature `testing`) delivers keytabs and tokens for the tests.

Alternatives rejected:

- **`sspi`** (already used by the RDP driver): it knows how to play the Kerberos acceptor, but brings its own cryptography (`picky-krb`, RustCrypto, SHA-1, DES, RC4), whose use is a deviation confined to `ostena-rdp` (ADR-0009, ADR-0019); extending it to the core, which holds the keytabs, would widen this deviation. It also pulls in `picky`, a preliminary version, and a complete client (NTLM, CredSSP, smart cards) for which the HTTP acceptor has no use.
- **GSSAPI of the system** (MIT or Heimdal, through FFI): C code and `unsafe` in the core, a dependency on the system at run time, and a cryptography outside `ostena-crypto`.

**Route**: `POST /api/v1/session/negotiate` (public, CSRF checks of any non-`GET` method), body `{"totp": "…"}`. Without an `Authorization: Negotiate` header (or unreadable, or of more than 64 KiB decoded): `401` `WEB-E010` with `WWW-Authenticate: Negotiate`, without counting an attempt. Then the limit on the attempts of the password sign-in applies, and any refusal is `AUTH-E001` after the same duration floor, without a `Negotiate` challenge (the browser does not loop). The header buffer of the web listener goes from 16 to 96 KiB for the Windows tickets that carry many groups; it grows only on demand.

**Audit events.** `login.succeeded` now carries `auth_method` (`password` or `kerberos`) for the `web` channel, and, for Kerberos, `principal` (`name@REALM`) and `enctype`, the type of the ticket (`ticket/session` when the session key is of another type): a sign-in by a SHA-1 type is thus seen in the audit, sign-in by sign-in. A refused ticket gives `login.refused` (best effort, without a known user) with the cause and the code `KRB-…` in `reason`; a wrong TOTP code after a valid ticket counts as a failure of the account, as for the password.

| Code | Meaning |
|---|---|
| `KRB-E001` | malformed token (DER, SPNEGO, GSS, `AP-REQ`, decrypted parts) |
| `KRB-E002` | NTLM, or no Kerberos mechanism first |
| `KRB-E003` | unknown realm or service principal |
| `KRB-E004` | encryption type not admitted, or key of this version absent from the keytab |
| `KRB-E005` | ticket or authenticator undecipherable or altered |
| `KRB-E006` | ticket expired, not valid yet, invalid, or clock of the client outside the tolerance |
| `KRB-E007` | replayed authenticator |
| `KRB-E008` | client refused: realm not admitted, service, name outside the syntax |
| `KRB-E009` | unusable keytab (version, truncation, no key of the principal): the core does not start (`CORE-E006`, which carries the code `KRB-E009`) |
| `KRB-E010` | anti-replay cache full |
| `WEB-E010` | ticket expected (`WWW-Authenticate: Negotiate`) |
| `CFG-P027` | a realm admits the AES-SHA1 types (without `require_sha2`), accepted deviation, logged at each start (ADR-0009) |

**Tests.** Simulated KDC: token accepted (standard SPNEGO, Windows OID, bare token, with and without mutual authentication), several realms, NTLM, replay, validity and tolerance, realm of the client, client of two components, AES-SHA1 types (ticket and session key 17 or 18) accepted then refused under `require_sha2`, RC4 and DES refused (ticket, session key, keytab), keys of the keytab kept in the order of preference, other `kvno`, GSS checksum absent, other service key, each byte altered, keytab without the key. On PostgreSQL with the test directory: `corp/jdupont` opens a session by ticket and TOTP; wrong code, replay, NTLM, unknown user or outside the groups, user disabled in the directory refused, with their causes in the audit. Against a real MIT Kerberos 1.20 KDC (test `real_kdc`, on request, procedure in `docs/exploitation/kerberos.md`): token of `curl --negotiate` accepted; `AP-REP` accepted by the MIT GSS-API of the client, in SPNEGO and in bare Kerberos, and refused once altered. Same proof in AES-SHA1 against MIT Kerberos 1.20.1: tickets of types 18 and 17 (session key 18) accepted, `AP-REP` accepted by the client; SHA-1-only keytab refused under `require_sha2`.

**Remains to be proven in the laboratory.** A ticket delivered by the AD domain controller of the laboratory (ADR-0025), in `aes256-cts-hmac-sha1-96`, from a Windows machine joined to the domain (Edge or Chrome, Windows OID of SPNEGO): the types are those that MIT Kerberos produces and that the tests replay, but the Windows tickets carry a voluminous PAC and the Windows mechanism; the end-to-end proof against AD remains to be made in the laboratory.

### Federated sources: OIDC, SAML 2.0 and WebAuthn (amendment of 2026-11-30, PR 15)

The portal also accepts the identity providers of the customer: several OpenID Connect and SAML 2.0 providers at once, beside the directories and the local accounts. `ostena login` (CLI) does not benefit from it yet: the *device flow* is the subject of PR 15b.

Delivery in four parts (branches `m2/identities-sso-a` to `-d`): **part 1** (this base: verification of the assertions in `ostena-crypto`, crate `ostena-authn` for JOSE and OIDC, configuration, this amendment), **part 2** (OIDC journey of the core and of the portal, second factor, migration `0012`), **part 3** (SAML 2.0), **part 4** (WebAuthn).

#### Common principles

- **A federated source is a source**: a name (`[a-z0-9][a-z0-9-]{0,31}`, not `local`, unique among all the sources), users `source/identifier`, a stable identifier (`external_id`): `sub` for OIDC, the persistent `NameID` for SAML. A renaming at the provider renames the user, as for a directory; two sources never merge their users.
- **Creation at the first sign-in** (`identity.user_provisioned`), update at each sign-in (display name, groups). The **group rules** associate a value of the groups claim or attribute (a name or an object identifier) with a group of the core; `require_group` (by default) refuses a user without an admitted group. A provider says nothing between two sign-ins: the deactivation goes through the refusal of the provider at the next sign-in, through the propagated logout, through the administrator, and through the bounded duration of the sessions (8 h at most).
- **No discovery imposed**: each endpoint is written in the configuration (`authorization_endpoint`, `token_endpoint`, `jwks_uri` or `jwks_file`; for SAML, the entity, the services and the signing keys as a file, without metadata read nor served). An offline installation supplies the keys as a file. The endpoints reached by the core (token, JWKS) are `https://` URLs of the configuration, validated by the TLS profile of the directories and by the authority file of the provider alone (`ca_bundle`).
- **Algorithms**: ES256 by default; RS256 and PS256 per provider, accepted deviation of ADR-0009 (decision of 2026-11-30) ("Assertions of the identity providers"), `CFG-P025` at each start. The algorithm of a token is checked against the list of the provider before any verification.
- **Parsers**: compact JWS (16 KiB), JWKS (256 KiB, 64 keys), responses of the token endpoint (64 KiB), SAML XML and WebAuthn CBOR/COSE are in `ostena-authn`, without a network nor a database, bounded, strict (a duplicate JSON member is refused at any depth), *fuzzed*: `oidc_jws`, `oidc_jwks`, then `saml_xml` and `webauthn_cbor`.

#### OIDC: code flow with PKCE

```toml
[[core.identity.oidc]]
name = "entra"
label = "Compte de l'entreprise"
issuer = "https://login.corp.example/<tenant>/v2.0"
client_id = "…"
client_secret = { credential = "entra-client" }
authorization_endpoint = "https://login.corp.example/<tenant>/oauth2/v2.0/authorize"
token_endpoint = "https://login.corp.example/<tenant>/oauth2/v2.0/token"
jwks_uri = "https://login.corp.example/<tenant>/discovery/v2.0/keys"   # or jwks_file
ca_bundle = "/etc/ostena/entra-ca.pem"
algorithms = ["ES256", "RS256"]      # RS256: deviation, CFG-P025; default ["ES256"]
groups_claim = "groups"
strong_amr = ["mfa"]                 # attestations of strong authentication
groups = [{ claim = "5f2c…", group = "admins" }]
```

1. `GET /api/v1/sso/oidc/start?source=entra` draws 256 bits for the browser, set in the cookie `__Host-ostena_sso` (`Secure`, `HttpOnly`, `SameSite=Lax`, ten minutes); the core keeps only their SHA-256, with the source and a flow identifier, which serves as `state`. The PKCE verifier and the `nonce` are derived from the secret of the cookie by HKDF-SHA-256 (distinct labels): the core does not store them, and a stolen `state` is of no use without the cookie.
2. The browser is sent (303) to `authorization_endpoint` with `response_type=code`, `client_id`, `redirect_uri` (`<core.web.origin>/api/v1/sso/oidc/callback`), `scope`, `state`, `nonce`, `code_challenge` (S256) and, if configured, `acr_values` and `max_age`.
3. On the return (`GET /api/v1/sso/oidc/callback`, the only `GET` route that has an effect: the provider sends the browser back there by a navigation; it always answers `303`, to `/?sso=ok` with the session cookie or to `/?sso_error=<code>`, and erases the cookie of the flow), the flow must exist, be neither consumed nor expired, and the cookie presented must be its own; it is consumed once and for all. The core exchanges the code at the token endpoint (`client_secret_basic`, `code_verifier`), keeps the identity token alone (the access token is neither kept nor logged) and verifies it: signature by a key of the JWKS and an admitted algorithm, `typ`, exact `iss`, `aud` and `azp`, `exp`, `iat` (ten minutes at most) and `nbf` within the clock tolerance (`clock_skew_secs`, 60 s by default, 300 at most), `nonce`, `sub`, `auth_time` if `max_age`.
4. **JWKS in cache**: read at start (file, then endpoint), kept in memory; an unknown `kid` causes a single new reading, at most one per minute and per provider, which follows the key rotations without allowing the IdP to be hammered.
5. **Propagated logout**: the IdP can revoke the sessions through the back channel (*Back-Channel Logout* 1.0): `POST /api/v1/sso/oidc/backchannel-logout?source=…`, logout token signed and verified like an identity token, without a `nonce`, with the expected event and a `jti` refused if it has already served; the sessions of this `sid`, or of this `sub` without a `sid`, are revoked (`login_session.revoked`, `revoked_by` `idp:<source>`). At the sign-out of an OIDC session, the portal sends the browser to `end_session_endpoint` if it is configured (`client_id`, `post_logout_redirect_uri`).

#### Second factor according to the attestation of the source

The core requires its second factor (TOTP or WebAuthn) **except** if the source attests a strong authentication: `acr` in `strong_acr` or a value of `amr` in `strong_amr` (OIDC), `AuthnContextClassRef` in `strong_authn_contexts` (SAML). The lists are empty by default: without a configuration, the second factor is always required. When it is, the portal session opens **pending**: only `GET /api/v1/session`, `DELETE /api/v1/session` and `POST /api/v1/session/second-factor` answer it (`WEB-E009` otherwise); the TOTP code is verified as at the password sign-in (locking of the account after `max_failures` failures, no replay of a step), and the session cookie changes value when the pending state is lifted. A federated user without an enrolled second factor cannot lift the pending state: they are enrolled like a directory user, once created (`ostena core user totp-enroll`). A federated user without an enrolled second factor when it is due is refused as soon as they return from the provider (`SSO-E010`), before any session. A sensitive action (`WEB-E011`) is confirmed by the second factor on the same route, or at the source (see "Re-authentication at the source"): the federated user has no password for `reauthenticate`, and a session without an identity source has access to neither of the two routes (`WEB-E006`).

#### SAML 2.0 (PR 15, part 3)

```toml
[[core.identity.saml]]
name = "adfs"
label = "Annuaire de l'entreprise"
idp_entity_id = "https://sts.corp.example/adfs/services/trust"   # unique among the SAML providers
sso_url = "https://sts.corp.example/adfs/ls/"                    # HTTP-Redirect
slo_url = "https://sts.corp.example/adfs/ls/"                    # optional: propagated logout
idp_certificate = "/etc/ostena/adfs-signing.pem"                 # certificates or public keys, PEM
algorithms = ["ES256", "RS256"]       # RS256: deviation, CFG-P025; default ["ES256"]
# username_attribute = "…"           # default: the NameID
groups_attribute = "http://schemas.xmlsoap.org/claims/Group"
groups = [{ claim = "Ostena-Admins", group = "admins" }]
strong_authn_contexts = ["urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor"]
# allow_idp_initiated = false        # true: CFG-P026, justification required in production
```

- *Web Browser SSO*: `GET /api/v1/sso/saml/start?source=…` draws 256 bits for the browser, set in the cookie `__Host-ostena_saml` (`Secure`, `HttpOnly`, ten minutes, **`SameSite=None`**: the response comes back by a cross-site POST, which does not carry a `Lax` cookie); the core keeps only their SHA-256. The `ID` of the `AuthnRequest` is derived from the secret of the cookie by HKDF-SHA-256: the core does not store it. The request leaves by HTTP-Redirect (DEFLATE in stored blocks, without a dependency), the response comes back by HTTP-POST on `POST /api/v1/sso/saml/acs`, the single service of the core: the provider is designated by the `Issuer` of the message, hence the uniqueness of `idp_entity_id`, then everything is verified with its keys and its rules. A response must answer the request of the flow of **this** browser (`InResponseTo`, flow consumed once). The entity of the core is `<core.web.origin>/api/v1/sso/saml/metadata` by default (`sp_entity_id` otherwise); the consumption service is `<core.web.origin>/api/v1/sso/saml/acs`.
- **The IdP-initiated journey is disabled by default**: a response without `InResponseTo` is refused (`SSO-E002`). Enabling it (`allow_idp_initiated = true`) requires a written justification of at least twenty characters (`idp_initiated_justification`), logged at each start (`CFG-P026`, tolerated); without it, refusal in production (`CFG-P026`). Even when enabled, a response that carries an `InResponseTo` requires the flow of its browser.
- **XML signature required** on the assertion or on the response that contains it: ECDSA-SHA256 (signature in the fixed format *r‖s*) or, as the deviation `CFG-P025`, RSA-SHA256; SHA-256 digest; exclusive canonicalisation without comments (`xml-exc-c14n#`, with `InclusiveNamespaces`); transforms exactly *enveloped-signature* then exc-c14n. The key is that of the file of the configuration (certificates, of which only the key counts, or public keys), never the `KeyInfo` of the message; at start, at least one key must suit an admitted algorithm.
- **No signature wrapping (XSW)**: the XML parser is in-house and minimal (`ostena-authn::xml`: no DTD, no entity other than the five predefined ones and the numeric references, no CDATA nor processing instruction, 256 KiB, depth 48, 4,096 elements, 64 attributes); the signature must be a direct child of the signed element, a single one per element, with a single reference that designates by its `ID` this very element; the `ID`s are unique in the document; the core reads only the verified tree, never the original document. The assertion is then checked: status `Success`, `Destination`, issuer, audience (each `AudienceRestriction`), *bearer* confirmation with `Recipient`, `NotOnOrAfter` and `InResponseTo`, `NotBefore`/`NotOnOrAfter` of the conditions within the tolerance; the `ID` of the assertion is kept in `federated_replay` until its deadline plus five minutes and refused if it comes back (`SSO-E008`). An encrypted assertion (`EncryptedAssertion`) is refused (`SSO-E005`): the channel is TLS up to the browser, and the core has no decryption key.
- **Propagated logout** (*Single Logout*): a signed `LogoutRequest` of the IdP, **by HTTP-POST** on `POST /api/v1/sso/saml/slo`, of single use, whose `Destination`, if it is present, is exactly the URL of this service (a request signed for another service provider of the same IdP is refused), revokes the sessions of its `NameID` (and of its `SessionIndex`, if it names any) (`login_session.revoked`, `revoked_by` `idp:<source>`); the browser leaves again to `slo_url` with the `LogoutResponse` of the core. The HTTP-Redirect binding of a request of the IdP (signature in the query, compressed message) is not supported. At the sign-out of a SAML session, the portal sends the browser to `slo_url` with a `LogoutRequest` (`NameID`, `SessionIndex`); the response of the IdP comes back on `/api/v1/sso/saml/slo` (`GET` or `POST`) and leads to the portal, without a check: the session is already closed.
- **Requests of the core signed at the request of the IdP**: `sign_requests = true` on a provider signs its `AuthnRequest`, `LogoutRequest` and `LogoutResponse` with the SAML key of the core, `core.identity.saml_signing_key` (ECDSA P-256, PKCS#8, in a systemd credential like the other keys of the core; one key, one use: `CFG-V016` on the sources, refusal at start of a key identical to another). The signature follows the HTTP-Redirect binding (`SigAlg` = `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, `Signature` = `r‖s` in base64, over the query as sent): nothing is added to the XML. Only ECDSA P-256 / SHA-256 is used, no algorithm is negotiable by the IdP. `sign_requests` without a key is refused at validation (`CFG-V020`); without `sign_requests`, the requests leave unsigned as before. `ostena ca key new --certificate-out … --certificate-name …` also writes a self-signed certificate of the key, for an IdP that takes it from a certificate: only the key counts for it, it is not an authority.
- Under the routes of the portal, `POST /api/v1/sso/saml/acs` and `POST /api/v1/sso/saml/slo` are exempted from the CSRF checks (ADR-0020): posted by the page of the IdP, signed, of single use, and bound to the browser for the sign-in.

#### WebAuthn/FIDO2 (PR 15, part 4)

A second factor on the same footing as the TOTP: a security key (or a platform authenticator) replaces the TOTP code in the same request, without changing anything to the first factor nor to the locking of the account.

- **Registration** from a freshly authenticated portal session (`WEB-E007` otherwise): `POST /api/v1/webauthn/credentials/challenge` gives the options (challenge of 32 bytes, `rpId`, identifier of the user, algorithms admitted, authenticators already registered to exclude), then `POST /api/v1/webauthn/credentials` carries the response of `navigator.credentials.create`. Attestation `none`: the authenticator is attached to an account already authenticated, no manufacturer chain is verified. The session cookie changes value (new means of authentication), `webauthn.credential_registered` is written with the algorithm. 16 active authenticators at most per user, named with 1 to 64 characters. The list (`GET /api/v1/webauthn/credentials`) and the withdrawal (`DELETE /api/v1/webauthn/credentials/{id}`, fresh) show and touch only those of the user of the session; a withdrawal disables without erasing.
- **Assertion**: `POST /api/v1/webauthn/challenge` (public, counted by the attempt limiter) gives a challenge without any list of authenticators: the keys are discoverable, and the response says nothing of any account. The assertion then leaves in the field `webauthn` of `POST /api/v1/session`, of `POST /api/v1/session/reauthenticate` or of `POST /api/v1/session/second-factor`, in place of `totp` (exactly one of the two, `WEB-E006` otherwise). It is verified in the transaction of the sign-in, locks taken: challenge consumed whatever the result (including with a wrong password), active authenticator **of this user** (`userHandle`, if it is given, equal to their identifier), exact `type`, challenge and origin in `clientDataJSON`, digest of the `rpId` (the host of `core.web.origin`), presence **and** verification of the user (`UP` and `UV`), signature, counter that advances. The field `second_factor` of `login.succeeded` is `webauthn`.
- **Challenge bound to the browser**: like an OIDC flow, a challenge is valid only with the cookie `__Host-ostena_webauthn` set by the route that issued it (256 bits, `SameSite=Strict`, two minutes); the core keeps only the SHA-256 digest of the cookie, in `federated_flow` (`webauthn-login`, `webauthn-register` bound to the user). The first use consumes it.
- **Algorithms**: ES256; RS256 in addition with `core.web.webauthn_rs256 = true`, accepted deviation `CFG-P025` of ADR-0009, logged at each start and at each RSA registration. EdDSA is refused (`WAN-E003`).
- **Clone**: a counter that does not progress (while one of the two is not null) disables the authenticator (`webauthn.credential_disabled`, protective, reason `WAN-E005`); the sign-in is refused, without counting a failure of the account: nothing was guessed.
- **The TOTP remains the base**: WebAuthn is added, it does not replace the TOTP enrolment (nor the RADIUS second factor of a directory, for which an assertion stands in for the code: RADIUS is then not queried). A user who loses their keys signs in with their code. The Kerberos sign-in (`/api/v1/session/negotiate`) stays with the TOTP code.
- **Origin**: the `Permissions-Policy` of the portal sets `publickey-credentials-get` and `publickey-credentials-create` to `(self)`.
- **Portal**: the sign-in page offers, after "Se connecter" ("Sign in"), "Se connecter avec une clé de sécurité" ("Sign in with a security key"; password and key, without a code; the tab order identifier, password, code remains unchanged); the wait for the second factor of a federated session is lifted by a key too. The view "Clés de sécurité" ("Security keys") lists, registers (name of 1 to 64 characters) and withdraws the keys of the user. On `WEB-E007` or `WEB-E011`, the view concerned (administration, keys) requests a recent authentication in one same form: password and code or key for a local session; code, key or identity source (`POST /api/v1/sso/reauthenticate`, return to the view left) for a federated session; then replays the change once. The portal verifies nothing itself: it transmits the responses of the authenticator in base64url. The end-to-end test (`portal/e2e/tests/keys.spec.ts`) goes through a virtual authenticator of Chromium (DevTools protocol): registration, sign-in by key, withdrawal after re-authentication; Firefox has no virtual authenticator that can be driven and skips it.

#### Re-authentication at the source (PR 15, part 4)

A session opened by a federated source has no local password: a sensitive action (`WEB-E011`, ADR-0020) is confirmed either by the second factor (`POST /api/v1/session/second-factor`, TOTP code or WebAuthn assertion), or **at the source itself**:

- `POST /api/v1/sso/reauthenticate` (session not pending, `WEB-E006` for a session without a source) records a flow bound to the current session (`federated_flow.login_session_id`, migration `0015_federated_reauthentication`) and sends back the URL of the provider of the session (`{"redirect_url": …}`) with the cookie of the flow: OIDC with `prompt=login` and `max_age=0`, SAML with `ForceAuthn="true"`. The portal sends the browser there.
- On the return (OIDC callback or SAML ACS), all the verifications of a sign-in apply, then: the instant of authentication (`auth_time` in OIDC, checked by `max_age`; `AuthnInstant` in SAML) must be later than the start of the flow, within the clock tolerance (`SSO-E007` otherwise: a provider that ignores `prompt=login` or `ForceAuthn` refreshes nothing); the session must be of the same source, of the same subject, neither pending, nor revoked, nor expired (`SSO-E009` otherwise). No new session is opened: the digest of the cookie changes, the authentication is dated now, and `web_session.reauthenticated` is written (`identity_source`, `second_factor` = `source`); the browser comes back to `/?sso=ok`.
- The second factor is not requested again: the provider has just authenticated the person again, and the session had already lifted its pending state.

#### Database (migration `0012_federated_identities`, PR 15, part 2)

- `app_user`: `directory_dn` becomes optional for a non-local source (a federated user has no DN).
- `federated_flow`: flows in progress (OIDC, SAML, WebAuthn challenges): source, digest of the cookie, deadline, consumption; a flow is consumed only once.
- `federated_replay`: identifiers already seen (`jti` of a logout token, identifier of a SAML assertion) until their deadline.
- `web_session`: `second_factor_pending`, `identity_source`, `idp_subject`, `idp_session` (for the propagated logout).
- `webauthn_credential`: registered authenticators (identifier, COSE key, algorithm, counter).
- Migration `0015_federated_reauthentication` (part 4): `federated_flow.login_session_id`, the session that a re-authentication flow confirms (absent for a sign-in).

#### Audit events

| Event | Class | When |
|---|---|---|
| `login.federated` | granting | a federated source has authenticated the user; session opened, pending the second factor or not (`identity_source`, `signature_algorithm`, `second_factor`) |
| `login.succeeded` | granting | session fully authenticated (second factor lifted or attested by the source) |
| `login.refused` | protective or best effort | assertion refused (reason and code `SSO-…` in the audit only), wrong second factor |
| `login_session.revoked` | protective | logout propagated by the source (`revoked_by` `idp:<source>`) |
| `identity.logout_propagated` | best effort | logout sent to the source |
| `webauthn.credential_registered` | granting | authenticator registered (`authenticator_id`, `signature_algorithm`) |
| `web_session.reauthenticated` | granting | federated session authenticated again by its source or by the second factor (`identity_source`, `second_factor`) |
| `webauthn.credential_disabled` | protective | authenticator withdrawn by its user, or counter that goes backwards (`authenticator_id`, `reason`) |

#### Codes

| Code | Meaning |
|---|---|
| `SSO-E001` | unknown or non-federated source |
| `SSO-E002` | flow unknown, expired, already consumed or bound to another browser; unsolicited SAML response without `allow_idp_initiated` |
| `SSO-E003` | error sent back by the source (`error`, SAML status) |
| `SSO-E004` | endpoint of the source unreachable or in error (token, JWKS) |
| `SSO-E005` | malformed assertion (JWS, JSON, XML) |
| `SSO-E006` | invalid signature, unknown key, algorithm not admitted |
| `SSO-E007` | claim refused: issuer, audience, `nonce`, validity period, recipient |
| `SSO-E008` | replay of an assertion or token identifier |
| `SSO-E009` | user refused: outside the admitted groups, disabled, locked, name invalid or already taken |
| `SSO-E010` | second factor required and no TOTP enrolled |
| `WEB-E009` | second factor required before this action |
| `WAN-E001` | WebAuthn: challenge absent, unknown, expired, already consumed or bound to another browser |
| `WAN-E002` | WebAuthn: foreign ceremony type, origin or `rpId` |
| `WAN-E003` | WebAuthn: algorithm not admitted (EdDSA, RS256 without `webauthn_rs256`) or invalid COSE key |
| `WAN-E004` | WebAuthn: malformed data, invalid signature, presence or verification of the user absent |
| `WAN-E005` | WebAuthn: signature counter that goes backwards (possible clone): authenticator disabled |
| `WAN-E006` | WebAuthn inactive on this core, authenticator already registered, or 16 already active (409) |
| `CFG-P025` | a provider admits RSA assertions, or `core.web.webauthn_rs256`: accepted deviation, logged at each start (ADR-0009) |
| `CFG-P026` | IdP-initiated SAML journey without a justification, refused in production; with it, logged at each start |

### Device authorisation: `ostena login --device` (amendment of 2026-11-30, PR 15b)

`ostena login` requests the password and the TOTP code. A user who enters the portal by a Kerberos ticket, or by a federated source, does not necessarily have a password that the core knows. The device authorisation of RFC 8628 (*device authorization grant*) opens a terminal session for them all the same: the machine requests a code, the user confirms it in the portal where they are already signed in.

1. The machine generates its session key (like `ostena login`) and calls `POST /v1/device/authorize` (sign-in API, ADR-0015) with the public key and an optional duration. The core answers a **device code** (256 random bits, base64url, bearer secret of the machine; the core keeps only its SHA-256), a **user code** of 8 letters of `BCDFGHJKLMNPQRSTVWXZ` (displayed `BCDF-GHJK`: neither a vowel nor a digit, hence neither a word nor a confusion `0`/`O`), the address of the view "Autoriser un poste" ("Authorise a device") of the portal (`core.web.origin` followed by `/#device`), the lifetime (600 s) and the polling interval (5 s). Without `[core.web]`, `AUTH-E006`.
2. The terminal displays the user code, the address of the portal and the **fingerprint of the key** (`SHA256:…`, like `ssh-keygen -l`).
3. In the portal, the user types the code (`POST /api/v1/device/lookup`) and sees the address of the machine, the time of the request and the fingerprint of the key; they compare them with their terminal, then approve or refuse (`POST /api/v1/device/decision`, authentication of less than 5 minutes required, `WEB-E007`). The approval binds the authorisation to their account. A `verification_uri_complete` address (code in the URL) is not offered: a ready-made link received is the phishing vector of this flow.
4. The machine polls `POST /v1/device/token` with its device code. Responses: pending (`AUTH-E007`, `authorization_pending`), too early (`AUTH-E008`, `slow_down`: the interval lengthens by 5 s), expired, unknown or already used (`AUTH-E009`, `expired_token`), refused (`AUTH-E010`, `access_denied`). Once approved, the next poll **consumes** the authorisation and opens, in the same transaction, the sign-in session of the user for the key given at step 1: same certificate, same bounded duration, same files as `ostena login`. The user is locked (`FOR SHARE`) and checked again as active just before: disabled between the approval and the poll, nothing opens.

**Bounds.** 1,024 pending authorisations at most, 5 per machine address (`AUTH-E002` beyond); the expired ones are erased at each new request. With 2^34.6 possible codes, guessing a pending code requires on average 2^24 attempts: the portal grants 5 per user, then one every 30 s (`AUTH-E002`), readings and decisions included. The polls do not consume the attempts of the address (the device code is not guessable and the core imposes the interval), otherwise a waiting machine would exhaust those of its neighbours behind the same address. A malformed user code is `WEB-E006`; unknown, expired or decided, `WEB-E005`.

**No second factor on the machine.** The portal session that approves has already passed both factors (or the attestation of its source), and less than 5 minutes ago. `login.succeeded` carries `auth_method = device`, `second_factor = portal` and `device_request`, the identifier of the authorisation, which links the session to the `device.*` records.

**Database (migration `0013_device_authorization`).** Table `device_authorization`: SHA-256 of the device code (unique), user code (unique), public key, duration requested, address of the machine, dates of request, of expiry and of the next poll allowed, state (`pending`, `approved`, `denied`, `consumed`), user and date of the decision (present exactly outside `pending`). The role of the service has `SELECT`, `INSERT`, `UPDATE` and `DELETE` there (erasure of the expired ones).

**Audit events.** `device.requested` (granting, actor the address of the machine; fingerprint of the key, expiry), `device.approved` (granting, written in the transaction of the approval: no record, no approval), `device.denied` (protective: the refusal holds even if the record fails), with the user, `device_request`, the address of the machine, that of the browser (`source`) and the fingerprint. The log carries `device.rate_limited` (aggregated) when a user exceeds the limit of the codes.

**Tests.** On PostgreSQL: complete flow (request, pending, `slow_down`, lookup, approval, certificate of the key of the machine, duration requested, a single session, code consumed), refusal, expiry, unknown code, user disabled after the approval, invalid key, bounds per address and erasure of the expired ones, without a portal. Through the web listener: lookup of the code typed in lower case with a space, approval, decided code unknown, limit per user, decision refused without a recent authentication. On the side of the machine: `ostena login --device` against a simulated core (pending, `slow_down`, certificate, files written, fingerprint displayed equal to that of the key). The messages are in the fuzz target `login_messages`.

### RADIUS: second factor (amendment of 2026-11-30, PR 15b)

Many customers already have an OTP server (hardware tokens, mobile application, notification) reachable in RADIUS. For the users of the directories that a RADIUS source serves, the core entrusts it with the **second factor**: the code typed in place of the TOTP code is sent to it, and its verdict decides. The first factor does not change (password of the directory or Kerberos ticket).

```toml
[[core.identity.radius]]
name = "otp"
directories = ["corp"]                           # directories whose users go through RADIUS
servers = ["radsec://otp1.corp.example", "radsec://otp2.corp.example:2083"]
ca_bundle = "/etc/ostena/otp-ca.pem"             # only trust for the servers
certificate = "/etc/ostena/otp-client.pem"       # certificate presented by the core (mutual TLS)
private_key = { credential = "otp-client.key" }
# server_name = "otp.corp.example"               # name verified, default: the host of each server
# nas_identifier = "ostena"
# timeout_secs = 5                               # per server, 1 to 30
```

- **RADIUS/1.1 (RFC 9765) over `RadSec` (RFC 6614), and nothing else.** TLS 1.3 on the frozen profile of the tunnel (`SecP256r1MLKEM768`, ECDSA P-256, AES-256-GCM, neither resumption nor 0-RTT), like the syslog export: it is for the server to adapt. The core always presents its certificate (RFC 6614 § 2.3) and offers only the ALPN `radius/1.1`; a server that does not choose it is refused (`RAD-E003`). There is therefore **neither a shared secret, nor MD5**: no response authenticator, no obfuscation of `User-Password` (sent in clear within TLS, RFC 9765 § 5.1), no `Message-Authenticator` (never sent, ignored if it is received, § 5.2). The BlastRADIUS attack (forgery of the MD5 authenticator) has nothing to forge, and TLS protects the integrity of each packet.
- **Classic RADIUS (UDP, MD5) does not exist** in the core: an address must be `radsec://` (`CFG-V020` otherwise, in any mode), and the field `secret` is unknown. Admitting it would be a new cryptographic deviation (MD5), not decided (ADR-0009).
- **Request**: `Access-Request` with `User-Name` (the identifier of the user in their directory, `jdupont`), `User-Password` (the code), `NAS-Identifier`; a random token of 32 bits, which the response must take up. One TLS connection per request: no state between two connections, a handshake of a few milliseconds against a sign-in budget in seconds.
- **Verdict**: `Access-Accept` validates the second factor; `Access-Reject` is a wrong code, counted as a failure of the account (locking after `max_failures`); `Access-Challenge` is not supported (`RAD-E005`, refusal not counted). A server that is unreachable, silent within the delay or without RADIUS/1.1 gives way to the next; a malformed response or `Protocol-Error` is final. When no server decides, the sign-in is refused (`AUTH-E001`) **without counting a failure**: the outage is not that of the user.
- **Order**: the code leaves for RADIUS only when the first factor holds (password bound to the directory, or ticket accepted and account active), outside any transaction and any hashing slot. The locking and the state of the account are then checked under a lock, as for the TOTP; a locked account is refused even if RADIUS accepts, without the response distinguishing it.
- **No enrolment**: a user served by RADIUS does not need a TOTP; their `user_credential` row (without a secret) is created at the first attempt to carry the failure counters. A TOTP enrolled previously is ignored as long as the RADIUS source serves them.
- **Local accounts**: always TOTP. A RADIUS source serves only directories (16 sources at most, a directory in one source at most, 8 servers per source).

**Implementation choice: an in-house crate, `ostena-radius`.** Codec of RADIUS/1.1 packets (strict lengths, 4,096 bytes at most), asynchronous client on `tokio-rustls` with the TLS configuration of `ostena-crypto::tls::radius`, no new dependency. A fuzz target, `radius_packet`, with a corpus replayed in tests, and a test `RadSec` server (feature `testing`). The existing RADIUS crates implement classic RADIUS (MD5) and not RADIUS/1.1.

**RADIUS as an identity source** (first factor, group attributes): not retained. A RADIUS server allows neither reading a user outside a sign-in nor knowing that they are disabled: the cut in less than 60 s (ADR-0021) would have no hold there. The users remain those of an LDAPS directory.

**Audit events.** `login.succeeded` carries `second_factor` (`totp` or `radius`), for the `cli` and `web` channels. A refused code gives `login.refused` with the reason "code refusé par le serveur RADIUS" ("code refused by the RADIUS server"); a server that does not decide, the reason and the code `RAD-…`. The log carries `login.radius_unavailable` with the code and the server.

| Code | Meaning |
|---|---|
| `RAD-E001` | malformed response, other token or unexpected code |
| `RAD-E002` | no server reachable (TCP, TLS, certificate) |
| `RAD-E003` | the server does not offer RADIUS/1.1 |
| `RAD-E004` | no response within the delay |
| `RAD-E005` | `Access-Challenge`, not supported |
| `RAD-E006` | `Protocol-Error` of the server |
| `RAD-E007` | unusable settings (at start) |
| `RAD-E008` | impossible request: name or code empty or too long (128 bytes) |

**Tests.** Test `RadSec` server: verdicts, fallback to the next server (closed, silent), classic RADIUS refused, malformed final response, other token, `Protocol-Error`, other authority, handshake of the profile (mutual TLS, ALPN, RSA key refused). On PostgreSQL with the test directory: `corp/mmartin`, without a TOTP, signs in with their password and an accepted code; wrong password without a RADIUS request, refused code counted, challenge refused without being counted, `second_factor = radius` in the audit.

**Remains to be proven.** No RADIUS/1.1 server was available for a real test (FreeRADIUS 3.2.5 installed on the development machine does not know RFC 9765, and its OpenSSL does not offer `SecP256r1MLKEM768`). The interoperability is to be checked in the laboratory with a server that implements RADIUS/1.1 over TLS 1.3 with the hybrid group.

## Consequences

- The bastion plugs into several directories without merging their accounts. The local accounts remain the recourse when the directories fall.
- The cut in less than 60 s costs one search per source every 20 s, limited to the signed-in users, plus a complete pass every quarter of an hour.
- **TLS deviation**, accepted (ADR-0009): classical key exchange and RSA certificates to the directories, and TLS 1.2 (ECDHE, AES-256-GCM, EMS) for the sources alone that admit it. A TLS 1.2 source is seen in the logs at each start and at each connection.
- **No complete scope control** (ADR-0005) on the directory servers: they are addresses of the configuration, not of a target nor of a grant, and the connection comes from the core. Only the cloud metadata addresses of the floor are refused. To be reconsidered if a source could be designated by a user.
- An in-house LDAP client has to be maintained. It is small, without a dependency and fuzzed, but it speaks only the useful subset: no SASL (Kerberos, GSSAPI), no write in the directory, no referral followed.
- The TOTP remains administered in the core, user by user. A federated source can exempt its users from it by attesting a strong authentication (`acr`, `amr`, `AuthnContextClassRef`), according to a list written in the configuration (amendment of 2026-11-30).
- The federated users are read again only at their sign-in: without a synchronisation, an account deleted at the provider keeps its open sessions until their end, except for a propagated logout. Attaching a federated source to a synchronised directory (same `external_id`) is a possible evolution.
- The groups of the core exist before the access decision that will read them (PR 10).
- **Kerberos** (amendment of 2026-11-30): the single sign-on of the portal rests on an in-house acceptor of less than 2,000 lines, tests and simulated KDC included, fuzzed, without a new dependency. It prefers the RFC 8009 tickets and admits, as a deviation accepted on 2026-11-30, the AES-SHA1 types of Active Directory (ADR-0009), which can be refused per realm (`require_sha2`); RC4 and DES remain refused, which excludes the Active Directory service accounts without an AES key.
- **Device authorisation** (amendment of 2026-11-30): `ostena login --device` opens a terminal session to whoever enters only through the portal, without a new dependency. Its safety rests on the user, who compares the key fingerprint displayed by their terminal with that of the portal before approving: an inattentive approval would give a session to someone else's machine. Hence the recent authentication required, the fingerprint and the address shown, and the absence of a ready-made link.
- **RADIUS** (amendment of 2026-11-30): second factor entrusted to the customers' OTP servers, in RADIUS/1.1 over `RadSec` only, without a deviation. The servers that speak only classic RADIUS (UDP, MD5) or TLS without a hybrid group cannot be reached; admitting them would be a deviation to decide (ADR-0009).
