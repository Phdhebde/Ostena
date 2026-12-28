<!-- source: 6a923f2f4b43 -->
# ADR-0003: Format and validation of the configuration

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revised**: 2026-11-11 — section `[agent]` (`CFG-V006` to `V010`, `CFG-P007` to `P010`) and `CFG-P006` under Windows
- **Revised**: 2026-11-25 — `CFG-P016`, permissions of the directory of the transcripts (ADR-0016)
- **Revised**: 2026-11-26 — `CFG-V020`, `CFG-P020` and `CFG-P021`, identity sources (ADR-0021)
- **Revised**: 2026-11-26 — `CFG-V013` covers `core.database.migration_user` and the group roles of the schema (ADR-0011, separate roles)
- **Revised**: 2026-11-27 — `CFG-P024`, append-only storage of the sealed files disabled (ADR-0012, continued)
- **Revised**: 2026-11-27 — `CFG-V021`, TLS settings of a syslog destination (ADR-0012, TLS syslog export)
- **Revised**: 2026-11-26 — `CFG-V019`, `CFG-P018` and `CFG-P019`, section `[core.web]` of the portal (ADR-0020)
- **Revised**: 2026-11-27 — `CFG-P022`, Windows sessions of the RDP targets left disconnected (ADR-0026)
- **Revised**: 2026-11-27 — `CFG-P023`, cumulation of the administration roles (`[core.admin]`, ADR-0022)
- **Revised**: 2026-11-30 — `CFG-P025` and `CFG-P026`, federated identity providers (ADR-0021, federated sources)
- **Revised**: 2026-11-30 — `CFG-P025` accepted (ADR-0009) and extended to `core.web.webauthn_rs256`
- **Revised**: 2026-11-30 — `CFG-P027`, AES-SHA1 types of the Kerberos realms (ADR-0009, ADR-0021)
- **Revised**: 2026-11-30 — `CFG-V022` and `CFG-P028`, section `[agent.rdp]` and secrets of the resource accounts (ADR-0019, wiring)
- **Revised**: 2026-12-07 — `CFG-V024`, `CFG-P029`, `CFG-P030` and `CFG-P031`, section `[agent.rdp_native]` of the native RDP server (ADR-0028, deviations accepted on 2026-12-07)
- **Revised**: 2026-12-07 — `CFG-P034`, retention periods absent, and bounds of `[core.retention]` under `CFG-V012` (ADR-0033)
- **Revised**: 2026-12-07 — `CFG-V025`, `CFG-V026` and `CFG-P036`, sections `[agent.vnc]` and `[agent.vnc_native]` of the native VNC listener; `CFG-P028` and `CFG-P029` apply to them too (ADR-0029, PR 6b)
- **Revised**: 2026-12-08 — `CFG-P032` and `CFG-P033`, section `[core.rdp_files]` of the signed `.rdp` files (ADR-0028, PR 8c2)
- **Revised**: 2026-12-08 — `CFG-V027`, section `[agent.rd_gateway]` of the RD Gateway; `CFG-P029` and `CFG-P030` apply to it too (ADR-0028, PR 9b)
- **Revised**: 2026-12-07 — `CFG-V023`, section `[core.notice]`, and first warning code `CFG-W001` (GDPR work package of milestone M3, R1)
- **Revised**: 2026-12-22 — `CFG-W002`, and `accounts_days` of `[core.retention]` under `CFG-V012` (ADR-0033, § 7)
- **Revised**: 2026-12-07 — `CFG-P035`, recordings in clear for lack of `core.ssh.recording_key` (ADR-0035)
- **Revised**: 2026-12-08 — `CFG-P036` withdrawn: the screen of the VNC sessions is recorded (ADR-0029, section 10, PR 6d2); the code is not reassigned
- **Revised**: 2026-12-23 — `CFG-V028` and `CFG-P037`, section `[vault]` of the vault; `CFG-V013` and `CFG-P014` apply to it too (ADR-0038, PR 7a)
- **Revised**: 2026-12-23 — `CFG-V029` and `CFG-P039`, section `[pair]` of the relay between two core nodes (ADR-0041, PR 12a); `CFG-P038` remains reserved by ADR-0038
- **Revised**: 2026-12-24 — `CFG-V029` and `CFG-P039` cover `[pair.witness]` and `[witness]`, the witness machine of a pair (ADR-0041, PR 12d)
- **Revised**: 2026-12-24 — `CFG-V030`, section `[core.scim]` (ADR-0040, section 9)
- **Revised**: 2026-12-24 — `CFG-P040`, sections `[core.approval.emergency]` and `[core.approval.ticket_webhook]`, whose bounds belong to `CFG-V012` (ADR-0039, sections 11 and 12)
- **Revised**: 2026-12-24 — `CFG-V028` covers `vault.listen`, `[core.vault]` and `[agent.vault]` (ADR-0038, PR 8)
- **Revised**: 2026-12-24 — `CFG-V028` covers `[vault.limits]` and `agent.vault.via` (ADR-0038, PR 9a)
- **Revised**: 2026-12-24 — `CFG-V028` covers `[vault.rotation]` and `[vault.scope]`; `CFG-P021` also applies to `vault.rotation.directory_tls_min_version` (ADR-0038, PR 11)
- **Revised**: 2026-12-25 — `CFG-V022` covers `[agent.rdp.laps]`; `CFG-P021` also applies to `agent.rdp.laps.tls_min_version` (ADR-0049)
- **Revised**: 2026-12-25 — `CFG-V022` covers `[[agent.rdp.gateways]]`: `server` other than name:port, `account` outside a domain of `[[agent.rdp.kerberos]]`, `networks` empty, of more than 64 entries or invalid, more than 16 gateways; `CFG-P021` also applies to their `tls_min_version` (ADR-0049, section 2)
- **Revised**: 2026-12-25 — `CFG-V022` covers `[agent.rdp.entra]`: `tenant` or `client_id` that is not an identifier, `redirect_uri` other than the page `/signin.html` in https, `authority` with a path, `timeout_secs` outside 1 to 30; `CFG-P021` also applies to its `tls_min_version` (ADR-0049, section 3)
- **Revised**: 2026-12-24 — bounds of `[core.rights_review]` under `CFG-V012` (ADR-0040, section 10)
- **Revised**: 2026-12-24 — `core.audit.siem_names`; with `siem_pseudonym_key`, refused under `CFG-V012` (ADR-0036)
- **Revised**: 2026-12-25 — `CFG-V031` and `CFG-P041`, sections `[webiso]` and `[agent.web.isolated]` of the isolated browser (ADR-0013)
- **Revised**: 2026-12-25 — `CFG-V032`, section `[metrics]` (ADR-0051)
- **Revised**: 2026-12-25 — `CFG-V033`, section `[core.federation]` (ADR-0047)

## Context

The bastion must refuse to start in a configuration that weakens its security, while remaining usable in the laboratory. A typing error in a configuration file must not go unnoticed. The secrets must never appear in a log. A CSPN evaluation will ask to show these guarantees and their limits.

## Decision

### Format

- A **single TOML file**, read by `ostena_common::config::load`.
- **Strict deserialisation**: `deny_unknown_fields` on all the structures, including the variants of the log destinations. `Stdout` is an empty struct variant (`Stdout {}`), because serde ignores the unknown fields on a unit variant of an internally tagged enum. No `#[serde(flatten)]`, which disables this check.
- **Safe defaults**: an empty file gives a configuration valid in production. Mode `production`, `ssh.host_key_verification = "strict"`, `rdp.certificate_validation = "pinned"`, no NTLM fallback, grants `ecdsa-p256-sha256`, syslog transport `tls`.
- The dangerous options do not exist when they have no legitimate use: for example, there is no value `off` for the SSH host key verification.
- **No secret in the configuration.** A secret is referenced by a path and loaded in a `Secret<…>` when used. `Config` therefore remains `Debug` without a risk: a `Secret` field could not be added to it without breaking `derive(Debug)`, which a trybuild test proves.

### Two-level validation

- `Config::validate()`: consistency rules (`CFG-V…`), applied in all the modes.
- `Config::validate_for_production()`: consistency plus refusal of the options that weaken the security (`CFG-P…`).
- `load()` applies both according to the mode and adds the check of the permissions of the file (`CFG-P006`). In development, the weakenings are accepted and returned to be logged in `warn`, with the event `config.weakening` and the field `code`.
- **All the violations are reported at once**, in the order of the rules, each with a message in French that names the field in question.
- **No DNS resolution** during the validation: only a literal loopback address (127.0.0.0/8, ::1, including in the form ::ffff:127.x) is considered local. `localhost` is treated as remote.

### Stable codes

The codes are part of the interface of the product. They are never renumbered nor reused; some are added.

| Code | Level | Meaning |
|---|---|---|
| `CFG-E001` | reading | unreadable file |
| `CFG-E002` | reading | invalid TOML, unknown field or value outside the domain |
| `CFG-V001` | consistency | `certificate_validation = "pki"` without `pki_ca_bundle` |
| `CFG-V002` | consistency | `pki_ca_bundle` filled in without `pki` validation |
| `CFG-V003` | consistency | empty path |
| `CFG-V004` | consistency | unknown signature algorithm of a grant |
| `CFG-V005` | consistency | invalid syslog address |
| `CFG-P001` | production | SSH host key verification not strict (`accept-new`) |
| `CFG-P002` | production | RDP certificate of the targets neither pinned nor validated by a PKI |
| `CFG-P003` | production | NTLM fallback authorised whereas a password is delegated |
| `CFG-P004` | production | signature algorithm of a grant other than ECDSA P-256 / SHA-256 (`ecdsa-p256-sha256`, ADR-0004) |
| `CFG-P005` | production | logs or audit sent in clear (syslog UDP/TCP) to another machine |
| `CFG-P006` | production | configuration file or its folder modifiable by an account other than root or the account of the service |
| `CFG-V006` | consistency | `agent.gateway_group` is not a UUID |
| `CFG-V007` | consistency | invalid address of the core (host:port expected): `agent.core_address` alone, or `agent.core_addresses` (1 to 4, without a duplicate), never both; `agent.enrollment_address`, or `agent.enrollment_addresses` (one per address of the core). The enrolment address is by default the host of each core on port 8444 |
| `CFG-V008` | consistency | path of the agent not absolute |
| `CFG-V009` | consistency | shutdown delay (1 to 300 s) or number of threads (1 to 64) out of bounds |
| `CFG-V010` | consistency | invalid infrastructure declaration, or Ostena components placed in `agent.scope.infrastructure` instead of `[[agent.infrastructure]]` |
| `CFG-P007` | production | no CA dedicated to the certificate of the core (`agent.tls_core_ca`) |
| `CFG-P008` | production | private key of the agent readable or modifiable by an account other than the service or the administrators; likewise for the SSH keys of `[agent.ssh]` (`host_key`, `target_key`) as soon as they exist |
| `CFG-P009` | production | folder of the anti-replay journal modifiable by another account |
| `CFG-P010` | production | infrastructure name, or name of an address of `agent.core_addresses`, impossible to resolve at the start of the agent (checked before the link with the core; refreshed every 5 minutes, a failure keeps the previous addresses) |
| `CFG-V011` | consistency | invalid local control endpoint of the agent |
| `CFG-V012` | consistency | section `[core]`: value out of bounds (validity of the agent certificates and of the SSH host certificates 1 to 90 days, threads 1 to 64, pool 1 to 64, connection delay 1 to 60 s, zero port) or enrolment address equal to that of the tunnel |
| `CFG-V013` | consistency | invalid PostgreSQL database name, role (`user`, `migration_user`) or host (lower case, digits and `_`, 63 bytes at most), or connection role that takes a group role of the schema (`ostena_owner`, `ostena_app`; ADR-0011) |
| `CFG-V014` | consistency | invalid systemd credential name for a key of the core |
| `CFG-V015` | consistency | section `[agent.ssh]`: listening address invalid or absent, value out of bounds (`max_sessions` 1 to 256 if present, `max_unauthenticated` and `max_unauthenticated_per_source` 1 to 256, `login_grace_secs` 5 to 120, `target_connect_timeout_secs` 1 to 30), or host key and key to the targets in the same file (ADR-0010) |
| `CFG-V016` | consistency | two private keys of the core designate the same source (file or *credential*): TLS, issue, audit head, signature of the grants, SSH authorities (ADR-0014), encryption of the TOTP secrets (ADR-0010) |
| `CFG-V017` | consistency | section `[core.login]` (ADR-0010, ADR-0015): value out of bounds (`session_max_hours` 1 to 8, `max_failures` 3 to 20, `lockout_minutes` 1 to 1440, `attempts_per_minute` 1 to 600, `max_connections` 1 to 1024, zero port), address equal to that of the tunnel or of the enrolment, section `[core.ssh]` absent, invalid `totp_issuer`, `ssh_hosts` empty or invalid, including a pattern made only of wildcards and dots (a `totp_key` with the same source as another key belongs to `CFG-V016`) |
| `CFG-P011` | production | key of the issuing CA or of the server readable beyond the account of the service (ADR-0008) |
| `CFG-P012` | production, **dated waiver** | key of the core read in clear in a file instead of an encrypted systemd credential: accepted and logged (`config.waiver`) until 2027-04-30 included, refused afterwards (ADR-0011) |
| `CFG-P014` | production | PostgreSQL reached over TCP instead of the local Unix socket with the `peer` authentication (ADR-0011) |
| `CFG-P015` | production, **accepted deviation** | TOTP HMAC-SHA-1 (`core.login.totp_algorithm = "sha1"`, the default value): never refused, logged (`config.waiver`) and written in the audit (`config.waiver`) at each start, without a deadline (ADR-0009); `"sha256"` removes it |
| `CFG-P016` | production | `core.ssh.transcripts_dir` accessible beyond the account of the service: it must belong to root or to the account of the service, without any permission for the group nor the others (0700); as long as it does not exist, its parent must be modifiable only by them (ADR-0016) |

| `CFG-V018` | consistency | section `[agent.sessions]` (ADR-0018): value out of bounds (`max_sessions` 1 to 5,000, `max_sessions_per_user` and `max_sessions_per_target` 1 to 256, `idle_timeout_secs` 0 or 60 to 86,400, `end_warning_secs` 0 to 300, ADR-0031, `desktop_grace_secs` 0 to 300, ADR-0041) |
| `CFG-P017` | production | `agent.sessions.idle_timeout_secs = 0`: sessions never cut for inactivity (ADR-0018) |
| `CFG-V019` | consistency | section `[core.web]` (ADR-0020): section `[core.login]` absent, address equal to that of `ostena login`, of the tunnel or of the enrolment, `origin` that is not an exact origin `https://<host>[:<port>]` in lower case, value out of bounds (`session_max_hours` 1 to 8, `idle_minutes` 5 to 60, `max_connections` 1 to 4096, `connections_per_source` 1 to 256) |
| `CFG-P018` | production | `core.web.bind_source = false`: the session of the portal is no longer bound to its source (ADR-0020) |
| `CFG-P019` | production | `core.web.tls_classic_fallback = true`: classical key exchange `secp256r1` admitted on the listener of the portal (ADR-0009, amendment of 2026-11-26) |
| `CFG-V020` | consistency | section `[core.identity]` (ADR-0021): server in `ldap://` (clear LDAP and StartTLS refused) or under a scheme other than `ldaps://`, 1 to 8 servers, source name invalid, `local` or repeated, unknown `default_source`, DN empty, too long or with a control character, invalid sign-in attribute, suffix invalid or routed to two sources, `require_group` without a rule, invalid group name, SAML provider in `sign_requests` without `saml_signing_key`, value out of bounds (`check_interval_secs` 5 to 50, `sync_interval_secs` 60 to 86,400, delays 1 to 30 and 1 to 120 s, 16 sources, 256 rules) |
| `CFG-P020` | production | password file of an identity source readable beyond the account of the service, or its folder modifiable by another account (ADR-0021) |
| `CFG-P021` | production, **accepted deviation** | an identity source admits TLS 1.2 to its directories (`core.identity.ldap.tls_min_version = "1.2"`): never refused, logged (`config.waiver`) and written in the audit (`config.waiver`) at each start, without a deadline (ADR-0009, amendment on the LDAPS directories); each TLS 1.2 connection is moreover logged (`identity.tls12`) |
| `CFG-P022` | production | `rdp.disconnected_sessions = "keep"`: the Windows sessions of the target account stay disconnected and a following connection can attach to them (ADR-0026) |
| `CFG-V021` | consistency | `tls` settings of a syslog destination (`[[audit.outputs]]`, ADR-0012): `tls` with a transport in clear, `certificate` without `private_key` or the reverse, `private_key` as a file instead of a systemd credential, empty path, `server_name` that is neither a host name nor an IP address |
| `CFG-P023` | production, **tolerated with a justification** | `core.admin.allow_role_cumulation = true`: a same account can cumulate the audit role and a role that widens the accesses (ADR-0022). Refused in production without `core.admin.role_cumulation_justification` of at least 20 characters. With it, accepted, logged and written in the audit (`config.waiver`) at each start, with the justification |
| `CFG-P024` | production | `core.audit.worm = "disabled"`: transcripts and recordings sealed without the attributes "append only" then "immutable" (ADR-0012, append-only storage) |
| `CFG-P025` | production, **accepted deviation** (2026-11-30) | an identity provider admits RSA signatures (`core.identity.oidc.algorithms` with `RS256` or `PS256`, `core.identity.saml.algorithms` with `RS256`), or `core.web.webauthn_rs256 = true` admits the WebAuthn RS256 authenticators: never refused, logged and written in the audit (`config.waiver`) at each start; the algorithm of each sign-in is in `login.federated`, that of each authenticator in `webauthn.credential_registered` (ADR-0009, amendment on the assertions of the identity providers) |
| `CFG-P026` | production, **tolerated with a justification** | `core.identity.saml.allow_idp_initiated = true`: a SAML provider can send responses that answer no request of the core (ADR-0021). Refused in production without `idp_initiated_justification` of at least 20 characters. With it, accepted, logged and written in the audit (`config.waiver`) at each start, with the justification |
| `CFG-P027` | production, **accepted deviation** | a Kerberos realm admits the types `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96` of Active Directory (`[[core.identity.kerberos]]` without `require_sha2 = true`, the default value): never refused, logged and written in the audit (`config.waiver`) at each start (ADR-0009, ADR-0021) |
| `CFG-V022` | consistency | section `[agent.rdp]` (ADR-0019): `connect_timeout_secs` outside 5 to 60, `workstation` empty, of more than 15 characters or outside `[A-Za-z0-9-]`, Kerberos realm invalid or duplicated (ignoring the case), no KDC or more than 8, KDC that is not in the form `host:port`; a relative `accounts_dir` gives `CFG-V008` |
| `CFG-P028` | production | `agent.rdp.secret_storage = "plain"`: the secrets of the resource accounts are written in clear on the disk of the agent, protected by the permissions of the file alone (ADR-0019, decision of 2026-11-30). The directory `accounts_dir` and each `*.cred` file modifiable or readable by others than the service give `CFG-P008` |
| `CFG-V024` | consistency | section `[agent.rdp_native]` (ADR-0028): `listen` empty or address that is not `ip:port` (a name is refused: the listener aims at an explicit interface), `names` empty or name that is not a DNS name, `max_unauthenticated` or `max_unauthenticated_per_source` outside 1 to 256, `login_grace_secs` outside 5 to 120, or section without `[agent.rdp]` |
| `CFG-P029` | production | `agent.rdp_native.listen`, `agent.vnc_native.listen` or `agent.rd_gateway.listen` on an unspecified address (`0.0.0.0`, `::`): the listener would also be exposed on the side of the targets (ADR-0028, section 1) |
| `CFG-P030` | tolerated, logged | `agent.rdp_native.tls12_clients` or `agent.rd_gateway.tls12_clients = true`: TLS 1.2 admitted on the native listener (accepted deviation, ADR-0009, 2026-12-07); never refused, reported at each start (`config.waiver`) |
| `CFG-P031` | tolerated, logged | `[agent.rdp_native]` present: direct door `account#target`, NTLM on the client side against a single-use grant (accepted deviation, ADR-0009, 2026-12-07); never refused, reported at each start |
| `CFG-V025` | consistency | section `[agent.vnc]` (ADR-0029): `accounts_dir` or `pki_ca_bundle` relative or empty (`CFG-V008`/`CFG-V003` according to the rule of the paths), `connect_timeout_secs` outside 2 to 60. `secret_storage = "plain"` gives `CFG-P028`, as for `[agent.rdp]` |
| `CFG-V026` | consistency | section `[agent.vnc_native]` (ADR-0029): rules of `CFG-V024` (`listen` in `ip:port`, `names` in DNS names, bounds of the unauthenticated connections, `login_grace_secs` from 5 to 120), section without `[agent.vnc]`, or same address as `agent.rdp_native.listen`. An unspecified address gives `CFG-P029` |
| `CFG-P032` | production | `[core.rdp_files] sign = false`: `.rdp` files of the portal not signed (ADR-0028) |
| `CFG-P033` | tolerated, logged | `[core.rdp_files] signature = "rsa"`: `.rdp` files signed in RSA PKCS#1 v1.5 / SHA-256, 3072 to 4096 bits, accepted fallback (ADR-0009, ADR-0028, 2026-12-07); never refused, reported at each start |
| `CFG-V027` | consistency | section `[agent.rd_gateway]` (ADR-0028): rules of `CFG-V024` (`listen` in `ip:port`, `names` in DNS names, bounds of the unauthenticated connections, `login_grace_secs` from 5 to 120), `max_parked` outside 1 to 256, section without `[agent.rdp]`, or address already taken by `agent.rdp_native.listen` or `agent.vnc_native.listen`. An unspecified address gives `CFG-P029`, `tls12_clients = true` gives `CFG-P030` |
| `CFG-P034` | production | `[core.retention]` absent: no retention period chosen for the recordings, the sessions and the audit chain (ADR-0033, decision of the maintainer of the project of 2026-12-07). In development, short periods (7 days, 30 for the chain), logged. The bounds of the four periods (`recordings_days` and `sessions_days` from 1 to 1095, `audit_days` from 30 to 3650 and at least those two, `accounts_days` from 1 to 3650) belong to `CFG-V012` |
| `CFG-P035` | production | `[core.ssh]` without `recording_key`: the recordings (SSH transcripts, graphical recordings) would be written in clear (ADR-0035, decision of the maintainer of the project of 2026-12-07). In development, accepted, logged and written in the audit (`config.waiver`) at each start. `recording_previous_keys` (old master keys, read-only) does not replace `recording_key` |
| `CFG-P036` | — | **Withdrawn** (PR 6d2): refused `[agent.vnc_native]` in production as long as the screen was not recorded (ADR-0029, section 10); the screen is recorded, the code is not reassigned |
| `CFG-V028` | consistency | section `[vault]` (ADR-0038): `control_socket` directly at the root, `database.max_connections` outside 2 to 32, `connect_timeout_secs` outside 1 to 60, zero port, `listen` on all the interfaces or on port 0. Sections `[core.vault]` and `[agent.vault]`: `address` other than `host:port`, `authority_fingerprint` other than 64 hexadecimal digits, `[agent.vault]` without `[[agent.infrastructure]]` of role `vault`, `agent.vault.address` absent, or present with `via = "core"`. `[vault.limits]`: ceiling zero or too large, ceiling per hour under the one per minute, or ceiling of all the agents under that of a single one. The names of the database and of its accounts belong to `CFG-V013`, an empty or relative path to `CFG-V003` and `CFG-V008` |
| `CFG-P037` | production | `[vault]` with `[core]` or `[agent]` in the same file: the vault lives on a separate machine (ADR-0038). A vault and another role installed on the same machine with two files are not detected yet (PR 20) |
| `CFG-V029` | consistency | section `[pair]` (ADR-0041): without `[core]`, `node` or `peer_node` outside 1 to 40 lower-case letters, digits and hyphens, or identical, `listen` with a zero port or already taken by a listener of the core, `peer_address` outside the form `host:port`, `peer_fingerprints` outside one or two distinct SHA-256 fingerprints, `max_connections` outside 2 to 16, `connect_timeout_secs` outside 1 to 30, relative `state_dir`, `socket_dir` at the root, equal to that of PostgreSQL or too long for a socket, invalid `postgresql_account` or `core_account`, `private_key` equal to a key of the core, or `core.database.tcp` present. `[pair.witness]`: same rules of name, address and fingerprints, and nothing in common with the other node. `[witness]`: same rules, with exactly two `nodes` distinct from each other and from the witness, non-zero `port`, and no section `[core]`, `[agent]` nor `[vault]` beside it |
| `CFG-P039` | production | `pair.private_key` or `witness.private_key` read in a file: an encrypted systemd credential is required (ADR-0041) |
| `CFG-P040` | production | `[core.approval.emergency]` without a TLS syslog collector in `[[audit.outputs]]` (nobody would be alerted), or without `[core.ssh]` (neither a recording, nor a fingerprint of the reasons) (ADR-0039) |
| `CFG-V030` | consistency | section `[core.scim]` (ADR-0040): `listen` already taken by another listener of the core, `url` that is not an `https://` origin, no OIDC nor SAML source, `requests_per_minute` outside 60 to 6,000, `max_users` outside 1 to 100,000, `departures_percent` outside 1 to 50, `departures_floor` outside 1 to 100 |
| `CFG-V031` | consistency | section `[webiso]` (ADR-0013): under Windows, beside another role, empty `agent_account`, `max_browser_age_days` outside 1 to 365, `max_sessions` outside 1 to 64, `memory_max_mib` outside 512 to 16,384, `cpu_max_percent` outside 10 to 1,600; section `[agent.web.isolated]`: under Windows, or identical `service_dir` and `egress_dir` |
| `CFG-P041` | production | `webiso.allow_jit = true`: JavaScript compiled on the fly in the isolated browser (ADR-0013) |
| `CFG-V032` | consistency | section `[metrics]` (ADR-0051): address outside the loopback, port 0, or beside `[webiso]` or `[witness]`, which have no metrics |
| `CFG-V033` | consistency | section `[core.federation]` (ADR-0047): no portal, `listen` without `issuer` or the reverse, `listen` already taken by another listener of the core, `issuer` that is not an `https://` origin or that is that of the portal, more than 4 `published_keys`, relative path of `logout_ca_bundle` |

| `CFG-V023` | consistency | section `[core.notice]`: text and file given for a same language, no French text (`fr` or `fr_file`), text empty after removal of the blanks, of more than 4,096 bytes, or with a control character other than the end of line or a bidirectional or invisible mark; at the start of the core, file unreadable or content refused by the same rules (a relative or empty path gives `CFG-V008` or `CFG-V003`) |
| `CFG-W001` | warning | information notice of the recorded people not customised: the template text, or a text that keeps a blank `[[…]]`, is in force. Never refused: logged at each start in production (`config.warning`, field `code`), not written in the audit |
| `CFG-W002` | warning | `core.retention.accounts_days` shorter than `audit_days`: an account is erased before the audit records that designate it by its UUID, which the database then no longer links to a name (ADR-0033, § 7). Never refused: logged at each start (`config.warning`), not written in the audit |

**Warning level** (`CFG-W…`, since 2026-12-07): a configuration that is valid and safe, but incomplete for the operations team (legal obligation rather than security). The core reports it in production at each start through the event `config.warning`, without refusing it; a code `CFG-W…` is neither a consistency nor a weakening (`Code::is_weakening` is false).

`CFG-P013` (credential not bound to the TPM 2.0, ADR-0008) is reserved: it is not checked yet, which will be done with the reading of the encrypted credentials after M1.

`CFG-P006` under Unix: the file (after resolution of the symbolic links) and its folder must belong to root or to the account of the service, without a write permission for the group nor for the others. The account of the service is the owner of `/proc/self`, which avoids an `unsafe` FFI call. If it is unavailable, only root is accepted.

`CFG-P006` under Windows: the owner and the DACL of the file and of its folder are read by `ostena-platform` (Win32 API, the only crate authorised to contain `unsafe`). Only SYSTEM, the Administrators, TrustedInstaller and the account of the service (`NT SERVICE\OstenaAgent`) can own them or write there; the deny entries and those that apply only to the children are ignored; a null DACL or an unknown entry type is refused. The built-in accounts are identified by their SID, never by their name (translated according to the language of Windows). The verification is injected through a trait (`PermissionChecker`): `load()` keeps the default verification, which refuses under Windows, and the agent uses `load_with(path, ostena_platform::permission_checker())`.

**Section `[agent]`** (details in ADR-0007): `ostena agent enroll` reads the file with `load_for_enrollment`, which checks only the consistency: the key and the certificate do not exist yet; identifier of the group of gateways, address of the core, certificate, private key (loaded in a `Secret`) and dedicated CA of the core, anti-replay journal, shutdown delay, worker threads (by default min(4, cores)), scope policy and Ostena components. The data types of the scope policy live in `ostena-common` so that the whole file is parsed in a single strict pass; `ostena-scope` re-exports them and compiles them. `CFG-P008` and `CFG-P009` go through the same `PermissionChecker`: the private key must be reserved for the account of the service (Unix: mode 600 at most), the folder of the journal must be modifiable only by it.

### Secrets and logs

- `Secret<T>` wraps `secrecy::SecretBox` (value on the heap, erased at the release). It implements neither `Debug`, nor `Display`, nor `Clone`, nor `Serialize`, nor a conversion to `String`. Trybuild tests prove that `{}`, `{:?}`, `.to_string()`, `String::from`, `.into()`, `tracing::info!(x = ?s)`, `%s`, `.clone()` and `derive(Debug)` on a type that contains a secret do not compile.
- `expose_secret` and `expose_secret_mut` are `disallowed-methods` of clippy. Each use carries `#[expect(clippy::disallowed_methods)]` just under a comment `// SECRET-EXPOSURE: reason`. `cargo xtask check-secrets`, launched in CI, refuses an exemption without a justification, an `allow` instead of an `expect`, and an inner attribute with a module scope.
- The logs are written in JSON by a home-made `tracing` layer, without `env-filter` nor `regex`. It replaces by `[REDACTED]` the value of any event or span field whose name contains a sensitive fragment (`password`, `secret`, `token`, `key`, `credential`, `authorization`, `cookie`, `private`, `session_id`, `otp`, `pin`…), whatever its type.
- A canary test passes a recognisable secret through the protected paths and checks that it never appears in the output. These paths are: a field with a sensitive name (event and span), a structure containing a secret logged under a harmless name (with a manual `Debug` that uses `Secret::redacted()`), and the `Debug` of `Config`.

## Consequences

### Accepted limits

- **It cannot be guaranteed that no secret ever appears in the logs.** A value taken out by `expose_secret()` then logged under a harmless field name, or inserted in the text of the message (`info!("… {}", value)`), is written in clear. The masking by name does not see the values. A test (`known_limit_exposed_value_under_harmless_name_is_not_redacted`) freezes this limit; if it fails one day, the protection has progressed and this ADR must be updated. The safeguards are the review of each `SECRET-EXPOSURE` and `check-secrets`.
- `check-secrets` reads the code line by line, it is not a syntax analyser: it is an aid to the review. The prohibition itself is applied by clippy.
- The masking by name produces false positives (`pinned`, `keyboard_…`): masking too much is preferred to not enough.
- `CFG-P002` bears on the global policy. The fingerprints pinned per target will live in the inventory of the core, and the RDP driver will have to do the check again at run time.
- `CFG-P005` does not see a log file placed on an unencrypted network mount (NFS, SMB).
- `CFG-P006` checks only the file and its immediate folder, not the whole tree. If the process is not "dumpable", `/proc/self` belongs to root: only a file belonging to root is then accepted (refusal by default).
- **Windows**: `CFG-P006` is implemented in `ostena-platform` (see above). Without the checker of the platform, `load()` still refuses production under Windows.
- The syslog destinations are validated but not implemented yet. The initialisation of the logs returns `LOG-E002` as long as `ostena-audit` does not exist.

### Other consequences

- The dependencies added (`serde`, `toml`, `tracing`, `tracing-subscriber` limited to `registry`, `serde_json`, `secrecy`, `zeroize`, `thiserror`) impose the licence exception `Unicode-3.0` for `unicode-ident` (see `deny.toml`). The feature `attributes` of `tracing` is disabled (no `#[instrument]`) to avoid a second major version of `syn`.
- The `.stderr` files of trybuild depend on the version of the compiler. They are to be regenerated (`TRYBUILD=overwrite`) and read again at each toolchain upgrade.
