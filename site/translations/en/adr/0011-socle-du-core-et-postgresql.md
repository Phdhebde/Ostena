<!-- source: 849f98e42113 -->
# ADR-0011: Foundation of the core and PostgreSQL database

- **Status**: Accepted, including the Unicode-3.0 licence exception of `stringprep`, accepted on 2026-11-15 (section "Deviations"). Implemented in work package M1, PR 2.
- **Date**: 2026-11-14
- **Amended**: 2026-11-26 — separate PostgreSQL roles (owner of the schema, role of the service, audit insert-only), `ostena core db init`, reversible migrations from number 6 (milestone M2, PR 3). See "Roles of the database".

## Context

Until now, only the test core (`ostena-tunnel`, feature `testing`) played the role of the core: registry of the agents and enrolment tokens in memory, lost at each stop. Milestone M1 requires a real core that restarts without losing anything, with the PostgreSQL 16 database announced in the architecture, queries checked at compilation and embedded migrations. The build must remain possible offline, Windows included.

## Decision

### The core, a Linux component

- **New crate `ostena-core`**, the only one authorised to depend on sqlx (`deny.toml`).
- **Commands**: `ostena core run` (service), `ostena core db init` (roles and database), `ostena core migrate [--check | --revert-to <version>]`, `ostena core agent token|list|revoke`.
- **`ostena-cli` links `ostena-core` only for the Linux targets.** The Windows binary, which runs only the agent, embeds neither the core nor PostgreSQL. It is not a conditional link per platform for footprint reasons: the core is Linux by design (see the architecture in CLAUDE.md). The case of `ostena-ssh` is different: the Windows agent will need the SSH server, and its link is not conditional (ADR-0009).
- The crate also compiles under Windows, for clippy and the tests without a database.

### Connection to PostgreSQL

- **sqlx `=0.9.0`**, with only the features `postgres`, `runtime-tokio`, `macros`, `migrate` and `tls-none`.
- **In production, a single path: the local Unix socket with `peer` authentication**. There is neither a password, nor a network, nor TLS to configure.
  - At startup, the core reads `system_user`, which is `peer:<account>` in `peer` and `null` in `trust`. Any other method is refused in production (`CORE-E003`). If the server asks for SCRAM or MD5, the connection fails for lack of a password, since none can be configured in production.
  - TCP (`core.database.tcp`) is refused in production (`CFG-P014`) and accepted in development only, with a password read in a file.
  - A pair with a witness makes PostgreSQL listen on the loopback, for the only monitoring role without rights of the failover tool; the core never goes through it (ADR-0041, state after PR 12d).
  - PostgreSQL 16 at least (`CORE-E002`).
- **Why not TLS**: when it is given a CA, sqlx **adds** it to the store of the public roots (`webpki-roots`) instead of putting it alone. Any public authority could then present the server. Moreover, `webpki-roots` is under the CDLA-Permissive-2.0 licence. A remote database with a pinned TLS will come after M1, with an upstream fix (roots replaced, not added; see the [note on the fixes](../notes/russh-correctifs-amont.md)).
- **Environment**: each connection field comes from the configuration. sqlx reads the `PG*` variables and no setting can then erase `PGPASSWORD` nor `PGOPTIONS` (options passed to the server, for example `-c search_path=…`): the core refuses to start if either is defined (`CORE-E008`). The other variables (`PGHOST`, `PGUSER`, `PGSSLMODE`…) have no effect, which a test launched in a subprocess checks. `~/.pgpass` is never read.
- **Separate roles** (amendment of 2026-11-26): see "Roles of the database". In M1, a single role owned the schema and applied it itself at startup.

### Roles of the database

In M1, the core connected with a single role, owner of the schema: a compromised core could modify the schema, for example disable the append-only triggers of the audit chain. Since the amendment of 2026-11-26:

- **Two group roles**, without login (`NOLOGIN`), with fixed names since the migrations name them:
  - `ostena_owner` owns the database and all the objects of the schema. Only `ostena core migrate` takes it.
  - `ostena_app` receives from the migrations, table by table, only the DML rights that the service needs. On the audit chain (`audit_record`, `audit_head`), it is `SELECT` and `INSERT` only: neither `UPDATE`, nor `DELETE`, nor `TRUNCATE`, nor `TRIGGER`, nor the ownership of the tables. The service can therefore no longer disable the append-only triggers. No query of the core deletes a row: `ostena_app` has `DELETE` on no table. A table that is only locked (`FOR SHARE`) receives `UPDATE` on a single column (`disabled_at`), which PostgreSQL requires for a row lock.
- **Two system accounts and two login roles**, so that `peer` remains the only authentication (the simplest option to audit in the M1 note, without a `pg_ident` table):
  - `core.database.user` (`ostena` by default): the service and the administration commands;
  - `core.database.migration_user` (`ostena_admin` by default, new field): `ostena core migrate`, launched by the operations team during an update.
  Each is a member of its group role with `SET TRUE` and `INHERIT FALSE`: without `SET ROLE`, it can do nothing but connect. Each connection of the core begins with `SET ROLE` (`ostena_app` or `ostena_owner`), and the core checks `current_user` before serving the pool. A login role that takes the name of a group role is refused (`CFG-V013`).
- **`ostena core db init`**, launched under the PostgreSQL superuser (`sudo -u postgres`), creates what is missing: the two group roles, the two login roles and their memberships, the database owned by `ostena_owner`, on which only the two login roles can open a session (`REVOKE ALL … FROM PUBLIC`, `GRANT CONNECT`). On an M1 installation, it also gives `ostena_owner` the database and the objects that the account of the service owned (`REASSIGN OWNED`). It is idempotent and reports what weakens the separation. It reads no file of the service (keys, transcripts): their rules (`CFG-P011`, `CFG-P016`) apply neither to it nor to `ostena core migrate`, launched under other accounts.
- **The core no longer migrates**: `ostena core run` requires an up-to-date schema (`CORE-E005`), then checks, before anything else, that no object of the schema belongs to its login role nor to `ostena_app` (M1 installation not converted) and that `ostena_app` has no right to modify the audit chain (`CORE-E013`, in both modes).
- **Weakenings refused in production**: a login role of the service that is a superuser, a member of `ostena_owner`, able to create roles, or that also serves the migrations, is logged (`core.database_role_weak`) and refused in production (`CORE-E014`) by `ostena core run` and by each administration command; `ostena core db init` refuses from the outset a same account for the service and the migrations, and exits in error if it leaves a weakening. In development, they are tolerated and logged. The demonstration and the CI run in production under two distinct system accounts; the integration tests, which have only one test account, run in development and check the refusal in production.
- **Rights of the future tables**: every migration that adds a table grants in the same migration what `ostena_app` needs. The test of the rights (`crates/ostena-core/tests/roles.rs`) lists each right of `ostena_app` and fails on any other, as on a forgotten table.

### Schema and queries

- **Embedded migrations** (`sqlx::migrate!`), applied by `ostena core migrate` under the advisory lock of sqlx, as `ostena_owner` (in M1: by `ostena core run` at startup).
  - A database migrated by a more recent binary, a modified migration or a failed migration are refused (`CORE-E005`).
  - `ostena core run` and the administration commands require an up-to-date schema and never modify it.
  - **Reversible migrations from number 6**: each has a `.down.sql` file (reversible format of sqlx, `MIGRATOR.undo`), which brings the schema back to the previous version without touching the rows that it knows. `ostena core migrate --revert-to <version>` applies them before the reinstallation of an older binary; a version earlier than 5 is refused (`CORE-E004`), the M1 migrations having no inverse. The test `crates/ostena-core/tests/migrations.rs`, launched in CI, does for each reversible migration N: N-1 → N → N-1 → N on a database that contains rows, and compares the schema (columns, constraints, indexes, triggers, functions, owners, rights) and all the rows.
  - The simple `.sql` files of migrations 1 to 5 do not change: their checksum remains the one that an M1 database recorded.
- **Queries checked at compilation** (`query!`) against the cache `crates/ostena-core/.sqlx`, versioned. `SQLX_OFFLINE=true` is set in `.cargo/config.toml`: the compilation never reaches a database. `cargo sqlx prepare` (development tool, absent from the isolated build) regenerates the cache, and the CI checks that it is up to date.
- **Tables**: `agent` (identifier, group, revocation), `agent_certificate` (SHA-256 fingerprint, agent, revocation), `enrollment_token` (identifier, **SHA-256 digest of the 256-bit secret, never the secret**, group, deadline, use, failures, burning).

### Registry of the agents

- **Tokens in the database**, since `ostena core agent token` runs in another process than the core.
  - **Atomic consumption**: the row is locked (`SELECT … FOR UPDATE`) for the time of the checks, then written as the checks left it, whether they succeeded or not (token consumed, failure counter, burning at the third). Two simultaneous attempts are therefore settled one after the other (test with 8 concurrent attempts).
  - **Comparison of the secret in constant time**, on its digest.
  - The issuance notifies the core (`NOTIFY`), which opens its enrolment listener. At startup, the core also opens it if a valid token remains.
- **Written first in the database**: a certificate is handed to the agent only once its fingerprint is recorded. A failure refuses the enrolment (`TUN-E029`) instead of distributing a certificate unknown to the core. The renewal adds a fingerprint, and the old one remains valid until its expiry or its revocation.
- **Copy of the registry for the TLS handshake**: rustls queries the registry synchronously. The core therefore keeps a copy, loaded at startup, updated after each write and reloaded in full every 60 s.
  - **If the copy cannot be reloaded, it becomes unavailable**: every new agent is refused (`TUN-E029`, event `core.registry_unavailable`) until the next successful reload, retried every 5 s. The core never serves a stale copy. The tunnels already open stay open.
- **Revocation**: `ostena core agent revoke` revokes the agent and all its certificates, then notifies the core, which closes its tunnels at once (`TUN-E005`). Each reload also closes the tunnels that the copy no longer accepts, in case a notification was lost (reconnection of the listening).

### Keys of the core

- **Three keys**: that of the server certificate (`tls_private_key`), that of the issuing CA (`issuing_private_key`) and the one that signs the heads of the audit chain (`[core.audit] signing_key`, ADR-0012). To these are added the key of the grants (`grant_signing_key`, and `grant_hybrid_key` for the double signature) and the two SSH authorities (`[core.ssh] user_ca_key`, `host_ca_key`) of ADR-0014. The rules below hold for all of them, and two keys of the core never share the same source (`CFG-V016`).
- **Reading** from a systemd credential (`LoadCredentialEncrypted=`, read in `$CREDENTIALS_DIRECTORY`) or from a PKCS#8 file.
- **File in clear** (`CFG-P012`): **dated waiver**, accepted in production and logged at each start (`config.waiver`) **until 2027-04-30 included**, refused afterwards.
- **Permissions**: a key in a file readable beyond the account of the service is refused (`CFG-P011`).
- **Consistency check**: the key of the issuing CA must be that of its certificate, whose name is read in the certificate itself.
- `CFG-P013` (credential bound to the TPM 2.0) is reserved, and will be checked after M1.

### Codes

| Code | Error |
|---|---|
| `CORE-E001` | database unreachable or query failed |
| `CORE-E002` | PostgreSQL earlier than 16 |
| `CORE-E003` | authentication other than `peer` in production |
| `CORE-E004` | failed migration |
| `CORE-E005` | schema different from that of the binary (more recent, modified, failed, or not migrated for an administration command) |
| `CORE-E006` | key or certificate of the core unusable |
| `CORE-E007` | start impossible (listener, parameter out of bounds) |
| `CORE-E008` | `PGPASSWORD` or `PGOPTIONS` in the environment |
| `CORE-E009` | unknown agent |
| `CORE-E010` | audit writing impossible (chain or export): the audited operation is refused, unless it only withdraws rights (ADR-0012) |
| `CORE-E011` | inconsistent audit chain: the core stops signing and refuses to start (ADR-0012) |
| `CORE-E012` | invalid administration request (ADR-0014) |
| `CORE-E013` | roles of the database absent or badly assigned: group role inaccessible to the login role, migration outside `ostena_owner`, object of the schema owned by the account of the service, or right of `ostena_app` to modify the audit chain |
| `CORE-E014` | separation of the roles of the database weakened, refused in production: login role of the service that is a superuser, a member of `ostena_owner`, able to create roles, or identical to the role of the migrations |
| `CORE-E015` | identity source unusable: no server answers, TLS or service account refused, search failed; the message carries the `IDN-…` code of the cause (ADR-0021) |
| `CORE-E016` | activation refused: PostgreSQL of a pair without a `[pair]` section, replica not required without a declared "solo" transition, or role lost (ADR-0041) |

The refusals of access (`ACC-E001` to `ACC-E009`) and of inventory (`INV-E001` to `INV-E006`) are described in ADR-0014.

On the tunnel side, `TUN-E029` reports an unreadable registry (ADR-0008).

### Events

The events that commit a decision of the core are written in the audit chain, with their class of write failure (granting, protective, best effort): see [ADR-0012](0012-chaine-d-audit-du-core.md). The structured journal also receives:
- **startup**: `core.started`, `core.stopped`, `core.database_connected` (authentication method, role of the session), `core.database_not_peer` (development), `core.database_role_weak` (separation of the roles weakened; refused in production, `CORE-E014`), `config.waiver`;
- **schema**: `core.migrated` and `core.migration_reverted`, also written in the audit chain by `ostena core migrate` (actor: the migration account), `core.database_initialized` (`ostena core db init`, one line per change);
- **registry**: `core.registry_unavailable`, `core.registry_restored`, `core.registry_error`, `core.notices_interrupted`;
- **agents**: `tunnel.agent_connected`, `tunnel.refused`, `agent.certificate_renewed`, `agent.renewal_refused`, `agent.revoked`, `agent.revocation_applied` (tunnels closed);
- **enrolment** (ADR-0008): `enroll.token_issued`, `enroll.listener_opened`, `enroll.listener_closed`, `enroll.accepted`, `enroll.refused`, `enroll.store_unavailable`;
- **audit chain** (ADR-0012): `audit.chain_started`, `audit.head_signed` (head in text form), `audit.chain_broken`, `audit.break_accepted`, `audit.break_acknowledged`, `audit.append_failed`, `audit.event_dropped`, `audit.events_lost`, `audit.head_failed`, `audit.head_timestamped`, `audit.timestamp_failed`, `audit.timestamp_restored` (RFC 3161 timestamping, ADR-0012), `audit.forwarded`, `audit.forward_failed`, `audit.forward_restored` (syslog export, ADR-0012);
- **SSH access and inventory** (ADR-0014): `grant.key_activated`, `grant.key_withdrawn`, `access.ssh_granted`, `access.ssh_refused`, `access.session_opened`, `access.session_refused`, `access.session_closed`, `agent.reports_lost` (reports set aside by the queue of the agent, ADR-0012), `ssh.host_certified`, `ssh.host_key_refused`, `login_session.revoked`, `login_session.revocation_applied`, and the inventory changes.

### Deviations

1. **Cryptography of `sqlx-postgres`**: the SCRAM and MD5 authentication pulls `sha2`, `hmac`, `hkdf`, `md-5` and `rand` (RustCrypto), unconditionally. No pure Rust PostgreSQL driver escapes it (`tokio-postgres` does the same). Accepted exception, limited to `sqlx-postgres` as an authorised parent in `deny.toml` and recorded in ADR-0009. With `peer`, this code is never executed.
2. **Unicode-3.0 licence: exception accepted on 2026-11-15.** `stringprep` (SASLprep of SCRAM, unconditional dependency of `sqlx-postgres`) pulls `unicode-normalization` and `unicode-properties`, under `(MIT OR Apache-2.0) AND Unicode-3.0`, linked to the binary of the core. Without them, there is no sqlx without a fork. The exception is limited to these two crates and to this single path: `deny.toml` admits them under Unicode-3.0 and forbids their being pulled by anything other than `stringprep`, itself pulled by `sqlx-postgres` only. CLAUDE.md mentions it. Any other crate under Unicode-3.0 remains refused.
   - The ICU tables pulled by `url` (through `idna`) are avoided: `idna_adapter` is pinned to its version 1.0.0, which accepts only ASCII, and the `icu_*` crates are banned.
3. **Duplicate versions**: sqlx 0.9 mixes two generations of dependencies (`sha2` 0.10 and 0.11, `base64` 0.22, `hashbrown` 0.16). They are declared in `deny.toml`, and linked to the Linux binary only.

## Consequences

- **The real core exists**: the agent enrols with it, survives its restarts and is cut off from it as soon as it is revoked. A demonstration test launches the real binary on both sides (Linux, real database).
- **Installation**: PostgreSQL 16 on the machine of the core, two system accounts (`ostena`, `ostena_admin`), `ostena core db init` under `postgres`, and `local … peer` in `pg_hba.conf` for these two roles ([installation of the core](../exploitation/core-installation.md), with the procedure to move from an M1 installation).
- **Update**: `ostena core migrate` under the administration account, then restart of the service; the service refuses to start as long as the schema is not up to date.
- **Tests**: those that require a database are mandatory in CI (`OSTENA_REQUIRE_DB=1`, socket and `peer`) and skipped locally with a message without a server. Each test creates its own database, owned by `ostena_owner`; the test role, which must be able to create roles, plays both login roles, and the tests of the core go through `ostena_app` like the service: a right missing from a migration makes the existing tests fail.
- **Dependencies**: the Linux binary links 58 more crates (sqlx and its dependencies, some of which, like `futures` or `hmac`, were already in the workspace without being linked to the binary). The Windows binary does not change. `sqlx-core` also activates the macro `#[instrument]` of `tracing` (compilation only, `syn` 2 already present). The file `Cargo.lock` also lists the MySQL and SQLite drivers of sqlx, never compiled. The complete review is in the description of the PR.
- **The test core remains** for the tests of `ostena-tunnel`. The module `ostena_core::testing` (feature `testing`) carries the same mark as it, and `cargo xtask check-release` refuses both.
