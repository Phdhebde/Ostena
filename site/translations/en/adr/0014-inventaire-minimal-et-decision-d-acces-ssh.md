<!-- source: 2ff41ed7abfd -->
# ADR-0014: Minimal inventory and SSH access decision of the core

- **Status**: Accepted. Implemented in work package M1, PR 5b.
- **Date**: 2026-11-25
- **Revision**: 2026-12-25, password of an account in Windows LAPS (migration `0052_laps_source`, reversible) and `INV-E011` (milestone M5, line 15a, [ADR-0049](0049-acces-aux-parcs-windows-existants.md))
- **Revision**: 2026-12-25, RDP mode `entra` (migration `0056_rdp_entra`, reversible) and `ACC-E015` (milestone M5, line 15c, [ADR-0049](0049-acces-aux-parcs-windows-existants.md), section 3)
- **Revision**: 2026-12-25, closing of the Windows sessions by the target (migration `0055_target_ends_sessions`, reversible) and `ACC-E014` (milestone M5, line 15d, [ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8)
- **Revision**: 2026-12-25, published application of an RDP resource (migration `0053_remote_app`, reversible as long as no resource opens one) (milestone M5, line 14, [ADR-0048](0048-remoteapp.md))
- **Revision**: 2026-12-07, VNC settings of a resource (migration `0024_vnc_targets`, reversible) and `INV-E009` (milestone M3, PR 6b1, ADR-0029)
- **Revision**: 2026-11-30, RDP settings of a resource (migration `0016_rdp_targets`, reversible) and `INV-E006` (milestone M2, PR 13c, ADR-0019)
- **Revision**: 2026-11-27, the right retained is chosen by the decision point of the accesses, loaded from the rights and confirmed in the transaction (ADR-0022, milestone M2, PR 10b)
- **Revision**: 2026-11-26, functions of an SSH right (`--allow`, migration `0008_ssh_functions`, reversible), carried by the grant, `ACC-E010` (milestone M2, PR 4a)
- **Revision**: 2026-12-23, maximum size per file of a right (`--max-file-mib`, migration `0032_max_file_size`, reversible)

## Context

The native SSH path is described in ADR-0010 and its messages in ADR-0008. Until now, only the test core (`ostena_tunnel::testing`) answered it. The real core must now:
- hold an inventory: groups of gateways, users, resources, accounts, rights;
- decide on an access and sign the v2 grant (ADR-0004);
- certify the SSH host key of the agents;
- push to the agents the scope policy, the grant key set and the SSH trust;
- spread the revocation of a login session.

The purpose of milestone M1 is a **minimal** inventory, administered on the command line. The multi-source identities, the API and the portal will come next. The user's sign-in (`ostena login`, issue of the user certificate) belongs to PR 7.

## Decision

### Schema (migration `0003_access_inventory`)

| Table | Content | Bounds |
|---|---|---|
| `gateway_group` | name, SSH host names, scope policy and its version | name `[a-z0-9][a-z0-9._-]{0,62}`; 16 host names at most; policy of 1 MiB at most |
| `app_user` | sign-in name, display name, state | name `[a-z0-9][a-z0-9._-]{0,63}`; `active` or `disabled` |
| `login_session` | user, SHA-256 of the certificate, start, end, revocation | 8 h at most; unique certificate |
| `resource` | name, host, port, pinned SSH host key, group | name `[a-z0-9][a-z0-9.-]{0,62}`; P-256 key of 65 bytes |
| `target_account` | resource, name of the account | 1 to 256 bytes; unique per resource |
| `access_right` | user, account, protocol, start, **mandatory end**, maximum session duration, revocation | 366 days at most; session of 60 s to 12 h |
| `grant_key`, `grant_key_set` | signing keys of the grants (kid, public key, activation, withdrawal); version of the set | |
| `access_grant` | grants issued, by jti: login session, right, agent, group, resource, account, duration, issue, expiry, consumption | jti of 16 bytes |
| `access_session` | sessions opened and their end | |
| `agent_ssh` | SSH host key of each agent, its certificate, the version of trust pushed | |

- **A single sequence `push_version`** gives the versions of the key set, of the policies and of the SSH trust. A pushed version therefore never goes back, even after a deletion or a partial restoration.
- The constraints are also in the database (`CHECK`): an error of code does not create a right without an end.

### Administration (`ostena core …`)

| Command | Effect |
|---|---|
| `group add <name> [--id <uuid>] [--host-name <name>]…` | creates a group; `--id` takes the UUID given to `agent token --group` |
| `group host-names <name> [--host-name <name>]…` | replaces the SSH host names of the group |
| `group policy <name> <file.toml>` | scope policy: the fields of an entry `[[scope.policies]]` of the agent, compiled as in production before being saved; displays its version |
| `group list` | groups, host names, policy version |
| `user add <name> --display-name <text>` | creates a user |
| `user list` | users and state |
| `user disable <name>` | disables the user and revokes their login sessions |
| `resource add <name> --host <host> [--port 22] --group <group> --host-key <ssh_host_ecdsa_key.pub>` | adds a resource; the host key is read in the public file of the target; `--rdp-port`, `--rdp-name`, `--rdp-certificate-sha256` and `--rdp-mode` add the RDP settings (ADR-0019, section 12), `--host-key` then no longer being required |
| `resource list` | resources, address, group, pinned key, accounts |
| `account add --resource <resource> <account>` | adds an account |
| `right grant --user --resource --account --days <1–366> [--max-session-mins 60] [--allow <function>]…` | grants an SSH right; `--days` is mandatory; `--allow` adds a function (`transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding`), none by default |
| `right list`, `right revoke <uuid>` | list, revocation |
| `login revoke <uuid> --reason <text>` | revokes a login session |
| `access check --user --resource --account` | **dry run** of the decision, without a login session; nothing is written, not even in the audit chain; exit code 1 in case of a refusal |

As for the agents (ADR-0011), a command acts on the database while the core runs; it notifies it on the channel `ostena_registry` (`login_revoked:<id>`, `group:<id>`) and the core applies the change at once. An invalid administration request is refused by `CORE-E012`.

**Audit classes** (ADR-0012):
- **granting**: `gateway_group.updated`, `user.created`, `resource.created`, `target_account.created`, `right.granted`; without a record, the change is refused (`CORE-E010`);
- **protective**: `user.disabled`, `right.revoked`, `login_session.revoked`; the change is committed even if the recording fails. The revocation and the disabling are idempotent: only the first one is audited. A repeated disabling revokes only the login sessions that are still valid, if any remain (each audited by `login_session.revoked`, without a second `user.disabled`).

### Decision of an SSH access

At `ssh_grant_request`, in **a single transaction**:
1. `[core.ssh]` absent: `ACC-E007`;
2. the login session is read and locked (`FOR SHARE`, after the user, see the order of the locks): unknown, expired, revoked, or of another subject or of another certificate (`ACC-E001` to `ACC-E004`);
3. the user must be active (`ACC-E005`);
4. the resource must exist, belong to the group of the agent and have a pinned host key (`INV-E001`, `INV-E002`, `INV-E004`); the account must exist (`INV-E003`);
5. a valid, non-revoked SSH right is searched for the user and the account (`ACC-E006`);
6. the v2 grant is signed: subject, resource, audience (the group), SSH protocol, duration, **binding to the login session and to the account** (ADR-0004), TTL of 60 s. It is recorded by its jti with its granting audit record `access.ssh_granted`, then sent back in `ssh_grant`.

The lock `FOR SHARE` bears on the user, the login session, the resource, the account and the right. A concurrent revocation therefore waits for the grant to be recorded, then finds it, and the agent that received it is told.

**Order of the locks**: any transaction that locks several of these rows takes them in this canonical order: `access_grant`, `app_user`, `user_credential`, `login_session`, `resource`, `target_account`, `access_right`, then, last, the advisory lock of the audit chain (`pg_advisory_xact_lock`), taken by the granting or protective write just before the commit. The grant request therefore locks the user before their login session (the refusal codes remain evaluated in the order above), the session opening the grant, then the user, then the login session, and `user disable` the user before their login sessions. The sign-in (`ostena login`, ADR-0010) locks the user (`FOR SHARE`), then their row `user_credential` (`FOR UPDATE`), before creating the login session; the administration commands of the factors (`set-password`, `totp-enroll`, `unlock`…) lock only `user_credential`. No transaction takes the audit lock before a row: the one that holds it therefore never waits for a transaction that waits for it. Without this order, a disabling and a simultaneous grant request could wait for each other, and PostgreSQL cancelled one of them (`40P01`).

**Maximum duration of the session**: the minimum of the duration of the right, of the time left until the end of the right and of the time left until the end of the login session. It is **computed again at `session_request`**: the minimum of the duration of the grant, of the duration of the right retained and of the time left until its end, and of the time left of the login session. A right shortened or a login session cut short between the grant and the session therefore bounds it.

At `session_request`, the grant is verified again. Its jti is locked (`FOR UPDATE`) and **consumed only once for the whole group** (`GRT-E010` at the replay, `GRT-E011` for another audience, `ACC-E008` for a grant unknown to the core). Everything it depends on is read again. A valid right of the user on the account is searched again: it is not necessarily that of the grant, because a longer right may have been granted in the meantime, or that of the grant revoked while another remains valid; without any valid right, `ACC-E006`. The session is recorded (`access.session_opened`, granting, which names the right retained), and `session_params` carries the account and the pinned host key of the target. `session_closed` records the end (`access.session_closed`, best effort).

**What comes out of a refusal**: the agent receives the precise code and its generic label in `session_refused`. The complete reason goes in the audit chain (`access.ssh_refused`, `access.session_refused`, best effort). The SSH client receives nothing more than a refusal.

**Limits per agent**: each agent has a token bucket in the memory of the core, per type of request:
- `ssh_grant_request`: 50 at once, then 10 per second. Beyond, the request is refused by `ACC-E009` without touching the database;
- `ssh_host_key`: 4 at once, then one per minute. Beyond, the key is ignored and the agent keeps its certificate.

The refusals are not audited one by one, which would flood the chain: an aggregated log line (`access.rate_limited`, with the number of refusals) is written at most once per minute and per agent. The memory is bounded to 65,536 agents followed; beyond, the inactive agents are forgotten, then a new agent is refused. The buckets are specific to each core and start full again at its restart.

**Dry run** (`access check`): same checks, from the database, without a signature or a write. It stays outside the audit chain: it changes no right.

### Functions of a right (milestone M2, PR 4a)

A right carries the list of its **functions** beyond the terminal and the commands (`access_right.functions`, migration `0008_ssh_functions`, reversible, constraint on the four known names): `transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding` (ADR-0010). None by default. `right.granted` records them (`functions`), `right list` and `access check` display them.

- **At the grant request**, the core retains the right as before (the longest, then the longest session) and signs its functions in the rights of the grant (ADR-0004). The functions of several valid rights on the same account do not add up: granting a function is granting a right that carries it, or revoking and granting again. The register of the grants keeps these bits (`access_grant.rights`), and `access.ssh_granted` records them (`functions`, `rights`).
- **At the opening of the session**, the right retained again must **keep all the functions of the grant**: a right revoked or replaced by a poorer right since the issue gives `ACC-E010`. A richer right does not extend them: the agent applies only what the grant signs. `access.session_opened` records the functions.
- Each transfer, each forwarding relayed and each request refused by the agent are noted in the transcript and recorded by the core (`access.ssh_transfer`, `access.ssh_forward`, `access.ssh_request_refused`, best effort, 32 at most per transcript; the following ones stay in the sealed transcript). The operations on the files stay in the transcript.

### Codes

| Code | Refusal |
|---|---|
| `ACC-E001` | unknown login session |
| `ACC-E002` | expired login session |
| `ACC-E003` | revoked login session |
| `ACC-E004` | subject or certificate different from that of the login session |
| `ACC-E005` | unknown or disabled user |
| `ACC-E006` | no valid right |
| `ACC-E007` | SSH access not configured on the core (`[core.ssh]`) |
| `ACC-E008` | grant unknown to the core |
| `ACC-E009` | too many requests from the agent (limit per agent) |
| `ACC-E010` | no valid right keeps the functions signed in the grant |
| `ACC-E011` | `.rdp` files not configured on the core (`[core.rdp_files]`, ADR-0028) |
| `ACC-E012` | a supervisor must follow these sessions: they open from the portal only (ADR-0045, section 7) |
| `ACC-E013` | a supervisor has been required since the issue of this grant, which does not say so |
| `ACC-E014` | the target can still hold the Windows session of another person on this account (ADR-0026, section 8) |
| `ACC-E015` | machine joined to Entra ID: the person signs in to it in the portal only (ADR-0049, section 3) |
| `INV-E001` | unknown resource |
| `INV-E002` | resource of another group of gateways |
| `INV-E003` | account unknown on the resource |
| `INV-E004` | host key of the target not pinned |
| `INV-E005` | no SSH host name for the group: no host certificate |
| `INV-E006` | resource without RDP settings (ADR-0019) |
| `INV-E009` | resource without VNC settings (ADR-0029) |
| `INV-E010` | withdrawn (web application whose secret is in the vault, PR 9a only; ADR-0038); never reused |
| `INV-E011` | password in Windows LAPS, for a protocol or settings that it does not serve (ADR-0049) |
| `CORE-E012` | invalid administration request |
| `CFG-V016` | two keys of the core have the same source (ADR-0003) |

`CORE-E013` and the following ones are reserved for PR 7.

### Keys and authorities

- `core.grant_signing_key`: the P-256 key that signs the grants. It is **activated at start** (`grant.key_activated`, granting) if it is new. The key that it replaces receives a withdrawal date: now, plus the maximum lifetime of a grant (300 s), plus the clock tolerance (5 s). The pushed set contains the active key and the keys whose withdrawal is later than its activation, 16 at most.
- `core.grant_hybrid_key`, optional: the key in double signature of the v3 grants ([ADR-0004](0004-format-des-grants.md), revision of 2026-12-24). Same rules of activation and withdrawal, 4 keys pushed at most; removed from the configuration, it is withdrawn (`grant.key_withdrawn`) and the core comes back to P-256 alone.
- `[core.ssh] user_ca_key`: the authority of the user certificates. The core exposes its issue (`SshAuthorities::issue_user`): principal the user, key identifier the login session, 8 h at most. No command issues it: this is the role of the sign-in service (PR 7).
- `[core.ssh] host_ca_key`: the authority of the host certificates of the agents.
- `[core.ssh] host_certificate_days`: validity of a host certificate, from 1 to 90 days (30 by default).
- **All the keys of the core differ** (TLS of the server, issuing CA, audit, grants, SSH authorities): same source refused at the validation (`CFG-V016`), same public key refused at the loading, whatever the file.

### Pushes at the connection of an agent

In order:
1. the grant key set;
2. the policy of its group, if it exists;
3. its SSH trust, if `[core.ssh]` is configured;
4. `login_revoked` for each login session **revoked and not yet expired** for which it received a grant or opened a session (any agent of the group can consume a grant). An agent cut off during a revocation therefore learns of it at its return, including after a restart of the core.

**SSH trust**: authorities of users and of hosts, and the host certificate of the agent if it has one. Its version changes **only if its content changes** (SHA-256 fingerprint of the authorities and of the certificate). A same push repeated keeps its version, which the agent accepts (ADR-0008).

**Host certificate**: at `ssh_host_key`, the core verifies the proof of possession (otherwise `TUN-E022`, audited on a best effort basis, and the tunnel is closed), then certifies the key (`ssh.host_certified`, granting). The principals are the SSH host names of the group, the key identifier the UUID of the agent, the serial number drawn at random. It then pushes the trust again. A refusal is audited on a best effort basis (`ssh.host_key_refused`). The certificate is renewed after two thirds of its life: check every hour for the connected agents.

**Change of group** (`group policy`, `group host-names`): the policy is pushed again to the connected agents of the group, and their host certificates are renewed with the new names.

A host certificate is **usable** only if it is valid, for the recorded key, signed by the current host authority, and if its principals are exactly the current SSH host names of the group, in any order. Otherwise it is not pushed in the SSH trust, and it is replaced at the next certification. A group without a host name therefore has no certificate pushed.

**Revocation of a login session** (`login revoke`, `user disable`): the core sends `login_revoked` at once to the connected agents that received a grant for it or opened a session with one of its grants (`login_session.revocation_applied`, best effort).

**Lost notifications**: a notification emitted while the listening connection of the core is cut is lost. As soon as it listens again, the core **replays from the database** what these notifications would have applied:
- the copy of the register is loaded again (revoked agents) and the enrolment listener woken up (tokens);
- the policy of each group of a connected agent is pushed again, and the host certificates are renewed if the host names have changed;
- the login sessions revoked and not expired are repeated to each connected agent concerned.

Each part is idempotent for the agent. The replay starts again every 5 s as long as a part fails. It is also triggered when the core cannot apply a notification received: agents to tell of a revocation unreadable, policy or host key of a group unreadable, revocations unreadable at the connection of an agent.

### Maximum size per file (2026-12-23)

An SSH right and an authorisation rule can carry `max_file_mib` (1 to 65,535 MiB; absent: no limit, earlier behaviour). The right must then grant a transfer. The core signs it in the grant and writes it in `right.granted`, `access_rule.created`, `access.ssh_granted`, `access.web_granted` and `access.session_opened` (field `max_file_mib`).

At the opening of the session, a limit lowered since the issue of the grant refuses it (`ACC-E010`), like a function removed. A session opened under a limit higher than that of the current right is cut, as for a lost function (`POL-E002`, ADR-0031).

Migration 32 is reversible. An earlier core does not know the limit: the way back therefore **revokes** the rights and the rules that carry one, instead of letting them become unlimited.

### Audit events

New actor type **4, user** (ADR-0012), for the decisions taken at the request of a user:
- `access.ssh_granted`, `access.ssh_refused` and `access.session_opened` have as actor the UUID of the user. It is the principal of a certificate of the user authority that the agent has verified, or the subject of a grant verified by the core. The agent that relays the request appears in the field `agent_id`. A search "what did this user do?" therefore bears on the actor, as for the administrators;
- `access.session_refused` and `access.session_closed` remain in the name of the agent. In the first, the user is not established (grant unreadable or invalid); in the second, it is the agent that reports the end;
- PR 7 also uses it for `ostena login`.

New events: `grant.key_activated`, `grant.key_withdrawn` (milestone M5), `access.ssh_granted`, `access.ssh_refused`, `access.session_opened`, `access.session_refused`, `access.session_closed`, `ssh.host_certified`, `ssh.host_key_refused`, `login_session.revoked`, `login_session.revocation_applied`, `user.created`, `user.disabled`, `resource.created`, `target_account.created`, `right.granted`, `right.revoked`, `gateway_group.updated`.

### Dependencies

`ostena-core` depends on `ostena-ssh` **without its default features**: the certificates and the OpenSSH key lines, without the SSH library. `cargo tree -p ostena-core -e normal` does not show `russh`. Added are `ostena-grant`, `ostena-scope`, `base64` and `serde_json`, already in the tree.

## Consequences

- The native SSH path works with the real core: an end-to-end test (`crates/ostena-core/tests/ssh_e2e.rs`) runs the core with a link and an agent gateway. It covers the pushes, the host certificate, the grant and the session, a refusal code, then the revocation, the core connected, then stopped and after its restart. The demonstration test of the CLI administers a group, its policy (applied at once by the connected agent), a user, a resource, an account and a right.
- A right without an end does not exist: 366 days at most, to be renewed.
- **Known limits**:
  - **A revoked right does not cut the open sessions**: it only prevents any new grant. To cut, one must revoke the login session or disable the user.
  - **The grant key set of the core is loaded only at start**: a change of `grant_signing_key` requires a restart. The still valid grants of the old key remain accepted, by the agents and by the core, until its withdrawal date.
  - **The line `@cert-authority` carries `*`**: the client accepts this authority for any host name. The names of the group remain checked by the principals of the certificate. PR 7 builds the line that it distributes from `host_ca_public()`.
  - **No command issues a user certificate**: the complete path waits for the sign-in service (PR 7). The tests create the login session through the library.
  - The groups, resources, accounts and users cannot be deleted yet; a user is disabled.
