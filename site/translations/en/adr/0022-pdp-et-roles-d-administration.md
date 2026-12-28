<!-- source: 4ba1d6e0550d -->
# ADR-0022: PDP compiled in memory and separate administration roles

- **Status**: Accepted.
  - PR 10a: crate `ostena-policy` (model, compilation, decision, installation, roles), bench.
  - PR 10b: the core decides on the SSH accesses through the PDP, loaded from the rights, with the reload, the invalidation and the audit events. Added to it are the option of cumulation of the roles (`CFG-P023`) and the checks of separation, at start and at the assignment of a role.
  - PR 10c: migration 11 (groups of accounts, rules on groups, prohibitions, roles `policy` and `audit`, version row of the policy), administration commands, `admin.role_cumulation_used` and the field `restricted_by`.
  - PR 16a (ADR-0020): catalogue of the user for the portal.
  - 2026-12-23: functions of the desktops (migration `0033_desktop_functions`), see "Functions of the desktops".
  - 2026-12-23: decisions on a past instant, by the same PDP (ADR-0040): `decisions_of_user`, `decisions_on_account`. On `access_right`, the service no longer modifies anything but the revocation (migration 35).
  - 2026-12-24: a rule suspended for a person no longer holds for them (ADR-0040, section 10, migration 39). The role `policy` reviews the rights, the role `admin` opens the campaigns and restores.
  - 2026-12-26: the cumulation of roles is advised against and no longer forbidden; a named, audited approval allows it account by account (`user_role.accepted`, migration 59, [ADR-0052](0052-administration-des-personnes-et-des-droits.md)).
  - 2026-12-27: the use of a cumulation is no longer written at each read, but once per login session and per role; each modification remains written.
  - 2026-12-27: a role is also given in part, on a single group and until a date (migration 64, [ADR-0057](0057-droits-d-administration-en-detail.md)). Each route asks for a permission, and no longer for a role.
- **Date**: 2026-11-26

## Context

At milestone M1, the core decides on an SSH access through an SQL query in the transaction of the grant (ADR-0014): a right `access_right` ties **a user to an account** of a resource, for a protocol, with a mandatory end. PR 4a adds to it the **functions** of a right (transfers, port, agent and X11 forwarding), signed in the rights of the grant (ADR-0004). PR 9c adds the **groups of users** fed by the identity sources (`user_group`, `user_group_member`, migration `0009`, ADR-0021).

The model "one right per user and per account" does not hold at the scale aimed at: a fleet of tens of thousands of resources administered by teams. Authorisations of the type **group of users × group of accounts × protocols × functions** are needed, and **prohibitions** that take precedence, to remove an access or a function without rewriting the authorisations.

Constraints:

- **latency**: the decision is on the path of the establishment of a session (< 5 s in all) and of each request of the portal that lists the authorised targets; criterion of the M2 plan: **p99 < 1 ms for 10,000 authorisations and 50,000 resources**;
- **footprint**: the policy fits in the memory of the core, without an additional database or an external engine; no new dependency;
- **security by default**: refusal by default, the prohibition wins, an error or an unreadable policy refuses;
- **testable alone**: like the protocol crates, without a database or an API, with property tests;
- **separation of powers**: the one who can widen an access must not be the one who reads the trace of this access (usual requirement of a CSPN evaluation). Today, the only administration role is `admin` (ADR-0020).

## Decision

### The crate `ostena-policy`

A **pure** decision point (PDP): no database, no API, no input or output. A single dependency: `thiserror`, already in the binary. The core reads the policy in PostgreSQL, gives it to the crate in the form of a `Snapshot`, and installs the compiled result.

Alternatives rejected:

- **SQL query at each decision** (the existing way): with groups on both sides, the query joins four tables and its latency depends on the load of the database; the portal, which evaluates each target of the catalogue, would multiply the queries;
- **generic policy engine** (embedded rule language, or external service): heavy dependencies, and the expressiveness is not wanted: a closed model can be verified, explained to an evaluator and tested exhaustively.

### Model

A `Snapshot` carries a **version** and three lists:

| Element | Content |
|---|---|
| members of the groups of users | `(group, user)`, **flat**: the sources resolve the nested groups (ADR-0021) |
| members of the groups of accounts | `(group of accounts, account)` |
| rules | identifier, subject, target, protocols, effect, validity window |

- **Subject**: a user or a group of users. **Target**: an account or a group of accounts. A right `access_right` of ADR-0014 is therefore a rule "user × account": it loads **without a migration**.
- **Protocols**: a non-empty set among SSH, RDP, VNC, web (values of the grant).
- **Effect**:
  - `Allow { functions, max_session_secs }`: authorises, with these functions, sessions of 60 s to 12 h;
  - `Deny`: refuses the access, whatever the authorisations;
  - `DenyFunctions(f)`: removes these functions, the access remaining decided by the authorisations.
- **Window** `[valid_from, valid_until)`, in Unix seconds. An authorisation **always ends**, 366 days at most, like a right. A prohibition can last indefinitely (`u64::MAX`): making it last widens nothing.
- A group named by a rule and absent from the members is empty.

**Functions.** The bit of a function is that of the rights of the grant (ADR-0004): clipboard to the target (0) and from the target (1), upload (2) and download of files (3), redirection of drives (4), of a printer (5), audio (6), SSH port forwarding (7), SSH agent forwarding (8), X11 (9). Names: those of PR 4a (`port-forwarding`, `agent-forwarding`, `x11-forwarding`), `upload`, `download`, `clipboard-to-target`, `clipboard-from-target`, `drive-redirection`, `printer-redirection`, `audio-redirection`; `transfer` and `clipboard` name both directions.

Each protocol grants only the functions that have a meaning for it, whatever the rule says:

| Protocol | Possible functions |
|---|---|
| SSH | transfers (both directions together), port, agent and X11 forwarding |
| RDP | clipboard, transfers, drives, printer, audio |
| VNC | clipboard |
| web | clipboard (isolated browser only, ADR-0013), transfers, writing |

In SSH, a transfer in **a single direction** is never granted: the agent cannot separate the directions of `sftp`, `scp` and `rsync` (ADR-0004, bits 2 and 3 together); granting both would widen the rule, so both are removed.

### Functions of the desktops

*Addition of 2026-12-23.* Until then, a rule could name only the SSH and web functions: no RDP or VNC grant carried a function, and the clipboard like the drives remained closed, whatever the operations team wanted. Migration `0033_desktop_functions` (reversible) adds `clipboard-to-target`, `clipboard-from-target` and `drive-redirection` to the rights and to the rules; `clipboard` is admitted at the entry and records both directions. No existing rule gains a function.

The grant carries only what its door can serve:

| Door | Functions of the grant |
|---|---|
| RDP in the portal | clipboard |
| native RDP (one-time password, `.rdp` file, RD Gateway) | clipboard; drives of the user's machine with `transfer`, `upload` or `download` |
| VNC, portal and native | clipboard |

In RDP, a file goes only through a drive, and a drive serves only files: one without the other gives neither. The printer and the audio are not served and cannot be granted. An **access request** can name the functions of its protocol ([ADR-0039](0039-approbations-multiples-et-tickets.md), section 8).

### Decision process

For a request (user, account, protocol, functions wanted, instant):

1. no policy installed, or policy invalidated: **refusal `POL-E003`**;
2. **only** the rules of the account and those of its groups of accounts are read, and those are kept that carry the protocol, are valid at the instant and whose subject is the user or one of their groups;
3. a **prohibition** applies: **refusal `POL-E002`**, which names the smallest prohibiting rule;
4. no authorisation: **refusal by default `POL-E001`**;
5. otherwise, **a single authorisation is retained**, in this order: the one that carries all the functions wanted (for the protocol), then files as large as wanted (if it is a matter of deciding again on a session), then the one that ends the latest, then the longest session, then the **smallest** maximum size per file, then the smallest identifier (amendment of 2026-12-23). The functions of several authorisations **do not add up**, as for the rights (ADR-0014, revision of PR 4a): the authorisation retained is the one that the audit names and that the session opening checks again;
6. the functions of the prohibitions of functions that apply are removed; the decision indicates the functions wanted but not granted (`missing`) and, if functions were removed, the smallest prohibition of functions in question (`restricted_by`);
7. the maximum session duration is that of the authorisation, bounded by the time left until its end;
8. the maximum size per file is that of the authorisation retained, never that of another one (tested by property); it is returned only if a transfer is granted.

The result does not depend on the order of the lists of the `Snapshot` (tested), and the decision **does not allocate** (tested with `dhat`).

### Compilation

`CompiledPolicy::compile` checks **the whole** policy before indexing anything of it: duplicate rule, without a protocol, empty window, authorisation of more than 366 days or of a session outside [60 s, 12 h], empty prohibition of functions, list of more than 2²⁴ elements. A single error refuses the entire policy (`POL-E004`), and the policy in place stays.

Each identifier (UUID, 128 bits) receives a dense index; the relations (groups of a user, groups of an account, rules of an account, rules of a group of accounts) are sorted arrays, one array of offsets and one of data per relation, without an allocation per element. A decision costs two lookups in a hash table, then, per candidate rule, a binary search in the groups of the user. The memory is **linear** in the size of the policy: a rule on a group of 50,000 accounts costs only one entry, the memberships are never multiplied by the rules.

### Installation and invalidation

A `Pdp` holds the policy in place behind a read-write lock. A decision takes the read lock for the time of cloning an `Arc`, then decides outside the lock: an installation never waits for a decision.

- **Installation** (`install`): replaces the policy **as a whole**. The version never goes back: a version older than the highest one already installed is refused (`POL-E005`), so that a slow reload that ends after a more recent one does not bring back an old policy. The same version is accepted again (reload after an invalidation).
- **Invalidation** (`invalidate`): removes the policy; everything is refused (`POL-E003`) until the next installation. **Failure closed.**

### Integration into the core

**PR 10b (without a migration).** The rules are for the moment the rights of ADR-0014:

- **Loading.** The core reads in one query the rights that are neither revoked nor expired (`access_right`); each becomes a rule "user × account" that authorises its functions (PR 4a) for its protocol, over its window. The core compiles the policy outside the lock, then installs it. It loads it **before accepting the first agent**: a failure stops the start.
- **Version.** Each reload receives a number, specific to the process and increasing. The reloads are **serialised and merged**: a request that arrives during a read of the database starts a single read after it, never in parallel. A slow read therefore cannot install older rules.
- **Reload.** `right grant` and `right revoke` notify `policy` on the channel `ostena_registry` (ADR-0014), in the transaction of the change; the core reads everything again. **During the reload, the previous policy stays in place**: refusing everything at each reload would cut the service at each change. The replay of the lost notifications reloads too.
- **Failure.** If the reload fails (database unreachable, invalid policy), the policy is **invalidated** and everything is refused (`POL-E003`), until the next successful reload; the replay tries again every 5 s (ADR-0014). Each installation is recorded (`policy.installed`), and each failure too (`policy.invalidated`).
- **Decision of an SSH access.** At the grant request and at the session opening (with, as functions wanted, those signed in the grant), the decision of the PDP replaces the search for the right in SQL. The transaction keeps its locks (ADR-0014) and **confirms** the decision in the database:
  - authorisation: the right retained is read again with `FOR SHARE` (not revoked, valid, same user, account and protocol, with all the functions granted). A concurrent revocation therefore waits for the grant and finds it, as before;
  - right not found or revoked, or refusal by default whereas a valid right exists in the database: the policy is **late**. The core reloads it once and decides again. If it is still late after this reload, it refuses (`POL-E003`);
  - refusal by default confirmed: `ACC-E006`, as before, with `POL-E001` in the reason.

  An authorisation is therefore never wider than the rights that the transaction sees. A right **added** whereas another valid right on the same account is already known serves only after the reload that follows its notification, of the order of a millisecond.
- **Dry run** (`access check`): the command, outside the core, loads the policy from the database and decides in the same way.

**PR 10c (migration 11).**

- **Tables.** `account_group` and `account_group_member` (groups of accounts, created by the administration commands, never modified nor deleted; a member is added and removed). `access_rule`: a subject (a user, or a group of users `user_group` of PR 9c), a target (an account, or a group of accounts), protocols, an effect (`allow`, `deny`, `deny_functions`), functions and a window. A rule that authorises ends within 366 days, like a right, or carries the reserved instant "without an end"; it can require an approval each time (`on_request`, [ADR-0052](0052-administration-des-personnes-et-des-droits.md)); a prohibition can have no end. A rule is revoked, not deleted.
- **Roles.** `user_role` admits `policy` and `audit`.
- **Grant.** `access_grant` names the right (`right_id`) **or** the rule (`rule_id`) under which it is issued, exactly one of the two.
- **Version row** (`policy_version`). A trigger on `access_right`, `access_rule`, `account_group_member` and `user_group_member` increases it in the transaction of each change, and notifies `policy`. The loading reads the version, the rules and the groups in a same transaction in repeatable read: **the version of the PDP is that of the database**. The transaction of a grant reads the row again with `FOR SHARE` and compares it with the version that decided:
  - equal: the decision holds as it is, no right is read again;
  - different (or no policy): the policy is late. The core reloads it once and decides again; still late, it refuses (`POL-E003`).

  A change must take an exclusive lock on this row: it therefore waits for the grants in progress, which wait for it in turn. This replaces the detection of the lateness of PR 10b, which held only for the rights: a right added, a rule, a member of a group serve from the next grant on, without waiting for the notification.
- **Commands.** `ostena core rule create|list|revoke`, `ostena core account-group create|add|remove|list`. `ostena core user role-grant` admits `policy` and `audit`.
- **Way back** (migration 10): the rules, the groups of accounts and the version row disappear, the roles `policy` and `audit` are removed. If a grant issued under a rule exists, the migration fails without changing anything: its right would be mandatory in schema 10.

### Codes

| Code | Meaning |
|---|---|
| `POL-E001` | no valid authorisation: refusal by default |
| `POL-E002` | a valid prohibition applies |
| `POL-E003` | no policy installed, or policy invalidated |
| `POL-E004` | invalid policy: not compiled, the previous one stays |
| `POL-E005` | version older than the one in place: not installed |
| `POL-E006` | a same account would cumulate the audit and a role that widens the accesses |

As for ADR-0014, the refused user receives only the generic label; the code and the rule go in the audit chain.

### Audit events

**PR 10b.** The decisions are recorded by the existing access events, with new fields:

- `access.ssh_granted`, `access.web_granted` (portal, ADR-0020) and `access.session_opened` carry `pdp_version` (the version that decided) and `rule_id` (the rule retained, today the right, also named by `right_id`);
- `access.ssh_refused` and `access.web_refused` carry `pdp_version` when the PDP decided, and the code (`ACC-E006` with `POL-E001` in the reason, `POL-E002`, `POL-E003`);
- RDP will do the same when it arrives.

| Event | Class (ADR-0012) | Content |
|---|---|---|
| `policy.installed` | best effort | `pdp_version`, `previous_version`, `rules`, `compile_micros` |
| `policy.invalidated` | best effort | `code`, `reason` |

**PR 10c.** `access_rule.created` (granting; a prohibition is protective), `access_rule.revoked` (protective), `account_group.created` and `account_group.member_added` (granting), `account_group.member_removed` (protective), `admin.role_cumulation_used` (best effort), and the field `restricted_by`.

A decision of the portal that only lists the catalogue is not audited one by one (it opens nothing); the opening that follows is.

**Catalogue (PR 16a, ADR-0020).** `CompiledPolicy::catalog(user, now)` gives the pairs account × protocol that the user can open: the candidates are the accounts named by the valid authorisation rules of the user and of their groups (directly or through a group of accounts), then each pair is decided by `decide`, without a function requested. Three relations are added to the compiled policy (rules per user, rules per group of users, accounts per group of accounts), and the accounts become an array sorted by identifier (the index is the position, found by binary search) instead of a hash table. Bench (10,000 rules, 100,000 accounts): compiled policy 4.4 MiB instead of 6.5, decision 0.87 µs at p99, catalogue of 35,000 entries in 9.8 ms at p50. A property test compares the catalogue with all the possible decisions.

### Separate administration roles

Three roles (PR 10c extends the constraint of `user_role`; today only `admin` exists in the database):

| Role | Powers |
|---|---|
| `admin` | users, groups and inventory |
| `policy` | authorisation rules and rights |
| `audit` | reading of the audit chain, of the sessions and of their transcripts, export of the data of a person (`ostena audit user-export`, M3 plan, R6), accesses of a past instant (`ostena audit access-at`, ADR-0040); nothing else |
| `supervisor` | live sessions of all the users, message to the user, watch of which they are told, cut ([ADR-0045](0045-supervision-des-sessions-en-direct.md), amendment of 2026-12-24); nothing else |

**`audit` is incompatible with `admin` and with `policy`.** The request aims at the cumulation "policy and audit"; it is extended to `admin`, because adding a user to a group, or an account to a group of accounts, **grants** an access as surely as a rule: without this, the separation is bypassed by changing role. `admin` and `policy` can still be cumulated: they both widen the accesses, separating them does not protect the audit. `supervisor` follows the same rule as `audit`: incompatible with `admin` and `policy`, compatible with `audit` (ADR-0045).

- At the assignment of a role, the cumulation is refused (`POL-E006`, in the same way as `CORE-E012`), except with an explicit approval for this account (ADR-0052).
- At start, the roles already given are checked: a cumulation that nobody accepted **stops the core in production** (`POL-E006`), and is only warned about in development.
- **Explicit option** (decision of the maintainer of 2026-11-27), for the small teams that cannot separate: `[core.admin] allow_role_cumulation = true`, with `role_cumulation_justification`, **mandatory in production** (20 characters at least, leading and trailing spaces not counted; otherwise the configuration is refused in production by `CFG-P023`, and the option is logged as a weakening in development). Without the option, the cumulation is refused in production. With it:
  - it is logged **at each start**, with its justification: `CFG-P023` as a warning and in the audit (`config.waiver`), like the other tolerated weakenings (ADR-0003). Each account that cumulates is also logged at start (`admin.role_cumulation`);
  - it is logged **at each use**: each assignment of a cumulated role (`user.role_granted`) and each modification made by an account that cumulates (`admin.role_cumulation_used`, best effort; PR 10c, with the roles). A read is written only the first time, per login session and per role: the pages of the portal read again by themselves, and one line per round would bury the others.

  Justification: the general rule refuses in production any option that weakens; here, forbidding it without recourse would push these teams to share an account, which destroys the accountability, worse than the cumulation. The waiver is justified and visible in the audit.

The rule of incompatibility is in the crate (`roles`), tested alone. PR 10b adds to it:

- the option `[core.admin]` and its code `CFG-P023`;
- the check at start (`ostena core run`), which stops the core in production on `POL-E006`;
- the refusal at the assignment of a role (`ostena core user role-grant`, `POL-E006`).

With PR 10c, the roles `policy` and `audit` exist in the database, and these checks apply. For an account that cumulates, each modification made under a role, and the first read under each role of a login session, are recorded (`admin.role_cumulation_used`: user, login session, role required, roles held, route, address). The administration commands are made under the account of the database (ADR-0011), not under an account of the product: the cumulation does not apply there.

### Outside the v0 scope

Recurring time windows, nested groups of accounts, conditions (source address, strength of the authentication), approvals and workflows: they are added as filters of a rule without changing the order of decision. The PDP lives only in the core; the agent applies what the grant signs.

## Consequences

- **Measurements** (`cargo bench -p ostena-policy --bench decision`, shared development machine with 4 cores): 10,000 rules (80 % group × group of accounts, 10 % user × account, 5 % prohibitions, 5 % prohibitions of functions), 50,000 resources with two accounts, 5,000 users in 500 groups (10 groups each), 1,000 groups of accounts; 200,000 decisions through the `Pdp` (lock and cloning included): **p50 0.50 µs, p99 0.95 µs**, maximum 55 µs; no allocation. Compilation 36 ms. **Memory held: 6.5 MiB** (peak of 8.0 MiB during the compilation). The criterion (p99 < 1 ms) is held with three orders of magnitude of margin. Bench displayed, not blocking (ADR-0005).
- The rights of ADR-0014 become rules like the others: a single decision logic, tested against a naive reading of the rules (properties).
- A change of policy applies in memory after a complete reload (36 ms of compilation at this size, plus the reading of the database). For much larger policies, an incremental reload will have to be studied; the monotonic version allows it without changing the interface.
- **Known limits**:
  - like a right (ADR-0014), a removed rule **does not cut** the open sessions; it prevents any new grant and any opening with a grant already issued;
  - since PR 10c, a grant never decides with a policy older than the database (version row); in return, each change waits for the grants in progress, and the first grant after a change pays for the reload (of the order of 40 ms at 10,000 rules) if it comes before the notification;
  - an account unknown to the PDP is refused by default: a resource added is accessible only after the reload that follows its addition.
