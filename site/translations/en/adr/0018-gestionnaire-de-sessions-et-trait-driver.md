<!-- source: 27438880eb6b -->
# ADR-0018: Session manager of the agent and `Driver` trait

- **Status**: Accepted. Implemented in milestone M2, PR 1: crate `ostena-session`, native SSH sessions held by the manager, scenario `REG-SEC-06`.
- **Date**: 2026-11-26

## Context

In milestone M1, the SSH server of the agent holds its sessions itself: a semaphore bounds the authenticated sessions, a table of the live sessions serves the revocations, a timer cuts at the maximum duration. RDP (PR 7) then the browser (PR 8) need the same rules. Copying them into each protocol would give quotas per protocol, whereas the bound that protects the agent is that of the agent, and rules that diverge as fixes are made.

Constraints:

- **quotas without overrun**: simultaneous openings must never exceed a bound, including under a burst (`REG-SEC-06`: 1,000 concurrent openings beyond the quota, none too many);
- **no place lost**: the place must be taken before the core is asked, otherwise an authenticated attacker makes it issue grants that will then be refused; and a revocation that arrives during the decision of the core must not be lost;
- **unique identifier**: the session identifier comes from the core, which signs it in the grant; two sessions with the same identifier on an agent would betray a replay or an error, and would blur the audit;
- **latency**: none of this may touch the data path (objective p99 ≤ 3 ms added in SSH);
- **footprint**: no new third-party dependency; the crate can be tested on its own, without a database or an API (like the protocol crates).

## Decision

### The `ostena-session` crate

One **`SessionManager` per agent**, shared by all the protocols. It depends on `ostena-scope` (for `PinnedTarget`), `thiserror` and `tokio` (`watch`, timers), all already in the binary. No database, no API, no input-output.

**One table, one lock.** All the places, reserved or open, live in a single table protected by a `Mutex`, with the counters per user and per target and the set of the open identifiers. Checking the three quotas and taking the place are a single step under this lock: two simultaneous openings cannot both see the last free place. The lock is held only for the time of a few table operations, never during a wait nor during the call of an observer. It concerns only the opening and the end of the sessions, not the relay.

Alternative rejected: independent atomic counters (compare-and-swap per quota). Taking three quotas atomically requires undoing the first two when the third refuses, which exposes intermediate states (a wrongful refusal during the rollback); the gain cannot be measured at the rate of the openings.

**Two steps: reserve, then open.**

1. `reserve(claim)` takes a place for a user (`subject`), their login session and a target (the name of the resource requested), within the quotas of the agent, of the user and of the target. Refusals: `SES-E001`, `SES-E002`, `SES-E003`, or `SES-E005` during the shutdown.
2. The core decides. Meanwhile, the place is visible to the cuts: a revocation marks it.
3. `activate(session_id, duration)` opens it with the identifier given by the core, refused if it is already open on the agent (`SES-E004`, the place is given back). A cut received during the reservation is kept: the session ends as soon as it opens.

A place is given back when the `Reservation` or the `Session` is dropped (`Drop`), whatever the way out.

**Ends of session.** `Session::ended()` waits for the first of these causes and retains it: cut (revocation, shutdown, recording lost), maximum duration (the shorter of that of the core and of the ceiling of the agent), idle timeout. The driver then disconnects and gives the place back through `finish(reason)`. The first cause wins.

**Idleness at no cost on the relay.** The relay marks the activity with an atomic flag (`Activity::touch`, one relaxed write per packet), without reading the clock. The session collects the flag every eighth of the timeout: a session is cut between once and 1.125 times the timeout after the last activity. What counts as activity is the business of the driver: in SSH, the data from the user to the target (keystrokes, upstream flow), not the output of the target; a session left on a `tail -f` is idle.

**Cuts.** `cut_where(selection, reason)` cuts the places, reserved or open, designated by a selection on their protocol, user, login session, target or identifier. `shutdown()` refuses new places and cuts everything; `drained()` waits until none is left.

**Observers.** An `Observer` is told of each opening, refusal and end (reason, duration), outside the lock, on the task that opens or ends the session. It is the attachment point of the audit and of the recording for the protocols to come; SSH keeps its `ssh.*` events and its report to the core (ADR-0010, ADR-0016).

### Deadlines brought forward by the core and warning (ADR-0031)

The deadline of an open session lives in its slot: `SessionManager::shorten` (and `apply_core_deadline` for a `session_deadline` message of the core) **brings it forward**, never puts it back. A deadline carries its reason: `Expired` (maximum duration, right shortened) or `Revoked` (access refused: cut after the warning). `Session::next` returns a warning (`SessionEvent::Warning`, time left and reason) `end_warning` before each deadline, once per deadline (at once if it is closer), then the end; `Session::ended` skips the warnings, for the drivers that cannot show them (RDP).

### The `Driver` trait

Each protocol provides a `Driver`: `connect(&PinnedTarget, Params, timeout) -> Connection`. It receives **only a `PinnedTarget`** to reach: its addresses have passed the scope control (ADR-0005). The control is thus applied to all the drivers by the type, and not by convention. What the driver plays towards the target (account, pinned key or certificate, reference of the secret) is in its own `Params`; its errors keep their codes. The connection obtained (`DriverConnection`) can close itself and say whether the target has closed it. `ostena_ssh::driver::SshDriver` is its first implementation; RDP (PR 7) and the web (PR 8) will follow.

### SSH on the manager

The SSH server reserves the place after the checks of the certificate and of the user name, before asking the core, then opens it with the session identifier of the core. The semaphore of the sessions and the table of the live sessions disappear: revocations, count of the sessions for the status and waiting at the shutdown go through the manager. The refusals keep the codes of the server, with the cause of the manager:

| Case | Code | Event | Cause |
|---|---|---|---|
| quota of the agent, of the user, of the resource | `SSH-E019` | `ssh.connection_limited` | `SES-E001`, `SES-E002`, `SES-E003` |
| shutdown in progress | `SSH-E019` | `ssh.connection_limited` | `SES-E005` |
| session identifier already open | `SSH-E013` | `ssh.access_refused` | `SES-E004` |
| idle timeout reached | — | `ssh.session_idle`, then `ssh.session_closed` (reason `inactive`) | — |

The transcript (ADR-0016) has no "idle" reason: its end frame carries `expired`, a limit of the agent like the maximum duration. Adding it would change the sealed format; it is not necessary for the demonstration.

### Configuration

Three optional keys in `[agent.ssh]`, without a default value, so as to change nothing in the behaviour of milestone M1: `max_sessions_per_user` and `max_sessions_per_target` (1 to 256), `idle_timeout_secs` (60 to 86,400). `max_sessions` remains the bound of the agent (64). Out of bounds: `CFG-V015`. These keys will move to a section common to all the protocols when RDP arrives (PR 7).

**Common section `[agent.sessions]` (PR 7, 2026-11-26).** With RDP, the quotas and the idle timeout leave `[agent.ssh]` (the three keys above had not yet been delivered) for a section common to all the protocols, with safe default values:

| Key | Default | Bounds | Reason for the default |
|---|---|---|---|
| `max_sessions` | 64 (or `agent.ssh.max_sessions` if it is filled in, a key of milestone M1 now obsolete) | 1 to 5,000 (1,024 before 2026-12-25) | unchanged since milestone M1 |
| `max_sessions_per_user` | 8 | 1 to 256 | an administrator opens only a few sessions at a time; a stolen account cannot exhaust the agent on its own |
| `max_sessions_per_target` | 8 | 1 to 256 | Windows Server admits only two administration sessions without RDS licences; 8 lets a team work on a same Linux target |
| `idle_timeout_secs` | 900 (15 min) | 0 or 60 to 86,400 | a session forgotten open is cut; 0 (never) is refused in production (`CFG-P017`) |

Out of bounds: `CFG-V018`. The idle timeout counts what the driver declares as activity of the user (in SSH, their data towards the target; in RDP, their keyboard and mouse inputs): a session left on a `tail -f` or a video is idle. These defaults change the behaviour of milestone M1: a 9th simultaneous access of a same user is refused (`SES-E002`), and an SSH session without a keystroke for 15 minutes is cut (`ssh.session_idle`).

### Codes

| Code | Meaning |
|---|---|
| `SES-E001` | maximum number of sessions of the agent reached |
| `SES-E002` | maximum number of sessions of the user reached |
| `SES-E003` | maximum number of sessions towards the target reached |
| `SES-E004` | session identifier already open on the agent |
| `SES-E005` | shutdown of the agent in progress |

## Consequences

- **A single place** for the quotas, the durations and the cuts; RDP and the browser inherit the same rules and quotas common to the agent.
- **`REG-SEC-06`** (`crates/ostena-session/tests/reg_sec_06.rs`): 1,000 threads launched together beyond the quota of the agent, of a user or of a target obtain exactly the bound, the others the code of the quota; a same identifier opened by 64 threads is opened only once; under a coming and going of sessions, the bound is never exceeded. Property tests compare the manager with a model over arbitrary sequences of operations (reservation, opening, end, cut).
- **Latency and footprint**: the relay adds one relaxed atomic write per upstream packet; the opening and the end of a session take a lock briefly. No new third-party dependency. Measurements of the PR: bench `cargo xtask bench-ssh` and footprint at rest unchanged within the noise (figures in the PR).
- **SSH behaviour unchanged by default**: without the new keys, only the bound of 64 sessions applies, as in milestone M1. A default idle timeout, or default quotas per user, would be safer; this is a decision of the person in charge of the project, to be taken with the common section of the configuration.
- **Revocations per protocol**: `SshServer::revoke_login` cuts only the SSH sessions, as before. When several protocols share the manager, the revocation of a login session will be done at the level of the agent (`cut_where` on the login session, all protocols).
- **The single lock** becomes a point of contention if the agent opens thousands of sessions per second; this is not the profile of a bastion, and the table can be split without changing the interface.
- **Prohibition enforced by tooling**: `deny.toml` reserves `sqlx` to `ostena-core`, so that a dependency on the database from `ostena-session` or a protocol crate is refused by `cargo deny`.
