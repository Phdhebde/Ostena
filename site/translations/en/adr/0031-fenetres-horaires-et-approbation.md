<!-- source: 5ec863087a72 -->
# ADR-0031: Time windows and approval

- **Status**: Proposed
  - PR 4a (milestone M3, work package L11): model and evaluation of the windows in `ostena-policy`, embedded IANA database, migration 17, refusal `POL-E007`, deadline of the session bounded by the window, administration commands.
  - PR 4b: cut by the agent of a live session at the revocation of the right, warning before the end, end-to-end test with an injectable clock (section 6).
  - PR 5 (milestone M3, work package L11): simple approval (section 8). PR 5a: migration 19, codes `APR-E001` to `APR-E012`, `[core.approval]`, REST API of the requests and of the windows. PR 5b: screens of the portal ("My requests", "Approvals", notification) and end-to-end test.
  - Amendment of 2026-12-23 (milestone M4, PR 3): one or two approvals, ticket number, functions of the desktops and of the web applications in a request (section 8, [ADR-0039](0039-approbations-multiples-et-tickets.md)), migration 34.
- **Date**: 2026-12-07
- **Complements**: ADR-0022 (compiled PDP, section "Outside the v0 scope"), ADR-0004 (grants), ADR-0018 (session manager)

## Context

A right of ADR-0014 and a rule of ADR-0022 are valid over an interval `[valid_from, valid_until)`: a contractor authorised for a month is authorised at night and on Sundays. The operators ask to restrict an access to **recurring slots** ("working days from 8:00 to 18:00 in the time of the target"), to **cut** the session at the end of the slot, and, outside a slot or without a right, to go through a **justified request approved by a second account** (demonstration of milestone M3: request outside the window, approval, session opened then cut at the end of the window).

Constraints:

- the PDP remains compiled and without an allocation at the decision; the bench of ADR-0022 (p99 < 1 ms, 10,000 rules, 100,000 accounts) stays green;
- the evaluation is deterministic: two cores, or a core and the dry run `access check`, decide the same, offline, including in the container image of the core (ADR-0027), which has no `tzdata`;
- the clock changes, the slots that span midnight and the leap years have a semantics that is written and tested;
- security by default: a doubt (non-existent time, date outside the domain, unknown time zone) restricts, never widens.

## Decision

### 1. Model

A **window** (`access_schedule`) is a name, an IANA time zone (`Europe/Paris`) and 1 to 64 **slots**. A slot is a set of days of the week and an interval of local times `[start, end)` in minutes after midnight (`0` to `1439` for the start, `1` to `1440` for the end); an end that is not after the start **crosses midnight** and ends the next day; `00:00-24:00` is the whole day. Notation: `mon-fri/08:00-18:00`, `fri/22:00-06:00`, `*/00:00-24:00`.

- **Time zone of the rule or of the target.** A window always carries a time zone. With `target_zone`, the time zone of the resource of the account (`resource.time_zone`), if it is filled in, replaces it; otherwise that of the window applies. The fallback is therefore explicit, never the implicit UTC.
- **A window does not change**: created, never modified nor deleted, like a group of accounts. Changing slots is creating a window and a rule, then revoking the old one: the audit keeps what held at each instant.
- **Only an authorisation rule carries a window** (constraint in the database and refusal `POL-E004` at the compilation). A temporary prohibition is written with its end; a recurring prohibition is not useful to the MVP and would complicate the cut (the beginning of the next prohibition would have to be foreseen).
- The rights of ADR-0014 have no window.

**Validity dates.** They remain the Unix instants of ADR-0022 (`valid_from`, `valid_until`, 366 days at most for an authorisation): an instant has neither a time zone nor a 29 February. The commands compute them from a duration (`--days`); the approval (section 8) from the slot requested.

**Maximum session duration.** That of the rule (60 s to 12 h, ADR-0022), bounded by the end of validity and, from now on, by the end of the open window (section 3).

**Simultaneous sessions.** The quotas of the agent per user and per target (ADR-0018) apply. A ceiling per rule would require the PDP to count the open sessions of all the agents, hence a shared state outside the compiled policy: outside the MVP.

### 2. Semantics

- **The instant of a local time `c`** is the **first instant when the local clock shows `c` or later**.
  - Time that exists only once: the usual instant.
  - **Duplicated time** (change to winter time): its first passage. A slot that ends in the repeated hour closes at the first passage and **does not open again** at the second; a slot that starts there opens at the first passage and lasts one hour more in real time.
  - **Non-existent time** (change to summer time): the instant of the jump. A slot that starts in the skipped hour opens at the jump; a slot that ends in the skipped hour closes at the jump; a slot entirely in the skipped hour **does not open** that day.
- **An occurrence** of a slot, for a day of the week that it carries, is the interval of real time `[instant(start), instant(end))`, the end read the next day if the slot crosses midnight. An empty occurrence does not open.
- **The window is open** at the instant `t` if an occurrence contains `t`. Only the days of the week count: **29 February is a day like any other**, no yearly rule exists.
- **End of the open window**: the end of the occurrence that contains `t`, extended as long as another occurrence contains it (slots that follow each other, "Monday 20:00-24:00" then "Tuesday 00:00-02:00"). The search stops at 16 chained occurrences and at the horizon requested: it can only shorten a session.
- An instant outside the domain of the dates (beyond the year 9999) is **outside the window**.

This definition, the same for the start and the end, avoids the two usual traps: the reopening of a slot in the repeated hour, and the opening of a "phantom" slot one hour too early when a skipped hour is interpreted in the old offset.

### 3. Evaluation by the PDP

- The `Snapshot` carries the windows and the time zones of the accounts whose resource has one; each time zone is resolved **once**, at the compilation, in the embedded database. An unknown time zone, a malformed slot, a rule that names an absent window or a prohibition with a window refuse the entire policy (`POL-E004`), like any error of ADR-0022. The commands check the time zone before writing it.
- At the decision, an authorisation whose window is **closed does not apply**. The order of ADR-0022 is unchanged: the prohibition wins; for lack of an authorisation, if an authorisation was set aside only by its window, the refusal is **`POL-E007`** ("outside the authorised time window") and names the smallest rule in question, otherwise `POL-E001`.
- Among the authorisations, "the one that ends the latest" compares, for a rule with a window, the **end of its open window** (searched at most 12 h ahead), and for the others the end of validity.
- `max_session_secs` = min(duration of the rule, end of validity − now, **end of the window − now**). The decision also returns `window_until`.
- **Cost.** A window costs, per candidate rule that has one, a conversion of the instant to local time and two conversions per slot carrying the day (the day before, the day, the day after): a few hundred nanoseconds, no allocation (`dhat` test). Bench (`cargo bench -p ostena-policy --bench decision`, 10,000 rules of which one authorisation out of four with a window among three windows, one account out of ten with a time zone, decisions spread over a week): **p50 0.42 µs, p99 1.24 µs** instead of 0.39 / 0.71 µs without a window; without a window, the modified code stays at p99 0.74 µs. Compiled policy: 4.5 MiB instead of 4.4. Catalogue of the portal: 10 ms at p50 instead of 7 ms, because each candidate entry evaluates its window. The criterion (p99 < 1 ms) keeps three orders of magnitude of margin.

### 4. Database of the time zones: embedded

The crate `jiff` (licence "Unlicense OR MIT", admitted through MIT; without default features, with `std` and `tzdb-bundle-always`) embeds the IANA database through `jiff-tzdb` (same licence, data in the public domain), version **2026f** to date, frozen by `Cargo.lock`. Dependencies added: `jiff`, `jiff-core`, `jiff-tzdb`, nothing else. Only `ostena-policy` depends on it.

- **Why embedded rather than `/usr/share/zoneinfo`**: the image of the core and a minimal host have no `tzdata`; two cores or a core and its dry run could decide differently according to the version installed; the version that decides is known, auditable, the same offline and under Windows (where there is no system database). A fallback to the system database would make the decision dependent on the host: rejected.
- **Accepted drawback**: a modification of the rules of a country (a few times a year in the world) is taken into account only with a version of Ostena that embeds the new database. The version of the database is cited in the release notes.
- **Measured footprint** (`dhat`): the embedded database is read-only in the binary (about 200 KiB, outside the heap); each time zone used costs 0.6 to 5 KiB of heap (Paris 3.3 KiB, New York 4.9 KiB), once per compiled policy; the 598 time zones together: 1.0 MiB. No allocation at the evaluation.
- Alternatives rejected: `chrono-tz` (code generated for the whole database, `chrono` and `phf` in addition, compile time); `time` (already present, without IANA time zones); a home-made TZif reader (simple format, but the database itself remains to be embedded and kept up to date).

### 5. What the grant carries

**Nothing new**: the format of ADR-0004 (184 bytes, RDP password field) remains unchanged. The grant already signs `max_session_secs`, which the core bounds by the end of the window. At the session opening, the core decides again (ADR-0022) and sends the agent the duration computed again (`session_params.max_session_secs`, at most that of the grant). The agent arms its deadline with this duration (ADR-0018, `EndReason::Expired`): **the cut at the end of the window depends neither on the core nor on the tunnel**, the monotonic clock of the agent is enough. An absolute deadline in the grant would be sensitive to the clock difference of the agent, which a relative duration measured from the opening is not.

### 6. Cut of a live session (PR 4b)

The end of a window is covered by section 5. What remains is the **revocation** (rule revoked, member removed from a group, time zone of the resource changed, policy invalidated) and the **warning**.

- **Recorded deadline** (migration 18). `access_session.deadline_at` is the end of the session as the core last set it (Unix instant, clock of the core): `opened_at + max_session_secs` at the opening, then moved earlier, never later. `deadline_code` is filled in when the core moved it earlier, `deadline_refused` when the access is refused. A session opened before the migration has no deadline: the core sends it one at its next decision.
- **Reevaluation.** After each installation of the policy, and after an invalidation, the core reads the sessions opened less than 12 h ago (`access_session` without `closed_at`, with the user, the account, the protocol and the functions of their grant) and decides again with the PDP in place, without touching the decision path nor the bench. A session that is **refused** (`POL-E001`, `POL-E002`, `POL-E003`, `POL-E007`), or that would lose a function that its grant carries (`POL-E002`, the rule refusing functions in question), receives a refusal deadline; a session whose end **comes earlier** (the rule that now authorises it ends sooner) receives the new end, with `POL-E007` if the window bounds it, `POL-E001` otherwise. The write only moves earlier: `UPDATE … WHERE deadline_at > new` (two passes or two cores never move a deadline later). A pass that fails (database unavailable) is taken up again every 5 s.
- **Control plane.** Message `CoreMessage::SessionDeadline { session_id, deadline_secs, code }`: `deadline_secs` is relative to the reception (no absolute clock between core and agent), 43,200 at most. **A refusal carries `deadline_secs = 0`**: the agent cuts the session after its configured warning; thus the duration of the warning remains a setting of the agent, which the core does not have to know. The agent can only **shorten** a deadline, never lengthen it: a message repeated later postpones nothing.
- **Warning.** `[agent.sessions] end_warning_secs`, from 0 (none) to 300, default 15. Before a known end (maximum duration, hence end of window), the agent warns `end_warning_secs` before; after a refusal, it cuts `min(end_warning_secs, 25 s)` after the reception and warns at once. Native SSH: text on the error output of the session channel (not the standard output, which a transfer uses for its protocol); terminal of the portal: the same text in the terminal, outside the transcript; RDP (native or portal): cut without a message at the MVP. The dedicated notification frame of the portal (`ostena-frame`), for a banner and for RDP in the browser, requires a new version of the protocol of the browser: left to a following PR.
- **Guaranteed delay: 30 s** after the installation of the policy that revokes, warning included (25 s at most, plus the transmission). The message is repeated at each reconnection of the agent and every 5 s as long as the agent has not reported the end (same idea as `login_revoked`, ADR-0010); an agent unreachable for more than 30 s cannot be reached, but cannot open a new session either (grant refused): accepted limit. The delay runs from the installation: the notification `policy` of PostgreSQL and the reload take a few milliseconds; a lost notification is caught up by the replay (ADR-0022).
- **Agent**: `SessionManager::apply_core_deadline` (ADR-0018) by session identifier: reason `Revoked` for a refusal, `Expired` for a shortened deadline (`agent.session_deadline_applied`). The manager is common to all the protocols: native SSH, the terminal and the RDP of the portal are covered.
- **End-to-end test** (`ostena-core`, `tests/ssh_e2e.rs`): real core on PostgreSQL, link and gateway of the agent and session manager in the same process; once the deadlines have arrived, the `tokio` clock is paused and moved forward: the session under a window is cut at most 30 s after the end of its window, the session whose right is revoked is warned then cut at most 30 s after the revocation; the deadline is audited, repeated, then no longer repeated once the end is reported. The native SSH server and the terminal of the portal are tested apart, with a real client (warning on the error output, cut).

### 7. Audit events

| Event | Class (ADR-0012) | Content | PR |
|---|---|---|---|
| `access_schedule.created` | granting | `schedule_id`, `schedule`, `time_zone`, `target_zone`, `slots` | 4a |
| `resource.time_zone_set` | granting | `resource_id`, `resource`, `time_zone` (`-` erased) | 4a |
| `access_rule.created` | unchanged | `schedule_id`, `schedule` in addition when the rule has a window | 4a |
| `access.ssh_granted`, `access.web_granted`, `access.session_opened` | unchanged | `window_until` in addition for a rule with a window | 4a |
| `access.ssh_refused`, `access.web_refused`, `access.session_refused` | unchanged | code `POL-E007`, the rule in the reason | 4a |
| `access.session_deadline_changed` | protective | `access_session`, `agent_id`, `user_id`, `rule_id` (the rule in question, or that of the grant), `code`, `refused`, `deadline_at`, `notified_agents`, `pdp_version` | 4b |
| `access.session_closed` | unchanged | reason `expired` (end of window) or `revoked` | 4b |
| `access_request.created` | best effort | `access_request`, `user_id` (requester), `account_id`, `resource`, `account`, `protocol`, `functions`, `valid_from` (start requested, if there is one), `duration_secs`, `expires_at`, `code` (`POL-E007` or `POL-E001`), reason: `length`, `reason_hmac`, `kid` | 5 |
| `access_request.approved` | granting (in the transaction of the rule) | `access_request`, `user_id` (requester), `account_id`, `rule_id`, `protocol`, `functions`, `max_session_secs`, `valid_from`, `valid_until`, reason if there is one; actor the approver (`user`), channel `web` | 5 |
| `access_request.denied` | best effort (in the transaction) | `access_request`, `user_id`, `account_id`, `protocol`, reason; actor the author of the refusal | 5 |
| `access_request.expired` | best effort | `access_request`, `user_id`, `account_id`, `protocol`, `expires_at`; actor the core | 5 |
| `access_request.cancelled` | best effort | `access_request`, `user_id`, `account_id`, `protocol`; actor the requester | 5 |

A window grants: creating it is therefore granting, even if it opens nothing as long as no rule names it. The time zone of a resource moves the windows that follow it: granting too.

### 8. Simple approval (PR 5)

Decisions of the maintainer of the project (2026-12-07): the approver holds the role `policy`, never the requester; an approval never lifts a prohibition; a request lives for `[core.approval] request_ttl_secs` (1 h by default); the approval creates a temporary authorisation, evaluated by the same mechanism as any rule; the expiry is automatic.

- **Request** (`access_request`, migration 19): an active user requests an account (resource and name), a protocol, functions among those of the rules (`transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding`, none by default) and a range: a duration of 15 min to 12 h, a start at most 7 days ahead or, without a start, **at the approval** (the common case: "I need it now"). The **reason** has 10 to 500 characters, without a control character except the line feed. The core decides on the request at the start requested (or now): it is admitted **outside a window** (`POL-E007`, `basis = outside_window`) or **without a right** (`POL-E001`, or functions that no rule grants: `basis = no_rule`), never against a prohibition (`POL-E002`, refusal `APR-E003`), nor for an access already authorised (`APR-E004`). At most 20 pending requests per user (`APR-E008`), a single one per account and protocol (`APR-E012`). A request for an account that the user does not see in their catalogue names the resource and the account; an unknown name is refused (`APR-E002`): an authenticated user thus learns that an account exists, which is accepted (the request itself is traced).
- **Catalogue**: an authorisation set aside only by its window now appears there, marked `window_closed` (zero duration): the portal offers "Request" there instead of "Open". The PDP computes it without a new cost (same decision, one more case `POL-E007`); the generic label of the access refusals does not change.
- **Approval by a second account**: an active user who holds the role `policy` (checked in the database in the transaction, `APR-E011`), **never the requester** (constraint `decided_by <> requester_id` and check in the code, `APR-E006`). It requires an authentication less than 5 minutes old (`WEB-E007`), like any change that grants. The core decides again at the start of the range: a prohibition that appeared since the request refuses the approval (`APR-E003`). A refusal has a reason (`APR-E010` otherwise); an approval can have one. A request decided, expired, cancelled or whose range has passed can no longer be decided (`APR-E007`). The role `audit` remains incompatible with `policy` (ADR-0022).
- **Effect**: the approval creates, in the same transaction, an authorisation rule **user × account** on the protocol requested, without a window, with the functions requested, valid over `[max(start, approval), start + duration)` (without a start: from the approval to the approval plus the duration), maximum session duration equal to the duration requested, tied to the request (`access_rule.request_id`, unique). It is evaluated by the **same validity mechanism** as any rule: the decision bounds the session by the end of validity, the agent then cuts it (section 5); it is revoked by `ostena core rule revoke`; a prohibition always wins (order of ADR-0022). The record `access_request.approved` stands in for `access_rule.created` for this rule.
- **Automatic expiry**: a request not decided expires after `request_ttl_secs` (300 to 86,400, default 3,600), at the latest at the end of the range requested. The core sweeps the expired requests every 30 s, with the inactive sessions of the portal; between two sweeps, an expired request can already no longer be listed nor decided.
- **Cancellation** by the requester, as long as the request is pending.
- **Reasons**: they stay in the database, readable by the requester and the approvers; the audit chain keeps only their length and the HMAC-SHA-256 under the key of the commands (`core.ssh.command_mac_key`, domain separate from that of the commands). Without `[core.ssh]`, the length only. They are purged with the request, `sessions_days` after its end (ADR-0033, § 4).
- **API** (OpenAPI written by hand): `GET` and `POST /api/v1/access-requests` (one's own; create), `POST /api/v1/access-requests/{id}/cancel`, `GET /api/v1/approvals` (role `policy`, the pending requests of the others), `POST /api/v1/approvals/{id}/approve` (role `policy`, recent authentication) and `…/deny` (role `policy`). The windows postponed from PR 4: `GET` and `POST /api/v1/admin/schedules` (role `policy`, recent authentication for the creation), with the user as actor and the channel `web`.
- **Command line**: `ostena core access-request list [--pending]`. No approval through the command line: it acts under the account of the database and does not identify a second account of the bastion.
- **Notification** in the portal, without an email (the data model has none): the portal polls in the background (`x-ostena-background: 1`, without extending the session) the requests of the user, and for an approver the pending requests, every 30 s; a badge and a message announce a decision or a new request.

**Amendment of 2026-12-30, source network.** An approval keeps the network of the rule that it extends ([ADR-0064](0064-reseau-d-origine.md)).

**Amendment of 2026-12-23, maximum size per file.** An approval does not lift the limit of the rule that it extends: if the decision point retained, at the start requested, a rule outside its window that limits the size of the files, the rule created carries the same limit. A request made without any rule gives a rule without a limit. When several rules are outside their window, only the one that the decision names counts. The portal does not show the limit to the requester nor to the approver.

**Amendment of 2026-12-23, multiple approvals and tickets** ([ADR-0039](0039-approbations-multiples-et-tickets.md)). The section above still describes the default behaviour: one approval, without a ticket. Added to it are:

- a **requirement** of two approvals by different people, of a ticket number, or of both, set by an administrator for everything, a resource or a group of accounts; the rule is born at the last approval, a single refusal ends the request;
- the **functions** of the desktop (clipboard in each direction, drives of the user's machine) and of the web applications, checked according to the protocol: the list of the four SSH functions now holds only for SSH;
- the codes `APR-E013` to `APR-E016`, described in ADR-0039.

### Codes

| Code | Meaning |
|---|---|
| `POL-E007` | an authorisation would apply, outside its window |
| `APR-E001` | access request unknown, or of another user (404) |
| `APR-E002` | unknown account or resource (404) |
| `APR-E003` | a prohibition applies: an approval does not lift it (403) |
| `APR-E004` | access already authorised (409) |
| `APR-E005` | start in the past or more than 7 days ahead (400) |
| `APR-E006` | the requester does not decide on their own request (403) |
| `APR-E007` | request already decided, expired, cancelled, or range passed (409) |
| `APR-E008` | more than 20 pending requests for the user (429) |
| `APR-E009` | access decision unavailable (503) |
| `APR-E010` | refusal without a reason (400) |
| `APR-E011` | role `policy` absent or inactive account (403) |
| `APR-E012` | a request is already pending for this account and this protocol (409) |

`POL-E004` also covers the invalid windows (unknown time zone, malformed slots, window absent or on a prohibition). The refused user receives only the generic label; the code and the rule go in the audit chain.

## Consequences

- The windows are added as a filter of an authorisation, without changing the order of decision of ADR-0022; a rule without a window decides exactly as before (property tests unchanged, plus an arithmetic oracle for the windows).
- The end of a window cuts a session without any additional message between core and agent, even with the tunnel cut.
- Migration 17 is reversible: the way back revokes the rules with a window (they would hold at any time in schema 16), then removes the tables and the column; without a rule with a window, nothing changes.
- An update of the IANA database follows the versions of Ostena.
- Migration 18 is reversible: the way back removes the recorded deadlines; the agents keep those that they have received until the end of the sessions.
- A revocation costs, at each installation of the policy, a read of the open sessions and one decision per session (a few microseconds each), then an indexed read every 5 s of the deadlines to repeat.
- Migration 19 is reversible: the way back deletes the requests; the rules created by approvals stay as written (an authorisation user × account bounded to its range), no wider in schema 18. It follows migration 18 of PR 4b: the check of the continuous numbering of the migrations is green only once both are in `dev`.
- An approval is a rule like another: no new decision path in the PDP, no new field in the grant.
- **Known limits**: ~~the revocation of a rule does not cut an open session yet; no warning before the end of a window~~ (lifted by PR 4b); no dedicated notification frame in the portal nor a message in RDP (the terminal of the portal displays the text of native SSH); no ceiling of simultaneous sessions per rule; no REST API to administer the windows (commands only, the API will come with the screens of PR 5).
