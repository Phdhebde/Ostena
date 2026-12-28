<!-- source: a7ba56207acb -->
# ADR-0040: History of the rights

- **Status**: Proposed
  - PR 4 of the [M4 plan](../plan-m4.md) (work package L11): table `access_history`, `ostena audit access-at`, `access_history.read`, migration 35.
  - PR 16: incoming SCIM 2.0, section 9
  - PR 17: review of the rights and dormant rights, section 10, migration 39
  - PR 23 (pseudonyms, [ADR-0036](0036-pseudonymes-de-la-chaine-d-audit.md)), 2026-12-24: rests on it; section 8 says what it finds.
- **Date**: 2026-12-23
- **Complements**: ADR-0022 (PDP and roles), ADR-0012 (audit chain), ADR-0033 (retention and erasure), ADR-0039 (approvals)

## Context

Two questions come back at each incident and at each control: "**who had the right** to access this machine on 3 March at 14:00?" and "**what was this person entitled to** at that instant?". The audit chain contains the answer, but it must be replayed: merging thousands of events, then applying by hand groups, prohibitions and time windows.

The database of the core answers for today. For yesterday, it keeps a part of it:

| Data | Before this ADR |
|---|---|
| Rights and rules | created then revoked, never modified: the past is read in the row |
| Time windows, groups, protocol settings of a resource | never modified |
| Members of the groups of users and of accounts, administration roles | row **deleted** at the removal |
| Disabling of an account by its source, then enabling again | date **erased** |
| Time zone of a resource | **overwritten** |
| Approval requirements (ADR-0039) | **overwritten** or deleted |

Moreover, the role of the service could rewrite the dates of these rows, hence the past.

Constraints: a single implementation of the rules (that of the PDP); a history to which the service adds without being able to rewrite it; never answer "nobody" when the answer is "I do not know"; the retention and the erasure of ADR-0033 apply.

## Decision

### 1. A table of the closed periods

`access_history` receives a row **when a state ends**: nature, subject, object, value, and the period `[started_at, ended_at)`. The state in progress stays in its table alone. Nothing is copied: a state that has never changed costs nothing, and the present state does not have two sources.

| Nature | Subject, object, value |
|---|---|
| `user_group_member`, `account_group_member` | person or account, group, source |
| `user_role` | person, role |
| `user_disabled`, `account_disabled`, `resource_disabled` | a disabling that was **lifted** |
| `resource_time_zone` | resource, former time zone |
| `approval_requirement` | resource or group of accounts, approvals and ticket |

The windows, the groups and the settings of a resource are not there: no command changes them. **A future command that would modify them must write the former state there**, otherwise the answers on the past would become false.

### 2. The service adds and does not rewrite

- The rows are written by triggers that run under the owner of the schema. `ostena_app` has only `SELECT`.
- The rows still in place are part of the history: for `ostena_app`, a trigger replaces by the time of the database the date written with a row (creation, addition, assignment, disabling, revocation). A revoked right or rule can no longer be modified. On `access_right`, the service now has only `UPDATE (revoked_at, revoked_by)`.

A compromised core can therefore still grant and remove (this is its job), not backdate nor erase. The owner of the database, for its part, can do everything: against it, the evidence remains the signed chain. The history is an **index to consult**, not evidence.

### 3. Since when

`access_history_start` holds a single row: `known_since`, the instant since which the history is complete. It is that of migration 35, then the limit of the last purge. For an earlier instant, the answer is "history unknown before …", without any list, even an empty one. Going back to migration 34 then up again starts a history anew: what happened in between is not known.

### 4. The answer comes from the PDP

The core rebuilds the snapshot of the policy (`Snapshot`) as it was, in a read-only transaction with a frozen view, compiles it, and queries **the same code** as for an access of today (`CompiledPolicy`, ADR-0022). Two walks are added to the PDP, checked by property against `decide`: all the decisions of a person, all those of an account.

Before the PDP, the core checks other things; the answer checks them in the same order, with the same codes: active person (`ACC-E005`), active resource (`INV-E001`), protocol served (`INV-E004`, `-E006` to `-E009`), active account (`INV-E003`).

Each access carries: authorised or not, the code, the rule or the right in question, the functions, the maximum duration and file size, the end of the open window, the rule that removed functions, and what a request would have required. Each rule cited is described once: subject, target, validity, window, author, revocation since, and **access request with its approvers**.

By default, only the open accesses are returned; `--refused` adds those that a rule named but that were refused.

Conventions:

- an instant is a **whole second**, taken at its beginning: a change made during this second is not there yet;
- the names are those of today (a person renamed by their source appears under their current name); the UUID is given;
- the answer says the **right**, not the use: neither whether the person could sign in (password, second factor), nor whether an agent was reachable, nor whether they came. The sessions are in the chain.

### 5. Command, role, trace

```bash
ostena audit access-at --at 2027-03-03T14:00+01:00 --resource srv-paie
ostena audit access-at --at 2027-03-03T14:00+01:00 --resource srv-paie --account root --refused
ostena audit access-at --at 2027-03-03T13:00:00Z --user corp/jdupont --json
```

Like `ostena audit user-export`: request signed by the key of the session of `ostena login` (`POST /v1/audit/access-at`), role `audit` only, checked before the computation then in the transaction of the record. `access_history.read` (granting) is written **before** the sending: auditor, question, number of accesses, fingerprint and size of the document. The time offset is mandatory. Exit code 2 for an unknown instant, distinct from "nobody" (0).

**Since [ADR-0060](0060-page-securite-et-tableau-de-bord-vivant.md)**, the Security page of the portal asks the same question. Originally, **no screen nor route in the portal**: ADR-0037 puts there the everyday gestures, and the recertification (PR 17) brings the screens to audit the rights where this question will have its place.

### 6. Bounds

10,000 accesses per answer (`total` and `truncated` say what is missing), 32 MiB, one answer computed at a time, outside the threads of the server.

Measurement (`cost_of_an_answer_on_a_large_core`, shared machine with 4 cores, optimised build) on 10,000 people, 100,000 target accounts, 10,000 rules half of which from group to group, 200,000 ended memberships:

| Question | Accesses | Document | Time |
|---|---|---|---|
| one person | 1,000 | 347 kB | 0.4 to 0.5 s |
| one resource (10 accounts) | 700 | 243 kB | 0.4 to 0.5 s |
| one account | 100 | 35 kB | 0.4 to 0.6 s |

Peak resident memory of the test process: 56 MiB after the nine answers, 10 MiB before.

The cost is that of the compilation of the whole policy of that time, whatever the question. It is acceptable for an audit consultation, and does not enter any access path.

### 7. Retention, erasure, export

- **Purge**: the history follows `sessions_days`. An answer cites the approved requests and their rules, purged at that term: keeping the memberships longer would give false answers without saying so. The purge moves `known_since` forward to the limit, and the database deletes by itself what ended before. The service can move this date only up to the day before, and never back. `retention.purged` counts the periods deleted (`purged_history`). A trigger refuses to delete the rule of an approval still covered by the history. Beyond, the chain answers (`audit_days`).
- **Erasure of an account**: its past memberships, roles and disablings go with it, in the same transaction. An answer on an earlier instant carries `erased_since`: people may be missing. It says neither who nor how many.
- **Export of a person**: section `past` (roles, groups and disablings ended), and the rules of their former groups.

### 8. What the following PRs find

- **Recertification (PR 17)**: the list to confirm is the answer to "who had access" at the opening of the campaign. Section 10.
- **Dormant rights (PR 17)**: the history says since when a person has had an access; the date of last use, kept beyond `sessions_days`, is added by section 10.
- **SCIM (PR 16)**: a departure, a return, a change of group go through the same tables; the triggers put them in the history without more code. Section 9.
- **Pseudonyms (PR 23)**: the table contains only UUIDs; the names are resolved at display.

### 9. Incoming SCIM 2.0

A federated source (OIDC, SAML) says nothing between two sign-ins: a person who leaves the company keeps their session open until its term. With SCIM (RFC 7643, RFC 7644), the identity provider itself announces the arrival, the change and the departure. **A departure cuts the open sessions in less than a minute.**

**Listener.** `[core.scim]`, absent by default: nothing listens. It is a separate HTTPS listener, not a route of the portal. The portal can be reached by all the machines; SCIM only by the provider or its relay, and a firewall separates only addresses and ports. TLS of the core (TLS 1.3, hybrid group, server certificate of the core), HTTP/1.1, one exchange per connection. No fallback to classical TLS: this would be one more deviation from ADR-0009. A provider that does not speak the hybrid exchange goes through the customer's reverse proxy. These routes do not appear in the OpenAPI of the portal: other listener, other authentication, contract set by the RFCs and described by the service itself (`/Schemas`, `/ResourceTypes`, `/ServiceProviderConfig`).

**Authentication.** A bearer token, the only method that the common providers all offer. 256 random bits, prefix `ostena-scim-` for the tools that look for disclosed secrets. The database keeps only its SHA-256: with this entropy there is nothing to guess, a slow hash would protect against nothing. Duration of 1 to 365 days (180 by default), renewal with an overlap (24 h by default, two valid tokens at most), immediate revocation, networks of origin imposed as an option. The token is read again in the database at each request, before the path and the body: without it, any request receives the same 401 answer. It is managed by `ostena core scim`, never through the network.

**What a client can touch.** It is bound forever to **one** federated source, and a source has only one active client. It sees and changes only the people and the groups of this source; the rest answers 404. The SCIM code writes neither an administration role, nor a means of signing in, nor a local account; the database refuses on its side a local account (`scim_user`), a change of source and the return of a revoked client. An LDAPS directory has no client: the core already reads it. The possible password of a body is skipped without being copied; emails, telephones, `roles` and extensions are ignored.

**People.** `externalId` is mandatory and does not change: it is the identifier that the source presents at the sign-in (`sub`, persistent NameID), hence the same account, whether it is created by SCIM or by a sign-in. The SCIM identifier is the UUID of the account. `userName` gives the name of the account (part before `@`), and is kept whole for the filters.

| The provider sends | The core does |
|---|---|
| `active: false` | account disabled, sessions revoked, agents told; factors deleted three days later, because a provider also says this of a person who left its scope by mistake (ADR-0033) |
| `DELETE` | the same, factors deleted at once, groups removed; SCIM then answers 404. The account stays disabled until its erasure by the retention: never erased by SCIM |
| `active: true` | account enabled again, unless an administrator disabled it; the answer gives the real state |

As soon as a person is announced, **SCIM alone** names them, enables them and chooses their groups: their sign-ins no longer change anything, otherwise an assertion issued before the departure would give back what SCIM removed. The people that SCIM has not announced keep the behaviour of ADR-0021, creation at sign-in included.

**Groups.** The rules of the source (`groups`) apply: `claim` designates the SCIM group by its `externalId` or its `displayName`, and gives the group of the core. A group without a rule is refused; a provider therefore does not create a group that the operations team has not named. At start, a group whose rule has disappeared loses its members.

**Cut.** Nothing new: a disabling revokes the login sessions (`login_revoked`, immediate cut); a removed group changes the version of the policy, the core decides again on the open sessions and the agent cuts after the warning (25 s at most, ADR-0031).

**Departures in number.** An error of scope at the provider would disable everybody, and would cut the access at the moment when it must be repaired. The core counts the people of the source who lost their account or a group in 24 h, current request included. Beyond `departures_percent` (10 %) of the people, and at least `departures_floor` (5), the entire request is refused (403, `SCIM-E007`), logged as an error and audited (`scim.departures_refused`). From three people on, the limit stays below the total. What removes nothing from anybody always passes. `ostena core scim allow-departures` admits a larger number for a period. **Counterpart**: a real departure beyond the threshold waits for the administrator, who keeps `ostena core user disable`.

**Protocol.** Reading, creation, replacement, `PATCH` and deletion; filters `userName`, `externalId`, `displayName` with `eq` only; pages of 200 at most. `PATCH` accepts the forms documented by Entra ID and Okta (operation without a path, free case, booleans as text, members removed by filter or by value). `Bulk`, `/Me`, `.search`, sorting and ETag: 501 or announced as absent. Stable codes `SCIM-E001` to `SCIM-E011` at the head of `detail`.

**Bounds.** Body of 1 MiB, 12 levels, 60,000 values, 100 operations, 10,000 members named and 2,000 changes of members per request, 32 connections, 1,200 requests per minute and per address, 10,000 people per source; two requests at a time on the database, so as never to take the connections of the users. An attribute given twice, case ignored, is refused. The parser is fuzzed (`scim_messages`).

**Audit.** Actor `core`, named `scim:<client>`: no new actor type, the format of the chain does not change. The events of the sources serve as they are; added are `identity.user_updated` and `scim.*` (ADR-0012). A departure applies even if the chain cannot be written.

**Limits.** With Entra ID in OIDC, `sub` is specific to the application and SCIM does not know it: the correspondence requires SAML with a persistent NameID equal to the `externalId`, or an option to come that would read `oid`. No trial was made against a real provider: the forms come from their public documentation. The portal session of a person who loses their last group stays open, without any access.

### 10. Review of the rights and dormant rights

A right given stays: the person changes team, the project ends, the rule remains. Two answers: **campaigns**, where a reviewer confirms or removes each right, and the detection of the rights that **nobody uses**.

**The unit is a person under a rule** of authorisation (or a direct right of ADR-0014). Asking "is this rule still useful?" would hide ten people behind a group. The rules born of an approval, 12 h at most, are not reviewed. The administration roles are not rights: no campaign touches them.

**A removal is a suspension** (`right_suspension`): the rule ceases to hold for this person, and for them alone. The PDP reads it and refuses as without a rule (`POL-E001`). The rule still holds for the others, the groups do not change, another rule or an approval still gives the access. Deleting the row gives the right back. The history (section 1) keeps its period, so "who had access" takes it into account. The suspension lasts as long as the rule: leaving then joining the group again does not erase it.

**Opening.** By an administrator (portal, `ostena core review open`) or on the dates of `[[core.rights_review.campaign]]`. Scope: everything, a group of accounts, or a group of users; a single campaign at a time per scope. The list is the answer to "who had access" at the beginning of the second of opening (section 4), written in the transaction that opens. A trigger then refuses to add or remove a row: what is granted during the campaign waits for the next one.

**Reviewers.** The role `policy`, which already grants the rights, and in the campaign the people named if there are any. A constraint of the database forbids deciding on one's own right; the opening is refused if a right would have no possible reviewer (`RVW-E005`). Since [ADR-0052](0052-administration-des-personnes-et-des-droits.md), a warned administrator can open all the same if there is only one reviewer: the campaign carries `self_review`, and the constraint no longer holds for it. A decision is written once, with its author and its audit record. A batch of decisions passes as a whole or not at all.

**At the deadline**, a right not confirmed is suspended. This is the purpose of the review, and the case where an error cuts everybody. The protections:

| Risk | Protection |
|---|---|
| nobody saw the campaign | announced halfway, 7 days and 24 h before (audit, log, portal of the reviewers) |
| nobody answered, or too few | deadline postponed **once** by `grace_days` (7) if no decision is taken, if more than `postpone_percent` (20 %) of the rights, and more than 5, remain without an answer, or if the last week was never announced (core stopped) |
| no administrator can enter any more | if no active account with the role `admin` would keep a right any longer, those of the administrators concerned are spared, and the record says so (`spared`) |
| the cut was an error | `ostena core suspended-right restore --campaign` gives back at once what the deadline suspended; what a reviewer removed stays removed |

**Keeping for lack of an answer** (2026-12-27, [ADR-0056](0056-parcours-de-bout-en-bout.md), section 10). The administrator who opens a campaign can choose that the deadline suspends nothing: the rights without an answer remain in force, with the decision `kept`, and their number is written in `recertification.closed`. The campaign then ends at its first deadline, without a postponement. The choice is that of the opening: the service has no right to change it afterwards. Suspending remains the default choice, and the only one of the campaigns of the configuration.

A second deadline without an answer suspends: without this, doing nothing would be enough to keep everything. A right confirmed in the meantime in another campaign is not suspended. A campaign entirely decided ends before its deadline.

**Cut of the sessions.** Nothing new: the suspension changes the version of the policy, the core decides again on the open sessions and the agent cuts after the warning (ADR-0031).

**Dormant rights.** `right_activity` keeps, per person and per rule, the **day** of the last session, beyond `sessions_days`: neither time, nor target, nor number. A trigger writes it at the opening of a session; the service cannot set this date. A right without a session for `dormant_after_days` (90) is **reported**. A confirmation or a restoration resets the counter to zero, and nothing is said to be dormant before the uses have been known for long enough. The **suspension** is disabled by default; `suspend_after_days` enables it, counted from the report, at the rate of 5 % of the rights per 24 h at most (5 at least), last administrators spared. An administrator restores, except their own right from the portal.

**Audit.** `recertification.*`, `right.confirmed`, `right.suspended`, `right.restored`, `right.dormant`. The removal by a reviewer is also a `right.suspended`: its actor distinguishes it from what the core does. The removal by a reviewer is protective; a suspension by the core is granting, so without a possible record the right stays (ADR-0012).

**Retention.** A campaign and its decisions go `sessions_days` after their end; the suspension stays with the rule. The erasure of a person removes everything that concerns them; their decisions on others keep their UUID. The export of a person contains their rights reviewed and suspended; it does not say who decided on them and, for the reviews that they made, gives only numbers (ADR-0033).

**Bounds.** 200,000 rights per campaign, 10 open campaigns, 90 days at most, 20 named reviewers. Codes `RVW-E001` to `RVW-E013`.

**Return to schema 38.** The previous PDP does not read the suspensions: the downward migration replaces each one still in force by an equivalent prohibition for this person. A way back therefore gives back no removed access. Campaigns, decisions and last uses are lost.

**Limits.**

- The people concerned are not told; they see the access disappear from their catalogue.
- Removing a right removes the entire rule for the person, even if it goes beyond the scope of the campaign.
- A right covered by another rule counts as unused: it is the one that served that is dated.
- Replacing a rule by another one creates a new right, without a suspension.
- The decisions are taken in the portal only: the command line does not identify a person.

## Evidence

The test `the_history_tells_what_the_audit_chain_tells` plays random changes (local and federated accounts, groups, roles, rights, rules, prohibitions, time zones, requirements, approved requests, erasures) spread over several simulated months, exports the audit chain, rebuilds the state from this export alone, and compares the two answers for all the people and all the resources, just before, at, and between the changes. It required three fields absent from the chain (ADR-0012): `valid_from` in `right.granted` and `access_rule.created`, `ssh_host_sha256` in `resource.created`. The old records remain readable; for them, the beginning of validity is the time of the record.

Limits of the test: the two sides decide through the same PDP (checked elsewhere); what is compared is the rebuilt state. The simulated time is obtained by moving the dates in the database, and the time of each record is that of the change that wrote it. The disablings of resources and of target accounts are not there: no command sets them today.
**SCIM** (`crates/ostena-core/tests/scim.rs`, HTTPS and PostgreSQL): isolation between sources, tokens, threshold of the departures, sign-ins of an announced person. The delay is measured with the real core, an agent link and its session manager in a same process: 53 ms after `active: false`, 25.1 s after a removal from a group with the longest warning.

**Review** (`crates/ostena-core/tests/review.rs`, PostgreSQL): list frozen while the rights change, single decision under concurrency, postponement, administrators spared, restoration, dormant rights, purge and erasure. The test of the history above also plays suspensions and restorations. The dates (`periods.rs`) have property tests.

## Consequences

- An audit question takes a command instead of an investigation, and the consultation is traced.
- Removing a member, a role or a requirement costs one more insertion. The path of an access does not change.
- The history begins at migration 35: nothing is invented for before.
- The rights and rules of an administrator, revoked a long time ago, are still not purged (ADR-0033); they remain invisible in the answers before `known_since`.
- The downward migration loses the history.
- The identity provider can now cut accesses: its token is an operational secret, bounded by the source and the threshold.
- A right that nobody confirms ends up suspended: opening a campaign commits to answering it.

## Rejected

- **Remove a right by revoking the rule**: cuts all the other people of the group. **By taking the person out of the group**: their source puts them back, and they also lose other accesses. **By a prohibition**: it would also block the approvals.
- **Cut nothing at the deadline**: the campaign would be only a report.
- **Replay the chain at each question**: cost proportional to the whole life of the bastion, and answer impossible after the withdrawal of an epoch.
- **Copy each state in a history table** (open periods included), or a daily photograph of the policy: two sources for the present; a photograph misses what happens in between.
- **Temporal tables through a PostgreSQL extension**: one more dependency to install offline at the operator's.
- **Keep the history as long as the chain**: see section 7.
