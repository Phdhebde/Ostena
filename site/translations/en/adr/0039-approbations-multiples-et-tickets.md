<!-- source: c5fddd2c6b4b -->
# ADR-0039: Multiple approvals and tickets

- **Status**: Proposed
  - PR 3 of the [M4 plan](../plan-m4.md) (work package L11): one or two approvals, ticket number, functions of the desktops and of the web applications in a request, migration 34, codes `APR-E013` to `APR-E016`.
  - PR 15 of the same plan: emergency access (section 11) and check of the ticket by an outgoing webhook (section 12), migration 41, codes `APR-E017`, `APR-E018` and `EMG-E001` to `EMG-E015`, `CFG-P040`.
- **Date**: 2026-12-23
- **Complements**: ADR-0031 (§ 8, simple approval), ADR-0022 (PDP and roles), ADR-0012 (audit chain), ADR-0033 (retention and erasure)

## Context

Since ADR-0031, an access refused outside its window or for lack of a rule can be requested, and **one** second account with the role `policy` grants it. The operators of very sensitive systems ask for more:

- **two people** for the most serious accesses, so that a single `policy` account that is compromised or complacent is not enough;
- a **ticket number** that ties the access to a change or to an incident of their management tool;
- requests that bear on the clipboard and the drives of a desktop, whereas only the four SSH functions were admitted.

Constraints:

- the decision path of the PDP and the grant (184 bytes) do not change;
- the requester never weakens the requirement, and does not choose between several;
- two simultaneous approvals are neither lost nor counted twice;
- the format of the ticket is written by the administrator, the number by a user: no new dependency, no pattern with an unbounded cost.

## Decision

### 1. Where the requirement lives

In a separate table, `approval_requirement`, and **not in a rule**: a request can be made without any rule (`POL-E001`), the most serious case would therefore be without a requirement. A row holds for:

- the **whole** bastion;
- a **resource** (all its accounts);
- a **group of accounts**.

It carries a number of approvals (1 or 2) and the obligation of a ticket. **The strictest of all the applicable rows wins**, field by field: the largest number of approvals, a ticket if a single one requires it. A more precise row therefore never lightens a more general one. Without a row, nothing changes: one approval, without a ticket.

The PDP does not read this table and the version of the policy does not depend on it: the requirement bears on the **creation** of a temporary rule, not on the access decision. The grant does not change.

```bash
ostena core approval require --everything --approvals 1 --ticket
ostena core approval require --resource win-lab01 --approvals 2
ostena core approval require --account-group comptes-tier0 --approvals 2 --ticket
ostena core approval list
ostena core approval remove --resource win-lab01
```

The administration is done through the command line of the core only. A `policy` account of the portal therefore cannot lower the requirement that concerns it.

> **Revised on 2026-12-30** ([ADR-0068](0068-exigences-et-fermes-dans-le-portail.md)): these requirements are also set in the portal, with a permission of the role `admin`. A `policy` account alone still cannot lower them.

### 2. Number set at the creation, raised afterwards

`access_request.approvals_required` is set at the creation. At each approval, the core reads the requirement again and keeps **the larger** of the two numbers: a requirement hardened in the meantime applies to the pending requests, a requirement lightened does not lighten them. A trigger refuses any lowering in the database.

A ticket requirement set after the request is checked too: a request without a ticket can no longer be approved (`APR-E013`). It is refused, cancelled or expires, and is made again.

### 3. Who counts

- **Never the requester**: check in the code (`APR-E006`) and constraint `approver_id <> requester_id` of `access_request_approval`, tied to the requester by a composite foreign key.
- **Different people**: the primary key is (request, approver); a second approval by the same person is refused (`APR-E015`). Two accounts of a same person are two people for the bastion: the review of the `policy` accounts remains an organisational measure.
- **Role `policy` and authentication less than 5 minutes old at each approval**, as for the simple approval.
- **At the last approval, the previous ones are checked again**: an approval counts only if its author is still active and still holds the role `policy`. Otherwise it stays recorded, no longer counts, and the request waits for another person. A person removed in the meantime must not have granted an access that opens after their departure. If they are restored before the expiry, their approval counts again.
- **A single refusal ends the request**, whatever the number of approvals already given. A person who accepted can still refuse as long as the request is waiting.

### 4. Effect

The last approval creates the temporary rule in the same transaction, exactly as in ADR-0031 (§ 8). Until then, no rule exists. A prohibition (`POL-E002`) is searched for at **each** approval. A request "as soon as approved" begins at the **last** approval. The first one does not extend the life of the request: the two people must decide within `request_ttl_secs`.

### 5. Concurrency

In the transaction of an approval:

1. the row of the request is locked (`FOR UPDATE`): the decisions on a same request follow one another;
2. the accounts of the approvers are locked next, in the order of their identifiers (`FOR NO KEY UPDATE`), then their role is read again: a removal of a role or a disabling waits, or is seen;
3. the approval is inserted, then the request stays pending or becomes `approved` with its rule;
4. the granting event is written last: without a record, no approval.

As a last rampart, a trigger **counts again** in the database, at the passage to `approved`, the approvals of active accounts with the role `policy`, including that of `decided_by`. A faulty core cannot grant with one approval too few; a compromised core, which can write false approvals, can (it already signs the grants).

### 6. Ticket number

The formats are in the configuration of the core, 8 at most:

```toml
[core.approval]
ticket_formats = ["INC#{7}", "CHG-#{1,8}"]
```

| Written | Stands for |
|---|---|
| `#` | a digit |
| `@` | an ASCII letter |
| `*` | a letter or a digit |
| `#{4}`, `#{1,8}` | the same, four times, one to eight times |
| letter, digit, `-`, `_`, `.`, `:`, `/` | itself |

The whole number must match one of the formats, case included. No alternative, no group, no repetition without a bound; 64 bytes per format, 64 characters per number; a format without any variable sign is refused (everybody would give the same number). The comparison follows all the readings at once, one bit per position: its cost is bounded by length of the number × length of the format, **without backtracking** (no ReDoS). An invalid format stops the start (`CFG-V012`).

- Required and absent: `APR-E013`. Present and outside the formats: `APR-E014`. Given without being required, it is accepted if it is well formed.
- Without `ticket_formats`, no ticket is accepted, and the command refuses to require one. If the formats are removed later from the configuration, the requests concerned are refused (`APR-E016`), never accepted without a ticket.
- The bastion checks the **form** of the number, not its existence: this is the purpose of the webhook of PR 15. The approver sees the number and can check it.

The number is shown to the approvers and to the requester, kept in `access_request.ticket`, and purged with the request.

### 7. What enters the audit chain

The number is **never there in clear**: `ticket_length` and `ticket_hmac`, HMAC-SHA-256 under the key of the commands (`core.ssh.command_mac_key`), bound to the identifier of the request, in a domain separate from that of the reasons. Why:

- the chain is not erased before the withdrawal of its epoch, whereas the request follows `sessions_days` and the erasure of the account;
- the format is free: it can contain a staff number or initials, and the number opens in another tool a file with names;
- this is the treatment of the reasons (ADR-0031), hence a single rule to explain.

A known number is verified by a new computation with the key. In return, a SIEM cannot search for a ticket: it goes through `access_request`, then through the database as long as the request is there. Without `[core.ssh]`, the length only.

| Event | Class | Fields added |
|---|---|---|
| `access_request.created` | best effort | `approvals_required`, `ticket_length`, `ticket_hmac` |
| `access_request.approval_added` (new) | granting | `access_request`, `user_id`, `account_id`, `protocol`, `functions`, `approvals`, `approvals_required`, fingerprint of the reason |
| `access_request.approved` | granting | `approvals`, `approvals_required`, `earlier_approvers` (UUIDs separated by commas) |
| `approval_requirement.set` (new) | granting | scope (`resource`, `account_group`, or none for everything), `approvals_required`, `ticket_required` |
| `approval_requirement.removed` (new) | granting | scope, `approvals_required`, `ticket_required` removed |

`approval_requirement.*` is granting even for a hardening: the same command can lighten a requirement.

### 8. Functions of a request

A request names functions, checked according to the protocol; none by default.

| Protocol | Functions admitted |
|---|---|
| SSH | `transfer`, `port-forwarding`, `agent-forwarding`, `x11-forwarding` |
| RDP | `clipboard-to-target`, `clipboard-from-target`, `drive-redirection` with `transfer`, `upload` or `download` |
| VNC | `clipboard-to-target`, `clipboard-from-target` |
| Web applications | `upload`, `download`, `write`; `clipboard-to-target`, `clipboard-from-target`, without an effect outside the isolated browser (ADR-0013) |

In RDP, `drive-redirection` without a transfer, or the reverse, is refused: ADR-0022 attaches no effect to it, and the approver would believe they are granting something. The printer and the audio, which the bastion does not serve, cannot be requested. The alias `clipboard` of the administration commands does not exist in the API: each direction is requested separately. A function foreign to the protocol gives an invalid request (400).

### 9. API, portal, personal data

- `GET /api/v1/access-requests` and `GET /api/v1/approvals`: `approvals_required`, `approvals` (name, time and word of each person who accepted) and `ticket` per request; `ticket_formats` on the list of one's own. `POST /api/v1/access-requests` accepts `ticket`. `POST /api/v1/approvals/{id}/approve` answers 204 as before; the state is read again in the list. A request already accepted by the person disappears from their list « À valider » (to approve).
- The requester sees « Accords : 1 sur 2, de … » (approvals: 1 of 2, from …); the approver also sees the ticket, the functions and the word of the first person. The requester therefore knows the name of their approvers, as in ADR-0031.
- **Purge** (ADR-0033, § 4): approvals and ticket go with the request.
- **Erasure of an account** (§ 7): ticket removed from the kept requests of the person; reasons of their approvals replaced. Their empty record stays as long as a kept approval designates it. A session on hold retains the account of **each** approver.
- **Export of a person**: their requests with their ticket, the number, the date and the reason of the approvals, without the identity of the others; and their own decisions on the requests of others (`request_decisions`).

### 10. What PR 3 left to PR 15

- The **emergency access**: section 11.
- The **check of the ticket by a webhook**: section 12.

### 11. Emergency access

When nobody can approve, a person opens an access themselves, at once. The approver is replaced by an alert, a recording and a review by someone else.

**Who, on what.** An authorisation rule can carry `emergency_secs` (300 to 14,400 s; `ostena core rule create --emergency-mins`). Absent by default; set at the creation. `[core.approval.emergency]` is also needed in the configuration, absent by default.

- The emergency lifts **the time window of this rule, and nothing else**. Person, group, account, protocol, functions, session duration and file size remain those of the rule. A prohibition always wins (`EMG-E003`). A rule suspended by a review (ADR-0040) no longer offers an emergency.
- An access reserved for emergencies is therefore written as a rule under a very narrow window (a yearly maintenance, for example). No new rule effect: the PDP does not change.
- The person chooses neither the duration nor the functions: the duration is that of the rule, bounded by `max_secs` (1 h by default) and by the end of the rule.

**Opening.** `POST /api/v1/emergency-accesses`: account, protocol, reason (10 to 500 characters), optional ticket.

- **Authentication**: two factors less than **2 minutes** old for a local account, that is one entry for each opening in practice. A session opened by an identity source keeps the common limit of 5 minutes: going again through a provider that is down or slow would be one more obstacle at the worst moment, and the second factor of the bastion is required in both cases.
- In a single transaction: the row `emergency_access`, a rule derived on the person and the account (as for an approval), and the event `emergency.opened`. **No audit record, no access** (`CORE-E010`).
- The derived rule holds only as long as the original rule still covers the person and the account: revocation, exit from a group or suspension cut the session through the new decision of the PDP (30 s at most).
- **Limits**, over 24 rolling hours: 2 per person, 10 for everybody by default (`EMG-E006`, `EMG-E007`), counted under a lock. In the portal, 5 requests then one every 30 s.
- The database itself refuses an opening wider or longer than its rule, a review by the person, a review before the end, a second review, the deletion before the review.

**Alert.** `emergency.opened` and `emergency.review_overdue` are of **critical** severity (OCSF 5, CEF 10) and leave **without waiting for their turn**: they wake up the export, go ahead of the late records, then leave again in their place. The collector therefore receives the same `metadata.uid` twice when the export is late; the proof of completeness does not change (ADR-0012). An unreachable collector does not block the opening: the alert leaves when it comes back. In production, the emergency is refused without a TLS syslog collector, and without `[core.ssh]`, which carries the recordings (`CFG-P040`).

**Trace.** `access.session_opened` and the grants carry `emergency_access`. The history and the audit view mark the session « Urgence » (emergency). The recording is that of any session: if it cannot be written, the session is cut.

**Mandatory review.** Once the access is over (at its term, or before by the person or a holder of `policy`), **another person** with the role `policy` says whether it was justified and what they checked, in at least 10 characters. They have `review_hours` (72 h by default) after the planned end.

- Reminder halfway: `emergency.review_reminder`.
- **Without a review at the deadline, the access is never closed in silence.** `emergency.review_overdue`, critical, is repeated every day until the review. Meanwhile: the person can no longer open an emergency access (`EMG-E008`), their emergency sessions and recordings are not purged, their account cannot be erased, and the way back to schema 40 is refused.
- Why not an automatic closing as "not justified": it would put a verdict that nobody gave in a register that serves as evidence. Why not the suspension of the ordinary rights: the person would be punished for the inaction of others, and a long incident would cut off the on-call staff.
- "Not justified" is a failed result (high severity), without an automatic sanction: revoking or disabling remains a human decision.
- Removing `[core.approval.emergency]` prevents any opening; the reviews due remain due and possible.
- The opening is **not** refused for lack of an active reviewer: the emergency can come from there. The review due and its alerts say so.

**Review of the rights** (ADR-0040): a derived rule does not enter a campaign; a rule that provides for the emergency enters it, but is never reported as dormant, because it almost never serves by nature.

**Personal data.** Purge with the requests, `sessions_days` after the end and never before the review (`purged_emergencies`). Erasure: reason and ticket replaced; review notes replaced at the erasure of the reviewer. Export of a person: their emergency accesses with their review, without the identity of the reviewer, and the reviews that they made. In the portal, the person sees who reviewed their access, and the note.

| Event | Class | Fields |
|---|---|---|
| `access_rule.created` | granting | `emergency_secs` in addition, if the rule provides for it |
| `emergency.opened` | granting, **alert** | `emergency_access`, `user_id`, `account_id`, `account`, `resource`, `protocol`, `functions`, `rule_id`, `valid_until`, `review_due_at`, `ticket_check`, length and fingerprint of the reason and of the ticket |
| `emergency.refused` | best effort | `user_id`, `resource`, `account`, `protocol`, `code` |
| `emergency.ended` | protective | `emergency_access`, `user_id` |
| `emergency.reviewed` | granting | `emergency_access`, `user_id`, `verdict`, `review_due_at`, fingerprint of the note |
| `emergency.review_reminder` | best effort | `emergency_access`, `user_id`, `review_due_at`, `notices` |
| `emergency.review_overdue` | granting (the reminder is counted only if it is written), **alert** | the same |

### 12. Check of the ticket by a webhook

`[core.approval.ticket_webhook]`, absent by default: nothing then leaves the bastion and only the form of the number is checked.

**Question.** One HTTPS `POST` per check, JSON: `version` (1), `id` (random), `time`, `purpose` (`request`, `approval`, `emergency`), `ticket`, `resource`, `account`, `protocol`. The name of the requester is there only with `send_requester = true` (minimisation). Never the reason.

**Answer.** `200`, `{"id":"<the same>","valid":true}` or `false`, nothing else, 4 KiB at most. Any additional field, another identifier, a redirection, another status or an exceeded delay mean "unavailable", never "valid".

**Way out.**

- Scope of ADR-0005: `networks` mandatory, host resolved once, addresses checked then pinned; addresses of the machine and of metadata always refused, in all the modes. No redirection, no proxy, no cookie.
- TLS: frozen profile of the syslog collectors (TLS 1.3, `SecP256r1MLKEM768`, ECDSA P-256), trust in the bundle `ca` alone. **No new cryptographic deviation.** A ticket tool that does not offer this profile goes through a TLS relay of the operations team. Admitting the profile of the directories (classical TLS 1.3, RSA) would be a deviation to be decided by the maintainer.
- The core authenticates itself by HMAC-SHA-256 of the body (`ostena-signature: v1=…`, domain `ostena/ticket-webhook/v1\0`), by client certificate, or both; one of the two is required. Keys read like the other keys of the core. `time` and `id` let the recipient refuse a replay.
- Total delay of 5 s by default (0.5 to 10 s), four questions at a time.

**Effect.**

| Answer | Request | Approval | Emergency |
|---|---|---|---|
| valid | accepted | accepted | opened, `valid` |
| refused | `APR-E017` | `APR-E017` | opened, `refused` |
| unavailable | `APR-E018` | `APR-E018` | opened, `unavailable` |

The question is asked again at each approval: a ticket closed in the meantime no longer opens anything. The failure is **closed** for the requests. The emergency, for its part, does not wait more than 2 s and never depends on the tool: it may be the one that is down. The reviewer sees the answer. A refusal by the tool of a request writes `access_request.ticket_refused` (best effort).

### Codes

| Code | Meaning |
|---|---|
| `APR-E013` | ticket number required for this access (400) |
| `APR-E014` | ticket number that follows no admitted format (400) |
| `APR-E015` | this person has already accepted the request (409) |
| `APR-E016` | ticket required, but no format configured (503) |
| `APR-E017` | the ticket system does not know this ticket for this access (409) |
| `APR-E018` | ticket system unreachable, or answer outside the contract (503) |
| `EMG-E001` | emergency access unknown, or that the caller cannot see (404) |
| `EMG-E002` | unknown account or resource (404) |
| `EMG-E003` | a prohibition applies (403) |
| `EMG-E004` | access already authorised (409) |
| `EMG-E005` | no rule provides for an emergency, or no configuration (403) |
| `EMG-E006`, `EMG-E007` | limit of the person, limit of everybody over 24 hours (429) |
| `EMG-E008` | a previous review of the person is late (409) |
| `EMG-E009` | ticket number that follows no admitted format (400) |
| `EMG-E010` | nobody reviews their own access (403) |
| `EMG-E011` | role `policy` absent, or inactive account (403) |
| `EMG-E012` | already reviewed (409) |
| `EMG-E013` | still open: end it first (409) |
| `EMG-E014` | already over (409) |
| `EMG-E015` | access decision unavailable (503) |

## Alternatives rejected

- **Requirement carried by the rule.** A request without a rule would have none, and several rules outside their window would oblige to choose which one speaks.
- **Requirement chosen by the requester or by the first approver.** The one that it constrains would set it.
- **More than two approvals, or groups of approvers.** No need expressed; the table of the approvals would allow it, at the price of a constraint to raise.
- **Regular expressions** for the tickets. One more dependency in the configuration, and a language far wider than the need.
- **Ticket in clear in the chain.** Useful to the SIEM, but impossible to erase (section 7).
- **Cancel the request when an approver loses their role.** The requester would pay the price without being able to do anything about it; one more approval is enough.

- **Shared backup account** for the emergency. Nobody answers for their acts there, and its secret ages in an envelope.
- **Emergency without a prior rule.** This would be giving the requester the choice of what they open.
- **API key or bearer token** towards the ticket tool. Replayable by anyone who reads it; HMAC and mTLS do not transport the secret.

## Consequences

- No change of the PDP, of the grant, of the agents nor of the path of a session: no added latency.
- With two approvals required, two `policy` accounts other than the requester must be reachable together: plan for at least three holders of the role if one of them also requests accesses.
- A pending request can become more demanding without the requester acting; the portal displays the raised number from the next approval on.
- **Migration 34 is reversible.** The requests already approved receive their approval in the new table. At the return to schema 33, which knows neither a requirement nor a ticket:
  - any pending request that a single approval would then be enough to grant is **cancelled**: those that ask for two, have a ticket, a new function or already an approval, and all the pending ones if a requirement exists;
  - the new functions disappear from the old requests; the rules born of approvals stay as written;
  - the requirements, the tickets and the first approvals are **lost** (`ostena core approval list` before going back). After the return, a new request requires only one approval: schema 33 cannot require two of them.
- The emergency requires that the core, its database and the portal work: it does not replace a fallback procedure outside the bastion for their own failure.
- **Migration 41 is reversible**, except as long as an emergency access awaits its review: the way back is refused. It otherwise deletes the emergency accesses and their reviews (`ostena core emergency list` before); the ordinary rules lose `emergency_secs`.
- **Accepted limits**: no screen nor API to administer the requirements (lifted by [ADR-0068](0068-exigences-et-fermes-dans-le-portail.md)); no requirement per user nor per protocol; no reminder to the approvers nor to the reviewers outside the portal and the SIEM; `emergency_secs` is set on the command line only, and changing a rule requires creating another; a host name without a dot is refused for the webhook (ADR-0005).
