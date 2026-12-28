<!-- source: 474d54e43752 -->
# ADR-0033: Retention and purge

- **Status**: Accepted (decision of the maintainer of the project of 2026-12-07: refusal to start in production without retention periods; suggested periods)
  - PR R3 (milestone M3, GDPR work package, deviation E1): `[core.retention]`, `CFG-P034`, purge of the recordings and of the operational tables, `recording.purged` recognised by `ostena audit verify --transcripts`, legal hold, migration 20.
  - PR R4: purge of the audit chain by epochs (ADR-0034), which applies `audit_days`.
  - PR R5b (ADR-0035): the purge also destroys the wrapped key of an encrypted recording, in the transaction of `recording.purged` (`crypto_erased = true`): cryptographic erasure of all the copies of the file.
  - Amendment of 2026-12-22: purge of the access requests (§ 4), migration 30.
  - Amendment of 2026-12-22 (R11, decision of the maintainer of the project): erasure of the accounts (§ 7), `accounts_days`, `ostena core user erase`, factors deleted at the disabling, `user.erased`, `user.factors_erased`, `CFG-W002`, migration 31.
  - Amendment of 2026-12-23 (milestone M4, PR 3, ADR-0039): approvals and ticket of a request (§ 4, 5 and 7), migration 34.
  - Amendment of 2026-12-23 (milestone M4, PR 4, ADR-0040): history of the rights (§ 4 and 7), migration 35.
  - Amendment of 2026-12-24 (milestone M4, PR 17, ADR-0040, section 10): review campaigns and last uses (§ 4 and 7), migration 39.
  - Amendment of 2026-12-24 (milestone M4, PR 13b, ADR-0041): the purge bears on all the files of a resumed recording, and on their states (§ 4), migration 44.
  - Amendment of 2026-12-24 (milestone M4, PR 23, ADR-0036): the erasure also deletes the names of the person behind the audit chain (§ 7), migration 45.
- **Date**: 2026-12-07
- **Complements**: ADR-0011 (separate roles of the database), ADR-0012 (audit chain, append-only storage), ADR-0016 (transcripts), ADR-0023 (RDP recordings)

## Context

A bastion that records the sessions of administrators processes personal data: who connected, from where, when, to which target, and the image or the text of what they did. The GDPR (art. 5(1)(e)) imposes a retention period that is limited and chosen by the controller; art. 25 asks that the product push towards it by default. The assessment of the branch `dev` of 2026-12-01 (deviation E1 of the GDPR work package of the M3 plan) notes:

- no retention period exists in the configuration;
- the transcripts and recordings are never deleted: the manual procedure (`chattr -i` then `rm`) leaves an absence that `ostena audit verify --transcripts` reports as a break (`AUD-E017`);
- the operational tables (`access_session`, `access_grant`, `login_session`, `web_session`, `session_transcript`) are never purged; only the expired SSO flows, assertion replays and device authorisations already were;
- the audit chain is append only, without rotation (dealt with by ADR-0034, epochs).

Constraints: the evidence of integrity must not weaken (a deletion must remain distinguishable from an alteration); the role of the service obtains no right of deletion on the audit chain (ADR-0011, amendment of the separate roles); a session concerned by a dispute must be able to be kept beyond its period.

## Decision

### 1. Configuration

Section `[core.retention]`, four periods in days, **all mandatory** when the section is present: a period is a choice of the controller, never a default value of the product.

| Field | Starting point | Bounds |
|---|---|---|
| `recordings_days` | sealing of the transcript or of the recording | 1 to 1095 |
| `sessions_days` | end of the session (closing, or opening plus maximum duration if it was not closed), expiry of the grant or of the login session | 1 to 1095 |
| `audit_days` | record of the chain | 30 to 3650, and at least `recordings_days` and `sessions_days` |
| `accounts_days` (amendment of 2026-12-22) | disabling of the account (`disabled_at`) | 1 to 3650 |

`audit_days` is at least the longer of the two other periods: the chain proves the sessions and seals the recordings, it must not disappear before what it proves. Out of bounds: `CFG-V012`.

`accounts_days` shorter than `audit_days` is not refused, but reported at each start (`CFG-W002`, `config.warning`): the records of the chain that carry only the UUID of the person can then no longer be linked to a name through the database.

**Production**: without `[core.retention]`, the core refuses to start (`CFG-P034`), like the administration commands that validate the configuration. **Development**: short values (7 days for the recordings, the sessions and the accounts, 30 for the chain), logged and written in the audit (`config.waiver`) at each start.

The operations documentation suggests **180 days** (6 months) for the recordings and **365 days** (1 year) for the journal and the sessions, the upper bound of the recommendation of the CNIL (the French data protection authority) on logging. These are suggestions: the controller sets and justifies its periods in its record of processing activities.

### 2. Purge of the recordings

A task of the core runs every hour (the first time one hour after the start). By batches of 500, in a transaction that takes an advisory lock shared with the holds:

1. each sealed transcript or recording (`sealed` or `incomplete`) whose sealing precedes `now - recordings_days`, and whose session is not on hold, is marked as purged (`purged_at`);
2. for each one that has a file, a **`recording.purged`** record is written in the same transaction (granting): session, size and SHA-256 of the seal, format (`mkv`, absent for asciicast as in `transcript.sealed`), limit (`purged_before`) and period (`retention_days`). It seals the deletion: identifier, fingerprint, date (that of the record);
3. after the commit, the file is removed from the append-only storage: the immutable attribute is lifted (`CAP_LINUX_IMMUTABLE`, already granted to the service to set it), the file deleted, the directory synchronised; `removed_at` is then filled in.

The audit record comes **before** the deletion: a file is never absent without the seal of its removal. A deletion that fails (permissions, file system) leaves the row purged without `removed_at`; the next pass takes the file again (`retention.remove_failed` in the journal in the meantime). A transcript without a file (incomplete, never created) is marked as purged without an audit record: there is nothing to seal.

The player of the portal and the list of the sessions no longer offer a purged recording.

### 3. Offline verification

`ostena audit verify --transcripts` reads the `recording.purged` of the export. A sealed file absent from the directory:

- is **not a break** if a `recording.purged` **later than the seal** names the same session, the same format and the same fingerprint (size and SHA-256); it is counted (« Transcripts purgés à échéance », transcripts purged at the end of their term); if this record is not yet covered by a signed head, `AUD-W010`;
- **remains a break** (`AUD-E017`) without such a record: deleted by hand, or "purged" under another fingerprint or before its seal.

A purged file still present, intact, gives `AUD-W011` (deletion failed or not done yet); altered, it remains `AUD-E018`. A malformed `recording.purged` excuses no absence: it is ignored, and the absence remains `AUD-E017`.

### 4. Purge of the operational tables

In the same pass, by batches, with the same lock, and `retention.purged` (granting, counters of sessions, grants, login sessions and access requests deleted, limit, period) when a batch has deleted something:

1. the **access sessions** finished before `now - sessions_days`, not on hold, whose recording is removed (`removed_at`) or that have none, with their row `session_transcript`;
2. the **grants** expired before the limit that have no session (or no longer have one);
3. the **login sessions** expired before the limit that no longer have a grant, with their session of the portal (`web_session`) and their identity provider flows;
4. the **access requests** (`access_request`, ADR-0031) ended before the limit, with their reasons, their ticket number, all their approvals (`access_request_approval`, ADR-0039) and the rule born of the last one. The end is the refusal, the cancellation, the expiry or, for an approved request, the end of its range. A request stays as long as a grant issued under its rule exists: a session not purged, or on hold, thus keeps the reason that allowed it;
5. the **history of the rights** (`access_history`, ADR-0040): its beginning moves forward to the limit, first instruction of the batch, and the database deletes the memberships, roles, disablings, time zones and requirements ended before (counter `purged_history`). It follows `sessions_days` because its answers cite the requests and the rules of point 4, purged at that term. The rule of an approval never goes before the history no longer covers its range;
6. the **review campaigns** (`review_campaign`, ADR-0040, section 10) closed before the limit, with their lists and their decisions (counter `purged_reviews`). The suspensions that they leave stay with the rule, like the day of the last use (`right_activity`).
7. the **emergency accesses** (`emergency_access`, ADR-0039, section 11) ended before the limit **and reviewed**, with their reason, their ticket, their review and the rule born of the opening, once without a grant (counter `purged_emergencies`). As long as the review is not done, the access, its sessions and their recordings stay, beyond the periods of `[core.retention]`: they are the matter of the review. The daily alert `emergency.review_overdue` bounds this wait in practice.

An access session whose recording is not yet purged (`sessions_days` shorter than `recordings_days`, or core without `[core.ssh]` which cannot remove the file) is kept: the row is the index of the file.

Rights (ADR-0011): migration 20 grants `DELETE` to the role `ostena_app` on `access_session`, `access_grant`, `login_session`, `web_session` and `session_transcript`, which are not the evidence of the sessions (the chain is). Migration 30 adds `access_request` and `access_rule` to them; a trigger refuses the deletion of a rule that was not born of an approval, or whose range is not over: the rules of an administrator are revoked, they are not erased. `audit_record` and `audit_head` keep the insertion only: the purge does not touch them.

### 5. Legal hold

`ostena core retention hold add <session> --reason <reason>`, `hold remove <session> --reason <reason>`, `hold list`. The reason is mandatory (10 to 256 characters, without a control character). An access session on hold keeps its recording, its row, its grant, its login session, the approved request under which it was opened, the account of its user and that of each approver, as long as the hold exists. The addition and the removal write `retention.hold_added` and `retention.hold_removed` (granting, the database account as actor, with the reason); the table `retention_hold` keeps the reason, the time and the author. Putting on hold a session whose recording is already purged is allowed (the rows stay) and the command says so.

The advisory lock shared between the purge and the holds guarantees that a hold committed before a batch is seen by this batch, and that a batch in progress ends before a hold is placed.

### 6. Out of scope

- The audit chain is not purged here: `audit_days` is validated and documented, its purge comes with the epochs (ADR-0034, PR R4), under the owner account of the database.
- The copies outside the bastion (SIEM export, backups, exports `ostena core audit export`) follow their own periods, set by the operations team (deviation E9, PR R7).

### 7. Erasure of the accounts (amendment of 2026-12-22)

Until now, a disabled account kept without limit its record, the hash of its password, its TOTP secret, its WebAuthn keys, its roles, its groups and its rights.

**At the disabling, the factors go.** `ostena core user disable`, the LDAPS synchronisation and the federated sign-in delete the hash of the password, the TOTP secret and the WebAuthn keys in the transaction of the disabling (`user.factors_erased`, field `factors`). An account enabled again by its source no longer has a second factor: its sign-in is refused until a new enrolment. Remaining usable are the second factors that are not in the bastion (RADIUS, strong authentication attested by the provider). The failure counters and the lock stay until the erasure. A disabled account no longer receives either a password or a TOTP.

**Three days of doubt when the source is silent.** The synchronisation disables any account that the directory no longer shows. A search base that was moved, an empty replica, a lost right to read or a group emptied by mistake thus disable everyone at once; someone who can lock accounts in the directory has the same effect. Deleting the factors at once would make this incident irreversible: all the administrators would have to be enrolled again, at the moment when they need the bastion. The rule therefore distinguishes:

| What the source says | Account and sessions | Factors |
|---|---|---|
| account disabled or expired; `ostena core user disable` | disabled, sessions cut at once | deleted in the same transaction |
| account absent, locked, or out of the admitted groups | disabled, sessions cut at once | deleted by the hourly pass **72 hours** later, unless the source shows it again in the meantime |

The 72 hours cover a weekend. During this delay, the account is inactive and its factors are of no use. The hourly pass also deletes the factors of the accounts disabled before migration 31: at once for those of an administrator of the bastion, 72 hours after the migration for those that their source had disabled.

**At the end of the term, or on command, the account is erased.** The hourly pass erases the accounts disabled for more than `accounts_days`; `ostena core user erase <name> --reason <reason>` does it without waiting. In a transaction, under the lock of the purge:

1. the record is reduced to its UUID: name replaced by the UUID, display name « compte effacé » (erased account), source, external identifier, DN and dates erased (`erased_at`);
2. factors, roles, groups, device authorisations, sessions of the portal and identity provider flows are deleted, and so is the reason of revocation of the login sessions;
3. rights, rules and requests are deleted. Those under which a grant still kept was issued stay, revoked; their reasons, and those of the decisions taken by the person, become « motif effacé avec le compte » (reason erased with the account), including those of their approvals and of the approvals of their requests; the ticket number of their requests is removed (migration 34);
4. **`user.erased`** (granting) is written: UUID, origin (`retention` or `command`), never the name.

The empty record exists only because sessions, grants or decisions still kept designate it; it is deleted as soon as nothing does any longer (at the latest with `sessions_days`). The name is free at once: a person with the same name receives a new UUID, without any link to the old account.

**Audit chain** (ADR-0036). The chain carries only references to the names, accounts, addresses and reasons. What opens them for this person is deleted in the same transaction: they can no longer be named from the chain nor from its exports. The records earlier than migration 45 keep their names in clear until their epoch is withdrawn.

**History of the rights** (ADR-0040). The past groups, roles and disablings of the person go in the same transaction. An answer about an earlier instant reports that people may be missing, without saying which.

**Review of the rights** (ADR-0040, section 10). The campaign lines, suspensions, last uses and reports of the person go in the same transaction. Their decisions on the rights of other people keep their UUID until the purge of the campaign; their empty record stays until then. An erased named reviewer does not open the campaign to the others.

**Refusals.** An account is not erased:

- as long as it is active;
- as long as a session on legal hold is theirs, or was opened under a request that they decided or approved;
- as long as its source can still present it as active: it would create it again, active, whereas an administrator had blocked it. The synchronisation notes since when the source has refused it (`source_gone_at`, 72 hours later in case of doubt). A source that is not a synchronised directory (OIDC or SAML provider, source removed from the configuration) says nothing between two sign-ins: its silence for `accounts_days` stands in for it.

**Reason of the command.** Mandatory (10 to 256 characters), it is kept nowhere: the chain has its length and its keyed fingerprint (`reason_hmac`, `kid`), HMAC-SHA-256 under `core.ssh.command_mac_key`, domain `ostena/erasure-reason/v1`, bound to the UUID of the account. The administrator notes it in their record, and the fingerprint makes it possible to verify what they noted. Without `[core.ssh]`, only the length is written.

**Rights** (migration 31): `DELETE` on `app_user`, `user_credential`, `webauthn_credential` and `access_right`, `UPDATE (reason)` on `access_request`, each bounded by a trigger. The role of the service can empty only an account that is disabled and not on hold, deletes only a record already emptied, no longer modifies an emptied record, does not delete the factors of an active account nor the rights of an account that is not erased. The downward migration keeps the emptied records; the upward one recognises them.

**What the erasure does not touch**:

- the audit records earlier than migration 45, which keep the name in clear until their epoch is withdrawn (ADR-0034, ADR-0036);
- the recordings of the sessions, subject to `recordings_days`;
- the names of target accounts (`target_account.name`, `access_grant.account`), which can name a person: they are accounts of the administered systems;
- the free text written by others (reason of a hold, reason and ticket number of a colleague's request);
- the name of the operating system account of an administrator who launched a command (`created_by`, `granted_by`, `revoked_by`);
- the copies outside the bastion (§ 6).

## Consequences

- A deployment in production does not start without chosen periods; an update requires adding the section before `ostena core run` (and before `ostena core migrate`, which validates the same configuration).
- The recordings disappear from the disk at the end of their term without weakening the verification: the absence of a purged file is proved by the chain, that of a file deleted by hand remains a break.
- The role of the service can delete operational rows: a compromised account of the service could erase sessions from these tables, but not their records `access.session_opened`, `transcript.sealed` nor `recording.purged` of the chain, nor bypass the granting record written before each removal of a file.
- The hourly pass is bounded (batches of 500, one transaction per batch); it does not touch the paths of the sessions and adds no latency.
- New events: `recording.purged`, `retention.purged`, `retention.hold_added`, `retention.hold_removed`; new codes: `CFG-P034`, `AUD-W010`, `AUD-W011`.
- Amendment of 2026-12-22: `accounts_days` is mandatory; an update adds it to `[core.retention]` **before** `ostena core migrate`, otherwise the configuration is refused. The first pass after the update deletes the factors of the accounts already disabled and erases those that have been for more than `accounts_days`. A person disabled then enabled again enrols again. New events: `user.factors_erased` (protective at the disabling, granting in the hourly pass), `user.erased`; new code: `CFG-W002`.
