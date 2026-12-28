<!-- source: 654a62fe3547 -->
# ADR-0034: Epochs of the audit chain

- **Status**: Accepted (the principle, epochs that make it possible to withdraw the expired chain, is that of the M3 plan, GDPR work package, decision of the maintainer of the project of 2026-12-07; detailed choices accepted on 2026-12-22 with the end of milestone M3)
  - PR R4 (milestone M3, GDPR work package, deviation E1): closing, export, withdrawal, verification, migration 25.
- **Date**: 2026-12-07
- **Complements**: ADR-0011 (separate roles of the database), ADR-0012 (audit chain), ADR-0033 (retention and purge)
- **Settles**: the point "Troncature sous la dernière tête" (truncation below the last head) of [points-a-trancher.md](../points-a-trancher.md)

## Context

The audit chain is append only (ADR-0012): nothing ever leaves it. Yet it contains personal data (actors, sources, targets, names of the accounts) and ADR-0033 sets its retention period, `core.retention.audit_days`, without being able to apply it. Constraints:

- the evidence must not weaken: what remains must be verifiable on its own, and a withdrawal must be told apart from a truncation or an alteration;
- the role of the service, `ostena_app`, obtains no right of deletion on the chain (ADR-0011);
- the chain proves the sessions and seals the recordings: it does not disappear before what it proves (`audit_days` at least `recordings_days` and `sessions_days`, ADR-0033), nor as long as a session is on hold for a dispute;
- the export format v1, its verifier and their fuzzing targets are established: a new format would be new code exposed to hostile data.

The question left open by ADR-0012 (truncation below the last head: is a new chain linked to the old one needed?) belongs to the same subject.

## Decision

### 1. An epoch is a segment of the chain

The chain keeps its identifier, its seqs and its head numbers. An epoch is a series of consecutive records: the first begins at seq 1 (`audit.chain_started`), each of the following ones at the record `audit.epoch_started` that follows the closing of the previous one.

**Closing** (by the core, which holds the signing key), in a single transaction under the lock of the chain:

1. check of the segment since the last head, as for any head (ADR-0012);
2. `audit.epoch_closed` at seq C: `epoch` (number), `first_seq` (first seq of the epoch);
3. the **closing head**, signed on the spot, which covers C;
4. `audit.epoch_started` at seq C + 1: `epoch` (next number), `head_no` and `head_hash` of the closing head, `kid` and `p256_public` of the signing key (the key remains announced in each epoch, even when the one that first announced it has been withdrawn).

The three records are granting. The core closes the current epoch as soon as its first record is `core.audit.epoch_days` days old (30 by default, from 1 to 365, `CFG-V012` out of bounds). It looks every hour, and at startup.

**Timestamping**: with `[core.audit.timestamping]`, the core has the closing head timestamped at once, and at each pass as long as it is not (`audit.head_timestamped` for this `head_no`, at the beginning of the next epoch). The token dates the closing by a third party.

### 2. Export of a closed epoch

`ostena core audit export --epoch N --out <file>` writes epoch N alone, in the **unchanged export format v1**: full export for an epoch that begins at seq 1, otherwise partial export anchored on the closing head of epoch N − 1. It ends with the closing head of N. `audit.exported` carries the field `epoch`. No new format, hence no new fuzzing target; the target `audit_verify` also exercises the rules of the epochs and their link.

### 3. Withdrawal under the owner account of the database

`ostena core audit epoch retire N --export <file>`, under the migrations account (`migration_user`, then `ostena_owner`), like `ostena core migrate`. Refused (`CORE-E012`) unless:

- N is the oldest epoch still in the database (the epochs are withdrawn in order);
- epoch N + 1 already has a signed head (the check of the core never anchors on a head whose record has been withdrawn);
- the last record of N is at least `core.retention.audit_days` days old;
- with `[core.audit.timestamping]`, the closing head is timestamped in the chain;
- no record of N names (`access_session`) a session on hold for a dispute (ADR-0033, section 5): the epoch, and hence the following ones, stay as long as the hold exists;
- the file reproduces the epoch **byte for byte**: same header, same anchor, same records and same heads, end frame, nothing after. The export may have been copied outside the bastion beforehand; it is the copy that serves as evidence afterwards.

Then, in one transaction: deletion of the heads that cover a seq lower than C and of the records up to C. The **closing head stays**: it is the anchor of what follows. `audit.epoch_retired` (granting, with the database account as its actor) carries `epoch`, `first_seq`, `last_seq`, `head_no`, `head_count` (heads deleted), `sha256` (of the export compared) and `retention_days`.

**Rights**: the role of the service keeps only `SELECT` and `INSERT`; the core still refuses to start if it obtains more (`CORE-E013`). Migration 25:

- removes the foreign key of `audit_head.record_seq` (the closing head that is kept covers a withdrawn record); the insertion trigger of the heads checks in its place that the record covered exists;
- lets a deletion through only in a transaction that has set `ostena.audit_retire_through` (last seq of the withdrawn epoch), and only below it; `UPDATE` and `TRUNCATE` remain refused. This safeguard stops the owner's mistakes; it does not stop a determined owner, who has always been able to disable a trigger (ADR-0012, ADR-0011).

The core logs `audit.epoch_retirement_due` at each pass as long as the oldest closed epoch has exceeded `audit_days`: the withdrawal is scheduled under the owner account (timer of the operations team), never by the service.

### 4. What remains is verifiable on its own

After a withdrawal, `ostena core audit export` (without an option) and `ostena core audit verify` start from the closing head of the last withdrawn epoch: partial anchored export, verified with the public key, like `--from-head`. The check of the core before each head is unchanged.

### 5. Verification

In an export, the verifier checks (`AUD-E023`):

- that an `audit.epoch_closed` is followed by its closing head, then by `audit.epoch_started` at the next seq, number + 1, which names this head (number and hash);
- that an `audit.epoch_started` appears only after a closing, or as the first record of a partial export, then naming the anchor head;
- that the number and the first seq announced by `audit.epoch_closed` are those of the epoch read, when it is known; and that the fields are well formed.

An export that ends with a closed epoch is not "late": `AUD-W004` (last head old at the time of the export) is not issued for it.

`ostena audit verify e1.ostaud e2.ostaud … --key …` takes several exports in the order of the chain. Each one is verified on its own, then each consecutive pair must follow on: same chain, the first ends with a closed epoch, the second is anchored on its closing head and begins the next epoch. Otherwise `AUD-E023`. The last one can be the current export of the database. An external head (`--head`) is compared with the export that contains its record; `--transcripts` takes the seals and purges of all the exports. The exit code is the most serious of all.

### 6. Truncation below the last head: no new chain

A new chain (new identifier) per epoch, or after a truncation, is rejected:

- it would require a chain column in both tables and in all their queries, two series of seqs that coexist until the withdrawal, and would change what the auditor notes (the chain identifier);
- the epochs give the only legitimate withdrawal, **at the beginning** of the chain, sealed by a signed (and timestamped) head, by the export compared and by `audit.epoch_retired`.

A withdrawal elsewhere remains a break. The truncation of the end below the last head keeps the treatment of ADR-0012: break, acknowledgement accepted once the chain has gone back beyond the seq covered by this head. The point leaves the list of the points to be settled.

## Consequences

- The audit chain has an effective retention period, between `audit_days` and `audit_days` + `epoch_days` (plus the time the operations team takes to run the withdrawal), without the service being able to delete anything.
- A withdrawn epoch exists only in its export: the operations team keeps it outside the bastion as long as it deems necessary, and erases it in turn according to its record of processing activities (copies outside the bastion, deviation E9, PR R7). Its SHA-256 stays in the chain.
- The verification of an epoch alone requires only the public key; the sequence of all the epochs kept is verified in one go.
- A legal hold blocks the withdrawal of its epoch and of the following ones: the chain grows as long as the hold lasts. This is intended: the evidence of a session on hold does not disappear.
- The withdrawal compares the export by reading the epoch once (read-only snapshot) then deletes without holding the lock of the chain, except for writing `audit.epoch_retired`: it does not delay the granting operations.
- New events: `audit.epoch_closed`, `audit.epoch_started`, `audit.epoch_retired` (granting); new field `epoch`; new code `AUD-E023`; new setting `core.audit.epoch_days`; log: `audit.epoch_closed`, `audit.epoch_retired`, `audit.epoch_retirement_due`, `audit.epoch_failed`. No new dependency.
- R9 (pseudonyms in the chain, after M3) will be able to rely on the epochs: the names disappear with the expired epoch.
