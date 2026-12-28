<!-- source: d57aaf90990c -->
# ADR-0036: Pseudonyms of the audit chain

- **Status**: Proposed
- **Date**: 2026-12-24
- **Complements**: ADR-0012 (audit chain, SIEM export), ADR-0033 (§ 7, erasure of the accounts), ADR-0034 (epochs), ADR-0038 (journal of the vault). Deviation E6 and line R9 of the [M3 plan](../plan-m3.md), line 23 of the [M4 plan](../plan-m4.md).

## Context

The audit chain carried in clear names, sign-in identifiers, DNs, accounts, addresses and reasons. It is sealed: nothing in it can be corrected or erased before a whole epoch is withdrawn. An erased account (ADR-0033) therefore remained named in it, as in each export and in the SIEM.

What is needed at the same time:

- that an erased person can no longer be named from the chain, nor from an export made afterwards;
- that an auditor can still read an export offline, and that a name displayed is proved;
- that the records already written remain valid, without being rewritten.

## Decision

### 1. The chain carries a reference, never the text

A person is in the chain by their **UUID** (`user_id`, or the actor). Any text that designates them, or can designate them, is replaced by a **reference** of 32 bytes:

`HMAC-SHA-256(salt, "ostena/audit-name/v1\0" ‖ person known or not ‖ UUID ‖ text)`

The salt is 32 bytes drawn at random for this text. The salt, the UUID and the text form the **opening**. It stays outside the chain, in the table `audit_name` (migration 45 of the core, migration 8 of the vault).

- **With the opening**, anyone verifies without a key that this text is the one that the core recorded. A text modified in the table can no longer be proved: it is not displayed (`audit.name_altered` in the log of the system; `VLT-E009` on the vault).
- **Without it**, the reference says nothing, not even to someone who guesses the text. Destroying the opening erases the name from all the records and from all the exports at once, without changing a single hash.

A same text about a same person keeps its reference: the events can be correlated. An administrator actor (system account) or peer actor (address) is written `ref:` and 64 hexadecimal digits; an administrator of the portal remains `user:<uuid>`. The port of an address has its own field (`client_port`, `peer_port`), so that an address has only one reference.

The emitters of events need to know nothing: the replacement is done at the single writing point of each chain. `ChainTip::append` refuses an event that still contains a personal text. **An unknown field is personal by default**, and a test requires a decision for each field.

### 2. Inventory of the fields

| Class | Fields | In the chain |
|---|---|---|
| Designates directly | `name`, `display_name`, `directory_dn`, `principal`, `account`; administrator actor | reference |
| Designates indirectly | `client_addr`, `peer_addr`, `source` (address to which a portal session is bound); peer actor | reference, without the port |
| Free text | `reason` | reference |
| Already a keyed fingerprint | `name_hmac`, `command_hmac`, `reason_hmac`, `ticket_hmac` (and the lengths) | unchanged (ADR-0016, ADR-0039) |
| Identifier of a person | `user_id`, `login_session`, `access_session`, `approvers`, `earlier_approvers`, user actor | UUID in clear |
| Machines and inventory | `host`, `resource`, `host_names`, `addresses`, `destination`, `user_group`, `identity_source`, `scim_client`, `scim_group`, `node`… | in clear |
| Words of the product | codes, protocols, modes, roles, versions, fingerprints of keys, dates, counters | in clear |

`name`, `display_name` and `reason` stay in clear only in the events where they name a thing (resource, gateway group, node) or come from a closed list of the product. The list is in `ostena_audit::names`. No event carries a machine name, an e-mail address or a telephone number. The ticket number is in the chain only as a fingerprint.

An opening belongs to a person: the one whom the event concerns for a name, an account or a reason; the one who acts for an address. It belongs to nobody when the event designates no user (system account of an administrator, unknown person, target account created in the inventory).

### 3. Erasure

- **Account erased** (term or `ostena core user erase`): its openings go in the transaction of the erasure. An event left in the queue and written afterwards receives a reference that nothing opens.
- **Epoch withdrawn**: the openings that no more recent record uses go.
- **Rights**: the service can delete only the openings of an erased account (trigger), and can modify no text.
- **Going back to migration 44**: the table is set aside in the schema `ostena_reverted`; coming back up takes it again, minus the accounts erased in the meantime.

### 4. Reading and export

The export contains only references. `ostena core audit export --names <file>` writes alongside a **name directory**: a header line `ostena-audit-names-v1 <chain>`, then `<salt> <UUID or -> <text>` per line.

It is **neither signed nor sealed**, because it does not need to be: each line is proved against the signed chain. It is destroyed on its own, whole or line by line (`grep -v <UUID>`), without touching the evidence. A missing line shows only as an unknown name.

- `ostena audit read <export> [--names <file>]` reads an export offline. A malformed directory is refused (`AUD-E028`).
- `ostena audit verify` does not change and does not ask for the names.
- `ostena audit reconcile` compares the accounts only with `--core-names` and `--vault-names`: the core and the vault each draw their references. Without them, the accounts are counted as "not compared", without changing the exit code. The rest is always compared.
- `ostena audit user-export` and the display of the core resolve the names from the table.

### 5. SIEM

| Setting of `[core.audit]` | What the collector receives |
|---|---|
| none (**default**) | the references alone; a text of an old record is replaced by `masqué` (masked) |
| `siem_pseudonym_key` | in addition, a keyed pseudonym (`ps-…`), the same for a text wherever it is |
| `siem_names = true` | in addition, the names **in clear**; logged at every start (`audit.siem_names`) |

Both settings together are refused (`CFG-V012`). `siem_names` is admitted in production: the organisation may need the names in its security operations centre, and the copy is then to be written in the record of processing activities. The names follow the event (`enrichments` in OCSF, extensions after `OstenaNames` in CEF): the provable part remains the same in the three modes. `verify-siem --names` also compares the names; without the directory, they are counted as not proved.

**Cost of the default**: two people behind a same address have two references. Correlating by address in the SIEM requires one of the two options.

### 6. Earlier records

Nothing is rewritten: they remain valid and verifiable, **and their names remain readable in them, even after the person is erased**, until their epoch is withdrawn. No command closes an epoch: the one that is open at the update closes on its own after `epoch_days`, and it is the last to contain names in clear. Its withdrawal, `audit_days` later, removes the last ones from the database. Lowering `epoch_days` to 1 for the time of one closing brings this term forward. The exports already made are to be erased by the operations team.

### 7. Journal of the vault

Same mechanism, another table. The journal of the vault names above all accounts of records, administrators (`uid:<n>`) and addresses of peers; a person appears there by their UUID only for the viewing of a password. **The service of the vault deletes no opening**: it does not know when the core erases someone. Only the owner of the schema can do it, by hand. The journal of the vault has no epochs.

### 8. Log of the system

A line that concerns a known person carries their UUID, without a name, DN, principal, account or address. The address remains for an unknown one (refused connection, rate limiting), where it is the only useful information. A test reads the logging macros of the core, of the vault and of the binary again.

## Alternatives rejected

- **One encryption key per person, destroyed at the erasure**: same effect, but the encrypted text stays in the chain. The erasure would depend on the destruction of every copy of the key and on the strength of the encryption during the life of the evidence. Giving the names to an auditor would mean giving them keys.
- **An HMAC under a single key**: whoever has the key finds all the names by trial, erased or not. A single person cannot be forgotten.
- **A random number and a signed table**: the chain does not prove the name; the table has to be signed, and signed again at each erasure.
- **The UUID alone, without a reference**: one would lose the trace of a renaming, of the target account, of the address and of the reason, which the investigation needs.

## Consequences

- An erased person can no longer be named from the new records, including in the exports and copies of the chain already made, if the name directory that went with them is destroyed.
- **What remains**:
  - the earlier records (section 6);
  - the UUID, hence the fact that a same person, without a name, acted;
  - the name of a target account registered in the inventory, the system account of an administrator, and what others wrote in a free text, until the epoch is withdrawn;
  - the names of machines, of resources and of groups, if they name a person;
  - the names of the journal of the vault, without an automatic term;
  - the name directories, the SIEM copies with names and the backups, under the responsibility of the operations team. Restoring a backup brings the names back: the erasures made since then have to be done again.
- A database lost without a backup takes the names with it, not the evidence.
- The tools that read a name in an export now require `--names`. The rules of a SIEM based on a name or an address have to be revised, or an option chosen.
- Each record that carries a personal text costs one more write in the same transaction.
- The tests cover the resolution (properties), the absence of a name in every event, the end-to-end erasure, the offline reading, the reconciliation and the SIEM. The name directory is read by the fuzzing target `audit_decode`.
