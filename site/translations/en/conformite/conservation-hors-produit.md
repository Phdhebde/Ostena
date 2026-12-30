<!-- source: 7b85628a5dd8 -->
# Retention outside the product: SIEM, exports, backups, logs

> This is not legal advice (see the [README](README.md)). Answers deviation E9 of the GDPR work package of the [M3 plan](../plan-m3.md): what leaves the bastion is no longer subject to `[core.retention]`; the organisation sets and applies its own periods, and writes them in its [record of processing activities](registre-des-traitements.md).

The bastion purges what it keeps ([ADR-0033](../adr/0033-conservation-et-purge.md)) and withdraws its chain by epochs ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)). It can erase nothing of what has been copied elsewhere. Inventory of the copies, and proposed rule for each:

| Copy | Produced by | Content | Proposed period | Protection |
|---|---|---|---|---|
| SIEM | `[[audit.outputs]]`, as events happen | each record of the chain, in OCSF or in CEF, without the names by default | `audit_days` at most | default setting or `siem_pseudonym_key`; access control of the SIEM |
| Alerts | destinations of the page **Alerts**, when something is waiting | what is waiting and the time, without a name nor a machine by default; with the option that says who and where, the name of the person and of the machine | that of the mail system or of the service chosen | leave the option off; prefer an internal relay or tool ([Alerts](../exploitation/alertes.md)) |
| Exports of the chain | `ostena core audit export --out`, `ostena vault audit export --out` | the whole chain or one epoch: UUIDs and references, without names (except records older than migration 45) | withdrawn epochs: period of the evidence `[[to be set]]`; working exports: deleted after verification | file 0600; encrypted storage |
| Name directories | `--names` of the same commands | names, accounts, addresses and reasons behind the references | **as short as possible**, and before the export | file 0600; encrypted storage, apart from the export |
| Exports per person | `ostena audit user-export --out` | all the data of a person | the time of the answer, then deletion of the working copy | file 0600; safe channel |
| Recordings taken away | replay in the portal by the `audit` role | original in clear (asciicast, Matroska) | the time of the investigation | the responsibility of whoever takes it away |
| Backups | tool of the organisation | database (including wrapped keys) and `/var/lib/ostena` | aligned with `recordings_days`, or documented deviation | encrypted before leaving the machine |
| Heads of the chain | `ostena core audit head` and copies | fingerprints, numbers, dates; no personal data | period of the evidence | not secret |
| System logs | journald of the core, of the vault and of the agents | technical events: UUIDs of the known people, addresses of the refused connections | `[[for example 30 days]]` | rights of the system |

## SIEM export

### What is sent

With `[[audit.outputs]]`, **each** record of the chain goes to the collector, in syslog over TLS (RFC 5425), one OCSF or CEF event per record, all the fields of the record under `unmapped` ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), "Export syslog TLS en OCSF"). Three settings ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)):

| `[core.audit]` | What the SIEM knows about a person |
|---|---|
| nothing (**default**) | their UUID and references that cannot be read outside the bastion |
| `siem_pseudonym_key` | in addition, a keyed pseudonym per name, account, address or reason: correlation is possible |
| `siem_names = true` | the names, addresses, accounts and reasons **in clear**. They stay there after the account is erased: write this copy and its period in the record of processing activities |

A record older than migration 45 that is still sent (new collector, resumption) has its texts replaced by `masqué` (masked), unless the option is set. **What the SIEM received before the update stays there**: to be purged in the SIEM.

### Pseudonymisation (R8b)

With `core.audit.siem_pseudonym_key` ([setting](reglages-recommandes.md#4-pseudonymisation-of-the-siem-export-r8b)), the core adds to what it sends, and only there, a pseudonym `ps-` and 32 hexadecimal digits (HMAC-SHA-256 under this key, domain of its own) for:

- the text fields `name`, `display_name`, `directory_dn`, `principal`, `account`, `reason`;
- the address of the fields `client_addr` and `peer_addr` (the port is removed: an address keeps one pseudonym);
- the actor of an administrator (system account) or of a peer (address).

**What stays in clear** in the SIEM: the technical identifiers (UUIDs of the users, login and access sessions, agents, resources), the names of the targets (`resource`, `host`), the identity source (`source`, `identity_source`), the dates, protocols, results and codes. The UUIDs can be resolved only on the bastion, as long as the account has not been erased (`accounts_days` after it was disabled); the fingerprints already present in the chain (`command_hmac`, `name_hmac`, `reason_hmac`) remain fingerprints. A same text gives the same pseudonym in all the fields: correlation remains possible in the SIEM. Only the bastion, which holds the key, can say which text hides behind a pseudonym, by computing again that of a given text.

They are therefore **pseudonymised, not anonymous** data: they remain personal data within the meaning of the GDPR and must appear in the record of processing activities.

Changing the key changes all the pseudonyms: the events before and after can no longer be correlated by them. A periodic rotation `[[for example yearly]]` limits the time during which a profile can be rebuilt in the SIEM.

### Retention period in the SIEM

Recommendations:

1. **Do not exceed `audit_days`** for the events of the bastion, unless there is a written justification (for example a sector-specific obligation to keep logs); set the retention of the index or of the source in the SIEM itself.
2. **Restrict the access** to the events of the bastion to the analysts of the security operations centre; the SIEM must not become a roundabout access to the data that only the `audit` role can see on the bastion.
3. Check that the SIEM does not **re-identify** the pseudonyms by joining them with other sources (directory, logs of the machines) beyond the needs of an investigation.
4. If the SIEM is hosted or run by a third party: processing contract (Art. 28), location, transfers.
5. The SIEM is for correlation and alerting; **the evidence remains the chain** and its heads ([audit verification](../exploitation/audit-verification.md)). Long retention "for evidence" is done by the epoch exports, not by the SIEM.

## Exports of the chain and withdrawn epochs

A withdrawn epoch exists only in its export (`ostena core audit export --epoch N`), compared byte for byte before the withdrawal; its SHA-256 stays in the chain (`audit.epoch_retired`). This export contains no name, except those of the records older than migration 45. The withdrawal also deletes from the database the names that this epoch alone used: if it must be possible to read it with them, export it with `--names` beforehand. Set its period according to the purpose of evidence `[[for example the limitation period of the actions that the trace must make it possible to prove]]`, keep it encrypted outside the bastion, and erase it at its term. The working exports (one-off verification) are deleted once verified.

**Name directories.** Keep them apart from the exports, and destroy them first: the export remains complete evidence, without names. When a person is erased from the bastion, also erase them from the directories kept, by their UUID (`user.erased`):

```bash
grep -v ' <UUID> ' names.txt > names-redacted.txt   # then destroy names.txt
```

The other lines remain valid: each one is proved on its own against the export.

## Backups

The purge destroys the wrapped key of a recording (cryptographic erasure, [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md), § 4): the copies of the file in the backups of `/var/lib/ostena` become unreadable at once. On the other hand, a **backup of the database** older than the purge still contains the wrapped key and, with the master key, makes these copies readable. The retention period of the backups of the database is therefore the real time of the erasure: align it with `recordings_days`, or write the deviation in the record of processing activities. The same backups contain the purged rows of the database (sessions, grants), the erased accounts and the audit chain before its epochs were withdrawn. **Restoring a backup brings back the accounts erased since then**: the purge erases again those whose term has passed, but an erasure made by `ostena core user erase` before the term has to be done again. Keep the list of them (UUID, date) in your own register. A backup of the database also contains the names of the chain (`audit_name`): as long as it exists, a person erased since then can still be named by whoever restores it. The same goes for the vault.

## System logs

The core and the agents write a technical log (journald on Linux, event log on Windows). That of the core and of the vault designates a known person by their UUID alone; it keeps the address of the connections refused or limited. That of an agent can carry the address of the machine and the account name presented to the RD Gateway. The logs written before the update still contain sign-in identifiers. This log is not purged by the bastion: bound it in the configuration of the system (for example `MaxRetentionSec=` in `journald.conf`) `[[period chosen]]`, and do not forward it to a collector without writing it in the record of processing activities.
