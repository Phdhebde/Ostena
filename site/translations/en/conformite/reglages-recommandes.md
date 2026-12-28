<!-- source: 215595d35fab -->
# Recommended settings for data protection

> This is not legal advice (see the [README](README.md)). The values proposed are suggestions: the controller sets and justifies its own in its [record of processing activities](registre-des-traitements.md). Each setting cited exists in the configuration of the core of the `dev` branch of 2026-12-22; the complete reference is the [core installation](../exploitation/core-installation.md).

## Summary

| Subject | Setting or command | By default in production | Recommendation |
|---|---|---|---|
| Periods | `[core.retention]` | **refusal to start without it** (`CFG-P034`) | 180 / 365 / 365 / 365 days, justified |
| Epochs of the chain | `core.audit.epoch_days` | 30 days | keep 30; withdrawal timer under the owner account |
| Encryption of the recordings | `core.ssh.recording_key` | **refusal to start without it** (`CFG-P035`) | systemd credential bound to the TPM, escrow copy |
| Encryption of the volumes | LUKS2 on `/var/lib/ostena` and PostgreSQL | instruction, not checked by the core | mandatory |
| Information | `[core.notice]` | template text, warning `CFG-W001` | customised, without a blank |
| SIEM export | `core.audit.siem_pseudonym_key`, `core.audit.siem_names` | no name to the SIEM, references only | keep the default; the key if the SIEM must correlate by address or by account; `siem_names` only if justified in the record of processing activities |
| Search in other people's sessions | reason `reason`; `[core.search] enabled` | **reason always required**; search active, to be turned off if the DPIA does not justify it | periodic review of the `recording.searched` |
| Replay of someone else's session | reason `reason` (10 to 256 characters) | **always required** (`WEB-E013`) | periodic review of the `recording.viewed` |
| Right of access | `ostena audit user-export` | `audit` role only | written answer procedure |
| Separation of the roles | `core.admin.allow_role_cumulation` | `false` | leave `false` |
| Departure of a person | `ostena core user disable`, then `accounts_days` or `ostena core user erase` | factors deleted when the account is disabled, account erased at the term | disable on the day of the departure |
| Legal hold for a dispute | `ostena core retention hold add/remove/list` | — | on a written decision, precise reason |

## 1. Retention periods: `[core.retention]`

```toml
[core.retention]
recordings_days = 180   # transcripts and recordings, after they are sealed (1 to 1095)
sessions_days = 365     # access sessions, grants, connections, access requests, history of the rights (1 to 1095)
audit_days = 365        # audit chain (30 to 3650, at least the two above)
accounts_days = 365     # accounts, after they are disabled (1 to 3650)
```

- The four fields are mandatory as soon as the section exists; out of bounds, or `audit_days` shorter than `recordings_days` or `sessions_days`: `CFG-V012`. Without the section, the core refuses to start in production (`CFG-P034`), and so does `ostena core migrate`.
- 180 days for the recordings: this is the most intrusive data; 6 months cover the detection of an incident and its investigation. 365 days for the chain and the sessions: upper bound of the CNIL's recommendation on logging. Shortening `recordings_days` is the most effective measure to reduce the risk.
- 365 days for the accounts, like the chain: as long as it keeps records of a person, the database links their UUID to their name. If it is shorter, the difference is reported at startup (`CFG-W002`) without being refused.
- The purge runs every hour: `recording.purged` seals each deletion, then the file is removed; `retention.purged` counts the rows deleted. A session whose recording has not been purged yet is kept. A finished access request goes with its reasons and the rule born from its approval.
- Verification: `ostena audit verify --transcripts` recognises the purged files (counted, without an error).

## 2. Epochs of the audit chain (R4)

`core.audit.epoch_days` (30 by default, from 1 to 365) divides the chain. A closed epoch whose last record is more than `audit_days` days old is exported, then withdrawn under the **owner account** of the database, never by the service ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)):

```bash
sudo -u ostena ostena core audit epoch list --config /etc/ostena/ostena.toml
sudo -u ostena ostena core audit export --config /etc/ostena/ostena.toml --epoch 3 --out /var/lib/ostena/epoque-3.ostaud
ostena audit verify epoque-3.ostaud --key audit.pub
sudo -u ostena_admin ostena core audit epoch retire 3 --export /var/lib/ostena/epoque-3.ostaud --config /etc/ostena/ostena.toml
```

- The core logs `audit.epoch_retirement_due` as long as an epoch is waiting: plan a systemd timer (export by the service, withdrawal by the owner).
- The withdrawal is refused (`CORE-E012`) if the epoch names a session on hold, if it is not the oldest one, or if the export differs from the database.
- The withdrawn export becomes the only copy: set its retention period outside the bastion and erase it at its term ([retention outside the product](conservation-hors-produit.md)). It is also through the epochs that the names in clear written in the chain before migration 45 disappear (the later records no longer carry any, [ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)).
- Complete procedure: [audit verification](../exploitation/audit-verification.md#epochs-of-the-chain).

## 3. Encryption (R5)

- **Recordings**: `[core.ssh] recording_key = { credential = "recording.key" }`, 32 random bytes, encrypted systemd credential bound to the TPM. Mandatory in production (`CFG-P035`). The file in mode 0600 is tolerated until 2027-04-30 (`CFG-P011`, then `CFG-P012`). Rotation: new key in `recording_key`, the old one in `recording_previous_keys` (read only).
- **Escrow**: losing the master key means losing all the recordings that it wraps; a credential bound to the TPM disappears with the motherboard. Make an escrow copy outside the bastion, under seal, before encrypting the credential ([ADR-0035](../adr/0035-chiffrement-des-enregistrements.md), consequences).
- **Volumes**: LUKS2 for `/var/lib/ostena` and the data directory of PostgreSQL; check with `lsblk` and `cryptsetup status` ([core installation](../exploitation/core-installation.md#encryption-at-rest-and-backups)).
- **Backups**: encrypted before leaving the machine. Their retention period bounds the real time of the cryptographic erasure: a backup of the database older than a purge, with the master key, still makes it possible to read the copies of the purged file. Align it with `recordings_days` or document the deviation.

## 4. Pseudonymisation of the SIEM export (R8b)

Without a setting, the collectors of `[[audit.outputs]]` receive no name: the UUID of the people and references that only the bastion opens ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)). An address shared by two people has two references there. To correlate by address, by account or by name without sending them, set:

```toml
[core.audit]
siem_pseudonym_key = { credential = "siem-pseudonym.key" }
```

```bash
sudo ostena ca key new-mac --out siem-pseudonym.key
sudo systemd-creds encrypt --with-key=tpm2 --name=siem-pseudonym.key siem-pseudonym.key /etc/ostena/ca/siem-pseudonym.key.cred
```

The collectors then receive, in addition, `ps-` followed by 32 hexadecimal digits for the fields `name`, `display_name`, `directory_dn`, `principal`, `account`, `reason`, the address of `client_addr`, `peer_addr` and `source` (port removed) and the actor of an administrator or of a peer (`ostena_audit::siem::PSEUDONYMIZED_TEXT`, `PSEUDONYMIZED_ADDRESS`). The key is distinct from the key of the commands (`CFG-V016`) and does not leave the core. The chain itself does not change.

`siem_names = true` sends the names **in clear** in place of the pseudonyms. The core logs it at every start (`audit.siem_names`); both settings together are refused (`CFG-V012`). A name received by the SIEM stays there after the account is erased.

What remains, and what it implies for the SIEM: [retention outside the product](conservation-hors-produit.md#siem-export).

## 5. Replay reason (R8a)

Nothing to set: the `audit` role that replays another user's session must give a reason (`?reason=…`, 10 to 256 characters, without a control character), written **in clear** in `recording.viewed` with the role and the address of the machine. Without a reason: `WEB-E013`, nothing is read or written. The person finds these viewings in the export of their data.

Organisational recommendations: a reason that refers to a file (number of an incident, of a ticket, of the person's request) rather than to a name; a periodic review of the `recording.viewed` by the DPO or the CISO (in the verified export: `ostena audit verify … --json`, or in the SIEM).

## 6. Right of access: export per person (R6)

```bash
ostena login                                                   # account with the audit role
ostena audit user-export jdupont --out jdupont-2026-12-08.json # source/name for a directory account
ostena audit user-export jdupont --out jdupont.json --since 2026-06-01   # long history
```

- Format `ostena-user-export/1` (JSON): record, presence of the factors (never a secret), WebAuthn keys without the public key, roles, groups, rights, rules, access requests, sessions, seals of the recordings, events of the chain in the OCSF format. Answer an access request **before** erasing the account: an erased account no longer has a name, and its export is no longer possible. The content of the recordings is not in it: the person watches them with an auditor, in the portal.
- File in mode 0600, never overwritten; its SHA-256 is kept in the chain (`user.data_exported`), written before the document leaves. 32 MiB at most (`AUTH-E011`).
- The purged data and the withdrawn epochs are no longer in it: for the latter, search in the export of the epoch kept outside the bastion.
- Send the document through a safe channel, then delete the working copy. Details: [audit verification](../exploitation/audit-verification.md#data-of-a-person-right-of-access).

## 7. Information: `[core.notice]` (R1)

Customise the notice ([template texts](information-des-personnes.md)); the log of the core must no longer show `CFG-W001` at startup. The periods written must be those of § 1.

For native RDP, prefer the RD Gateway (`[core.rdp_files] mode = "gateway"`) to the direct door: it is the only one that displays the notice in the client ([details](information-des-personnes.md#where-it-is-displayed)).

## 8. Roles and authorisations

- Leave `core.admin.allow_role_cumulation = false`: the `audit` role stays separate from the roles that grant accesses (`admin`, `policy`). A waiver given for a single account (portal, or `role-grant --despite-advice`) is written in the audit and recalled at every start: prefer it to the option, which applies to everyone. In production, the option requires a justification (`role_cumulation_justification`, `CFG-P023`) and is logged at each use (`admin.role_cumulation_used`).
- Limit the number of accounts of the `audit` role; give it with `ostena core user role-grant <account> audit` and withdraw it at the departure.
- Unknown identifiers of refused sign-ins: only the length and a fingerprint are kept; an auditor can check a given name with `ostena audit hmac` (logged by `audit.name_hmac_computed`).

## 9. Legal hold for a dispute

```bash
sudo -u ostena ostena core retention hold add <session> --reason "file no. …, request of the legal department"
sudo -u ostena ostena core retention hold list
sudo -u ostena ostena core retention hold remove <session> --reason "closing of file no. … on …"
```

Reason of 10 to 256 characters, written in the chain (`retention.hold_added`, `retention.hold_removed`). A hold also blocks the withdrawal of the epoch that names the session, and of the following ones: lift it as soon as it no longer has a purpose.

## 10. Departure of an administrator

1. **On the day of the departure**, disable the person in the directory, or with `ostena core user disable <name>` for a local account. Their sessions are revoked, their password, their TOTP secret and their WebAuthn keys deleted.
2. **Nothing else to do**: `accounts_days` days later, the purge erases the account (`user.erased`).
3. **On a request for erasure** (Art. 17), without waiting for the term, run `ostena core user erase <name> --reason "<reason>"` ([complete command](../exploitation/core-installation.md#erasing-accounts)). Write the reason and the date in your own register: the bastion keeps only the fingerprint of them.

The erasure is refused for an active account, an account linked to a session on hold, or an account that its source still presents: first remove it from the directory. The names of the person behind the audit chain go with the account; also erase them from the name directories kept apart ([how](conservation-hors-produit.md#exports-of-the-chain-and-withdrawn-epochs)). What remains afterwards is described in the [known limits](inventaire-des-donnees.md#known-limits).
