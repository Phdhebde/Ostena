<!-- source: fa4eb436441b -->
# Data protection impact assessment (DPIA) template: Ostena administration bastion

> Pre-filled template, structured like the CNIL's PIA tool (context, fundamental principles, risks, validation) so that it can be copied into this tool or into the organisation's own template. This is not legal advice (see the [README](README.md)). The mentions `[[…]]` are to be completed; the levels of severity and likelihood proposed are starting points to be discussed again with the DPO, the CISO and the representatives of the people concerned.

## 1. Context

### 1.1 Overview

**Processing**: control, traceability and recording of the administration accesses to the information systems by the Ostena bastion (entry of the [record of processing activities](registre-des-traitements.md)).

**Controller**: `[[organisation]]`. **Processors**: `[[managed service provider, host of the SIEM]]`.

**What is at stake**: the administration accounts open access to the most sensitive systems; their compromise or their abuse has serious consequences for the organisation and for the people whose data the administered systems process. The bastion reduces this risk (named accesses, limited in time, logged), but is itself a **system that monitors the activity of the administrators**, which records what they see and do.

**Reference texts**: GDPR (Art. 5, 6, 13, 15, 25, 30, 32, 35); French Labour Code (L1121-1: restrictions proportionate to the aim pursued; L1222-4: prior information of the employee; L2312-38: information and consultation of the works council on the means of monitoring the activity); recommendations of the CNIL on logging (retention of 6 months to 1 year) and on the monitoring of employees; `[[security policy of the organisation, sector-specific obligations]]`.

### 1.2 Data, processes and supporting assets

**Data**: see the [inventory](inventaire-des-donnees.md) (identity, authentication, connections, content of the sessions, audit journal).

**Life cycle**:

1. **Collection**: creation of the account (administrator, or synchronisation of an LDAPS directory, or first sign-in through an OIDC/SAML provider, or SCIM announcement of this provider); sign-in (`ostena login` or portal), with the address of the machine; access request if any, with a reason; opening of the session by the gateway agent.
2. **Recording**: the agent captures the screen (RDP, VNC), the output of the terminal (SSH) or the journal of the requests (web) and sends it to the core through the mTLS tunnel, without writing anything on its disk; the core encrypts and writes the file append only, then seals it in the audit chain.
3. **Viewing**: the person replays their own sessions; the `audit` role replays any session (mandatory reason for someone else's, logged in `recording.viewed`) and reads the chain. A search by words in what the SSH and web sessions displayed follows the same rules: one's own sessions, or all of them for the `audit` role with a reason (`recording.searched`, and `recording.excerpt_shown` for each session of someone else shown).
4. **Copies**: SIEM export as events happen; exports of the chain and of the epochs; export per person; backups.
5. **Erasure**: hourly purge at the term of `[core.retention]`, sealed (`recording.purged`, `retention.purged`); withdrawal of the expired epochs of the chain by the owner of the database (`audit.epoch_retired`).

**Supporting assets**: Linux server of the core (`[[name, location]]`) with PostgreSQL and the directory `/var/lib/ostena`; Windows Server or Debian gateway agents (`[[list]]`); administration machines (SSH, RDP, VNC client, browser); SIEM `[[…]]`; backup media `[[…]]`; escrow copy of the master key of the recordings `[[place]]`.

## 2. Fundamental principles

### 2.1 Proportionality and necessity

| Question | Proposed answer | To be completed |
|---|---|---|
| Specified, explicit and legitimate purposes? | Security of the administration of the information system: access control, traceability, investigation after an incident, evidence (F1 to F4). No assessment of productivity. | `[[exclusions written in the charter]]` |
| Legal basis? | Legitimate interest (Art. 6(1)(f)) in securing the information system, security obligation (Art. 32); legal obligation (Art. 6(1)(c)) where applicable. | `[[balancing: interest of the organisation, reasonable expectations of the administrators, safeguards below]]` |
| Adequate, relevant and limited data? | Reduced model: no e-mail address or telephone number; no keystroke, no keyboard or mouse input, nor their instants; SSH commands and unknown identifiers as an HMAC fingerprint in the chain; content of the files transferred and bodies of the web requests not recorded. | `[[must all the protocols and all the targets be recorded? The rights and rules can limit access, not turn off the recording]]` |
| Accurate data, kept up to date? | Accounts synchronised with the directory (renaming followed, deletion = disabling, then erasure after `accounts_days`); timestamping by the core, heads timestamped by RFC 3161 as an option. | `[[procedure for the departure of an administrator]]` |
| Retention periods? | Mandatory in production (`CFG-P034`); suggestions of 180 days for the recordings, 365 for the sessions, the chain and the disabled accounts; automatic and sealed purge; authentication factors deleted when the account is disabled; justified legal hold. | `[[periods chosen and justification]]`; what remains after an account is erased ([known limits](inventaire-des-donnees.md#known-limits)) |

### 2.2 Measures protecting the rights of the people

| Question | Proposed answer | To be completed |
|---|---|---|
| Information of the people? | Notice `[core.notice]` on the sign-in page of the portal, in the native SSH banner and through the RD Gateway, warning `CFG-W001` as long as the template has not been customised; screens of the portal: "The screen is recorded, not the keyboard nor the mouse." Full notice and note to the works council: [template texts](information-des-personnes.md), [works council note](note-cse.md). | Native RDP and VNC accesses: no notice displayed by the bastion, `[[information by the charter or an internal memo]]` |
| Consent? | Not applicable (basis other than consent). | — |
| Right of access and to portability? | `ostena audit user-export`: record, roles, rights, requests, sessions, seals of the recordings, events of the chain, in JSON format; logged (`user.data_exported`). Viewing of the recordings with an auditor. | `[[time limit and channel for the answer]]` |
| Right to rectification and erasure? | Rectification in the identity source; erasure at the term. The audit chain and the recordings, sealed evidence, are not rectified; the erasure of the account removes the person's names from the chain. | `[[justification of the refusals of early erasure]]`; no deletion of an account in the product |
| Right to restriction and to object? | Legal hold (retention); no technical objection to the recording of a session. | `[[procedure]]` |
| Processors? | None by the publisher of the software. | `[[Art. 28 contracts: managed service provider, SIEM]]` |
| Transfers outside the EU? | None by the software. | `[[SIEM, backups]]` |

## 3. Risks

### 3.1 Existing or planned measures

| Measure | Description | Reference |
|---|---|---|
| Encryption of the recordings | AES-256-GCM in chunks, one key per recording wrapped by the master key `core.ssh.recording_key` (systemd credential bound to the TPM); a copied or backed-up file cannot be read without the database and the key; mandatory in production (`CFG-P035`) | [ADR-0035](../adr/0035-chiffrement-des-enregistrements.md) |
| Cryptographic erasure | the purge destroys the wrapped key in the transaction of `recording.purged` (`crypto_erased = true`) | ADR-0035, § 4 |
| Encryption of the volumes and backups | LUKS2 for `/var/lib/ostena` and PostgreSQL; backups encrypted before leaving the machine | [core installation](../exploitation/core-installation.md#encryption-at-rest-and-backups) |
| Logical access control | two factors; sessions of 8 h at most, bound to the source in the portal; roles `admin`, `policy`, `audit` separate; viewing of someone else's session reserved for `audit`, mandatory reason of 10 to 256 characters (`WEB-E013` without it) | [ADR-0022](../adr/0022-pdp-et-roles-d-administration.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md) § 7 |
| Traceability of the viewings | `recording.viewed` (a condition: nothing is served without it), `user.data_exported`, `audit.name_hmac_computed`, `audit.exported` | [ADR-0012](../adr/0012-chaine-d-audit-du-core.md) |
| Integrity of the evidence | HMAC chain, heads signed in ECDSA P-256, RFC 3161 timestamping, append-only then immutable storage, offline verification without a secret | ADR-0012, [audit verification](../exploitation/audit-verification.md) |
| Minimisation in the chain | commands, unknown identifiers, reasons of the requests as HMAC; names, accounts, addresses and reasons by reference, names in a separate table, erased with the account | [ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md) |
| Pseudonymisation of the SIEM | no name sent by default; `core.audit.siem_pseudonym_key` adds keyed pseudonyms, `core.audit.siem_names` the names in clear `[[setting chosen]]` | [retention outside the product](conservation-hors-produit.md) |
| Periods and purge | `[core.retention]`, hourly purge, epochs of the chain withdrawn under the owner account, never by the service | [ADR-0033](../adr/0033-conservation-et-purge.md), [ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md) |
| Partitioning | the service has no right of deletion on the chain; the agent has neither a database nor a recording on disk; no outgoing connection other than to the administered targets, the identity sources, the timestamping authority and the SIEM configured | [ADR-0011](../adr/0011-socle-du-core-et-postgresql.md) |
| Organisational measures | `[[administration charter, authorisation of the auditors, periodic review of the viewings, departure procedure, escrow of the master key]]` | — |

### 3.2 Illegitimate access to data

| Item | Proposal |
|---|---|
| Impacts on the people | exposure of the detailed professional activity of an administrator (times, targets, screens); misuse for disciplinary ends outside the purpose; exposure of the data of third parties and of the secrets displayed on the screen |
| Threats | auditor or system administrator who views without a legitimate reason; search by words used to monitor a person rather than to investigate an incident; theft of the disk or of a backup; copy of the files on the running machine; SIEM with wide rights or kept for a long time; export per person or recording taken away then badly protected |
| Risk sources | authorised internal staff (auditor, system administrator, managed service provider); attacker who has compromised the core or the SIEM |
| Measures | encryption per recording and LUKS; search index without words in clear, `[core.search] enabled = false` to do without it; separate roles; mandatory and logged reason; pseudonymisation of the SIEM; review of the `recording.viewed` and `recording.searched` |
| Residual risk | the system administrator of the core, who holds the master key on the running machine, can read the recordings (ADR-0035, consequences); names in clear in the audit records older than migration 45, until their epoch is withdrawn; journal of the vault without an automatic term |
| Severity | `[[proposal: significant]]` |
| Likelihood | `[[proposal: limited, with the measures]]` |

### 3.3 Unwanted modification of data

| Item | Proposal |
|---|---|
| Impacts on the people | an action wrongly attributed to an administrator; disappearance of evidence in their favour |
| Threats | alteration of a recording or of an event by a privileged account; manual deletion of a file |
| Risk sources | administrator of the system or of the database; attacker |
| Measures | seal of each recording in the chain; HMAC chain, signed and timestamped heads kept outside the bastion; a deleted or altered file is a break (`AUD-E017`, `AUD-E018`); a legitimate purge is proved by `recording.purged` |
| Residual risk | a determined owner of the database can turn off the triggers (ADR-0012): the break remains detectable through the heads kept outside the bastion |
| Severity | `[[proposal: significant]]` |
| Likelihood | `[[proposal: negligible to limited]]` |

### 3.4 Disappearance of data

| Item | Proposal |
|---|---|
| Impacts on the people | impossible to prove that an action was not done; impossible to answer an access request |
| Threats | loss of the master key (credential bound to the TPM, disappears with the motherboard); disk failure; purge too short |
| Measures | escrow copy of the master key outside the bastion, under seal; encrypted backups; legal hold; epochs exported before withdrawal, compared byte for byte |
| Residual risk | without escrow, a hardware failure amounts to an erasure of the recordings |
| Severity | `[[proposal: limited]]` |
| Likelihood | `[[proposal: limited]]` |

### 3.5 Overview of the risks

`[[Severity × likelihood map of the PIA tool, after the measures.]]`

## 4. Validation

### 4.1 Action plan

| Action | Person in charge | Deadline |
|---|---|---|
| Customise `[core.notice]` (no blank `[[…]]`, `CFG-W001` missing from the log) | `[[…]]` | before going into service |
| Inform and consult the works council ([note](note-cse.md)) | `[[…]]` | before going into service |
| Set and justify `[core.retention]` | `[[…]]` | before going into service |
| Choose what the SIEM receives (`siem_pseudonym_key`, `siem_names`) and the retention period of the SIEM | `[[…]]` | `[[…]]` |
| Escrow of the master key of the recordings | `[[…]]` | before going into service |
| Withdrawal timer of the expired epochs | `[[…]]` | `[[…]]` |
| Periodic review of the viewings (`recording.viewed`) | `[[…]]` | `[[frequency]]` |
| Departure procedure (disabling on the same day, erasure after `accounts_days`) | `[[…]]` | `[[…]]` |
| Information for the native RDP and VNC accesses (charter, internal memo) | `[[…]]` | `[[…]]` |

### 4.2 Opinions

- **Opinion of the DPO**: `[[…]]`
- **Opinion of the people concerned or of their representatives** (works council): `[[…]]`
- **Decision of the controller**: `[[…]]`
