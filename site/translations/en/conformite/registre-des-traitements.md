<!-- source: 5ac4f85ed23a -->
# Entry for the record of processing activities: Ostena administration bastion

> Template entry for the record of processing activities (GDPR, Art. 30(1)), to be completed by the controller. This is not legal advice (see the [README](README.md)). The mentions between `[[…]]` are to be filled in; the rest describes the software as it is on the `dev` branch of 2026-12-22 and must be adjusted to your real settings.

## Identification

| Heading | Content |
|---|---|
| Name of the processing | Control and traceability of the administration accesses to the information systems (Ostena bastion) |
| Controller | `[[company name, address, representative]]` |
| Data protection officer | `[[name or department, contact details]]` |
| Joint controllers | `[[where applicable]]` |
| Processor(s) | `[[managed service provider that runs the bastion, where applicable; host of the SIEM; none for the software itself, installed on site and without a connection to its publisher]]` |
| Date of creation / update | `[[date]]` |
| Version of the software | `[[version of Ostena deployed]]` |

## Purposes

Main purpose: to secure the administration of the information systems by controlling, tracing and recording privileged accesses.

Sub-purposes (codes of the [inventory](inventaire-des-donnees.md#key)):

- **F1** to authenticate the administrators, decide on their accesses (rights limited in time, time windows) and open the sessions to the targets;
- **F2** to keep a sealed and verifiable audit journal of the connections, decisions and administration actions, to detect incidents and provide evidence of them;
- **F3** to record the sessions (image of the screen, text of the terminal, journal of the web requests) for the investigation after an incident and as evidence of the operations;
- **F4** to manage the accounts, roles, rights, access requests and their approval.

Exclusions to be written in the entry and in the charter: the purpose of the system is not to assess the productivity or the behaviour of people; the recordings are viewed only in the event of an incident, of a security check or of a request from the person `[[to be adapted]]`.

## Legal basis

`[[to be chosen with the DPO]]`. Suggestion: legitimate interest of the organisation in ensuring the security of its information system (Art. 6(1)(f), and Art. 32), or legal obligation (Art. 6(1)(c)) if a text requires the organisation to keep track of administration accesses. Balance the legitimate interest against the rights of the people in the [DPIA](modele-aipd.md).

## Categories of data subjects

- internal administrators who use the bastion;
- contractors and outside workers who administer through the bastion;
- auditors, approvers and administrators of the bastion itself;
- people whose data are displayed on the screen during a recorded session (users of a service, customers, employees): incidental data, not sought.

## Categories of data

Details field by field: [inventory](inventaire-des-donnees.md).

- identification: sign-in identifier, display name, internal identifier, identifier in the directory or at the identity provider, name announced by SCIM (`userName`, often an e-mail address), DN;
- authentication: password fingerprint, encrypted TOTP secret, WebAuthn public keys, history of failures and lockouts;
- professional life: roles, groups, rights, access requests and reasons;
- connection: IP addresses of the machines, dates and lengths of the sessions, targets and accounts used, volumes exchanged;
- content of the sessions: image of the screen (RDP, VNC), output of the terminal and `exec` commands (SSH), paths of the requests (web applications);
- audit journal: timestamped events, reasons for viewing and for holds.

Sensitive data (Art. 9): none is collected as such; they can appear on the screen of a recorded session if the administered systems process them. `[[to be assessed according to the targets]]`

## Recipients

| Recipient | Data | Basis of the access |
|---|---|---|
| The person themselves | their sessions and recordings (portal), their requests, the export of their data | right of access |
| Accounts with the `audit` role | audit chain, sessions, recordings (logged reason for someone else's session), export per person | `[[function: CISO, security team]]` |
| Accounts with the `admin` role | accounts, groups, inventory | `[[function]]` |
| Accounts with the `policy` role | rules, rights, access requests to be approved | `[[function]]` |
| System administrators of the bastion | technical access to the machine and to the database | `[[operations team, processor]]` |
| SIEM of the organisation | copy of the audit chain, without the names, unless `core.audit.siem_names` is turned on `[[specify]]` | `[[security operations centre]]` |
| Identity sources | identifier presented at sign-in (LDAPS directory, OIDC/SAML provider, RADIUS server) | authentication |
| Authorities | on a legal request | `[[where applicable]]` |

The roles `audit` on the one hand, `admin` and `policy` on the other, are not combined on a same account, except with an explicit agreement, written in the audit ([ADR-0052](../adr/0052-administration-des-personnes-et-des-droits.md)), or a justified general waiver (`core.admin.allow_role_cumulation`, `CFG-P023`).

## Transfers outside the European Union

None by the software (on-site, offline operation). `[[To be checked for the SIEM, the backups and the external identity providers.]]`

## Retention periods

Set in `[core.retention]` ([ADR-0033](../adr/0033-conservation-et-purge.md)); the core refuses to start in production without them.

| Data | Setting | Value chosen | Suggestion |
|---|---|---|---|
| Recordings of the sessions | `recordings_days` (1 to 1095) | `[[…]]` | 180 days |
| Sessions, grants, login and portal sessions | `sessions_days` (1 to 1095) | `[[…]]` | 365 days |
| Audit chain | `audit_days` (30 to 3650, at least the other two), applied by epochs of `core.audit.epoch_days` days | `[[…]]` | 365 days (plus one epoch, 30 days by default, and the withdrawal delay) |
| Access requests and reasons, history of the rights | automatic purge after `sessions_days` | `[[period]]` | — |
| Accounts, rights | `accounts_days` (1 to 3650) after the account is disabled; early erasure by `ostena core user erase` | `[[…]]` | 365 days |
| Authentication factors (password, TOTP, WebAuthn keys) | deleted when the account is disabled, 72 hours later if the directory merely no longer shows it | — | — |
| Name directories of the chain (`--names`) | outside the product | `[[…]]` | as short as possible, destroyed before the exports |
| Journal of the vault | without an automatic term | `[[…]]` | to be set ([inventory](inventaire-des-donnees.md)) |
| Exports of the chain and withdrawn epochs | outside the product | `[[…]]` | to be set, for example the limitation period relevant to the evidence |
| SIEM | outside the product | `[[…]]` | at most the period of the chain, pseudonymised ([retention outside the product](conservation-hors-produit.md)) |
| Backups | outside the product | `[[…]]` | bound the real time of the cryptographic erasure |

Exception: a session on hold for a dispute (`ostena core retention hold add <session> --reason <reason>`) is kept, with the accounts that it designates, until the hold is lifted, with the reason logged in the chain.

## Security measures (Art. 32)

Summary; details in the [recommended settings](reglages-recommandes.md) and the [DPIA](modele-aipd.md#3-risks).

- **Access**: two-factor authentication (TOTP, WebAuthn, RADIUS), sessions of 8 h at most, named rights limited in time, separate roles, viewing of the recordings logged and justified.
- **Encryption**: recordings encrypted one by one (AES-256-GCM, master key in a systemd credential bound to the TPM); LUKS encrypted volume for `/var/lib/ostena` and the database; encrypted backups; flows in TLS 1.3 (tunnel of the agents, portal, SIEM).
- **Minimisation**: no keystroke or input recorded; SSH commands, unknown identifiers and reasons of the requests as an HMAC fingerprint in the chain; names, accounts, addresses and reasons outside the chain and the SIEM export, erasable with the account.
- **Integrity and traceability**: sealed audit chain (HMAC, signed heads, RFC 3161 timestamping), append-only storage, offline verification (`ostena audit verify`).
- **Erasure**: hourly purge at the term, sealed (`recording.purged`); destruction of the key of the recording in the same transaction (cryptographic erasure).

## Rights of the people

| Right | Means |
|---|---|
| Information (Art. 13) | notice `[core.notice]` on the sign-in page, in the SSH banner and through the RD Gateway; full notice and charter ([template texts](information-des-personnes.md)) |
| Access (Art. 15) | `ostena audit user-export <name> --out <file>` by an auditor; viewing of the recordings with an auditor, in the portal |
| Rectification (Art. 16) | display name and state of the account: in the identity source or by the administrator; the audit chain, sealed evidence, is not modified |
| Erasure (Art. 17) | at the term of the periods; disabled account erased without waiting by `ostena core user erase <name> --reason <reason>` (logged, without the name), which also removes their names from the audit chain; no early deletion of the evidence data as long as the security purpose justifies it `[[to be justified]]` |
| Restriction, objection (Art. 18, 21) | `[[procedure of the organisation]]`; objecting to the recording of an administration session is in general not compatible with the security purpose `[[to be assessed]]` |
| Point of contact | `[[address of the DPO]]` |

## DPIA

`[[carried out on …, reference …]]` — see the [DPIA template](modele-aipd.md). The CNIL's list of the processing operations for which an impact assessment is required includes in particular the constant monitoring of employees' activity: a bastion that records sessions probably falls under it.
