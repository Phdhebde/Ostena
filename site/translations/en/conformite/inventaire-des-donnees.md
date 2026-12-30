<!-- source: 2abec9551001 -->
# Inventory of the personal data processed by Ostena

> This is not legal advice (see the [README](README.md)). The columns "legal basis" and "recipients" are suggestions to be validated by the controller.

Taken from the `dev` branch of 2026-12-22: PostgreSQL schema of the core (`crates/ostena-core/migrations/`, migrations 1 to 31, and 45 for the names of the audit chain), journal of the vault (`crates/ostena-vault/migrations/`, migration 8), events of the audit chain (`crates/ostena-audit/src/event.rs`), recording files ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md), [ADR-0029](../adr/0029-acces-vnc.md), [ADR-0030](../adr/0030-applications-web-par-proxy-isole.md)) and data of the agent ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), [ADR-0016](../adr/0016-transcripts-des-sessions.md)).

## Key

**Purposes** (a single family of processing, see the [record of processing activities](registre-des-traitements.md)):

- **F1** access control: authenticating, authorising and opening the administration sessions;
- **F2** traceability and evidence: sealed audit journal of the connections, decisions and administration actions;
- **F3** recording of the sessions: image or text of what the administrator saw, for the investigation after an incident and for evidence;
- **F4** management of the system: accounts, roles, rights, access requests and their approval.

**Suggested legal bases** (GDPR, Art. 6): **IL** legitimate interest of the organisation in securing its information system (Art. 6(1)(f)), most often; **OL** legal obligation (Art. 6(1)(c)), when a text requires the organisation to keep track of administration accesses (operators subject to sector-specific security obligations, for example); **CT** performance of the contract (of employment or of services) for the management of the account only. Consent is not a suitable basis in an employment relationship.

**Periods**: those of `[core.retention]` ([ADR-0033](../adr/0033-conservation-et-purge.md)). Values suggested by the operations documentation: `recordings_days = 180`, `sessions_days = 365`, `audit_days = 365`, `accounts_days = 365`. None has a default value in production (`CFG-P034`); in development only, 7 days, and 30 for the chain. `accounts_days` runs from the moment the account is disabled; an active account has no term. The audit chain is withdrawn by epochs ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)): a record stays between `audit_days` and `audit_days` + `core.audit.epoch_days` (30 by default), plus the delay of the withdrawal timer. A session on hold for a dispute (`ostena core retention hold add`) is kept, with its recording, the epoch that names it and the accounts of its user and of the approver, as long as the hold lasts.

**Recipients** (roles of the bastion, [ADR-0022](../adr/0022-pdp-et-roles-d-administration.md)): **P** the person themselves (portal, "My sessions", export of their data); **AU** `audit` role (chain, sessions, recordings, export per person); **AD** `admin` role (users, groups, inventory); **PO** `policy` role (rules, rights, approval of requests); **SYS** system administrators of the core and owner of the database (technical access to everything that is in clear on the running machine, including, with the master key loaded in the service, the recordings); **SIEM** collectors of `[[audit.outputs]]`, if they are configured; **IDP** identity sources of the organisation (LDAPS directory, OIDC/SAML provider, RADIUS server), which receive the identifier presented.

**Protection**: **LUKS** encrypted volume required by the operations documentation for `/var/lib/ostena` and the data of PostgreSQL ([core installation](../exploitation/core-installation.md#encryption-at-rest-and-backups)); **R5** AES-256-GCM encryption per recording, key per recording wrapped by `core.ssh.recording_key` ([ADR-0035](../adr/0035-chiffrement-des-enregistrements.md)); **HMAC** keyed fingerprint (HMAC-SHA-256 under `core.ssh.command_mac_key`) in place of the text; **H** fingerprint (SHA-256) or password derivation; **AEAD** encrypted by a key of the core; **clear** in clear in the database, under LUKS only.

## 1. Identity and accounts (database of the core)

| Data | Table, field | Purpose | Basis | Default period | Recipients | Protection |
|---|---|---|---|---|---|---|
| Internal identifier | `app_user.id` (UUID) | F1, F2, F4 | IL, CT | `accounts_days` after the account is disabled, then alone in an empty row as long as a session, a grant or a decision that is kept designates it (`sessions_days`) | AD, AU, SYS | clear |
| Sign-in identifier | `app_user.name` (`name`, or `source/name` for a directory or a provider) | F1, F4 | IL, CT | `accounts_days` after the account is disabled, or `ostena core user erase` | AD, AU, PO, SYS | clear |
| Display name | `app_user.display_name` (1 to 128 characters, typed or read in the directory) | F4 | CT | `accounts_days` after the account is disabled | AD, AU, PO, SYS | clear |
| State of the account | `app_user.state`, `disabled_at`, `directory_disabled`, `source_gone_at`, `created_at` | F1, F4 | CT | `accounts_days` after the account is disabled | AD, AU, SYS | clear |
| Source and identifier in the source | `app_user.source`, `external_id` (objectGUID, entryUUID, `sub`, persistent NameID), `directory_dn`, `synced_at` | F1 | IL | `accounts_days` after the account is disabled | AD, AU, SYS | clear |
| Announcement of the provider (SCIM) | `scim_user`: whole `user_name` (often an e-mail address), `departed_at`, `deleted_at`; nothing else of what the provider sends is kept | F1 | IL | with the user record: `accounts_days` after the account is disabled, or `ostena core user erase` | AU, SYS, and the SCIM client of the source | clear |
| Local password | `user_credential.password_hash` | F1 | IL | until the account is disabled (72 hours more if the source merely goes silent) | SYS | H (salted PBKDF2-SHA-256, `ostena_crypto::password`) |
| TOTP secret | `user_credential.totp_secret` | F1 | IL | until the account is disabled (same rule) | SYS | AEAD (AES-256-GCM under `core.login.totp_key`, associated data: the user) |
| Authentication history | `user_credential.password_changed_at`, `totp_enrolled_at`, `failed_attempts`, `last_failure_at`, `locked_until`, `last_success_at` | F1 | IL | `accounts_days` after the account is disabled (the first two dates go with the factors) | AD, AU, SYS | clear |
| Invitation | `user_invitation`: SHA-256 fingerprint of the token, TOTP secret to come, `created_at`, `created_by`, `expires_at` | F1 | IL | until it is used, the account is disabled, or three days | SYS; dates: AD | H (token); AEAD (TOTP secret) |
| Reason for disabling | `app_user.disabled_reason` (256 characters at most, optional) | F4 | IL | until the account is enabled again or erased | AD, SYS | clear |
| WebAuthn keys | `webauthn_credential`: `credential_id`, `public_key`, `name` (name given by the person), `created_at`, `last_used_at` | F1 | IL | until the account is disabled (same rule); a key removed by the person is disabled and stays until then | SYS; name and dates: P, AU | clear (public keys) |
| Administration roles | `user_role`: `role`, `granted_at`, `granted_by`, `accepted` (combination accepted) | F4 | IL | until the role is withdrawn, or the account is erased | AD, AU, SYS | clear |
| Groups | `user_group_member`: group, `source`, `added_at` | F1 | IL | until removal by the synchronisation or the administrator, or the account is erased | AD, PO, AU, SYS | clear |
| Rights and rules (except rules born from an approval) | `access_right` (person, target account, protocol, validity, maximum size per file, `created_by`, `revoked_by`); `access_rule` that names the person or their group | F1, F4 | IL | erasure of the account; those of a grant still kept go with it. A group rule designates nobody and stays | PO, AD, AU, SYS | clear |
| History of the rights | `access_history`: former groups, former roles and lifted disablings of a person (their UUID), with start and end; and, without a designated person, groups of accounts, time zones, approval requirements | F2, F4 | IL | `sessions_days` after the end of the period; erasure of the account | AU (`ostena audit access-at`, logged), SYS | clear (UUID) |
| Review of the rights | `review_item`: person, rule or right, decision, date, **reviewer** (UUID); `review_reviewer`: named reviewers; `review_campaign`: scope, dates, `opened_by` | F2, F4 | IL | `sessions_days` after the end of the campaign; erasure of the account (the decisions of a reviewer keep their UUID until the campaign is purged) | PO (reviewers of the campaign), AD, SYS | clear (UUID) |
| Suspended rights | `right_suspension`: person, rule or right, origin (reviewer, deadline, unused), date | F1, F4 | IL | until restored, or as long as the rule; erasure of the account; the past period follows the history of the rights | AD, SYS | clear (UUID) |
| Last use of a right | `right_activity`: person, rule or right, **day** of the last session and of the last confirmation (neither time, nor target, nor number); `dormant_right`: date of the report | F4 | IL | as long as the rule, beyond `sessions_days` (this is its purpose: knowing that a right is no longer used); erasure of the account | PO (during a review), AD, SYS | clear (UUID) |
| Access requests | `access_request`: requester, account, protocol, time range, **reason** (10 to 500 characters, free text), **ticket number** (format set by the organisation), decision maker, **reason of the decision**; `access_request_approval`: each approver (one or two), date, **reason of the approval** | F4 | IL | `sessions_days` after the end of the request (refusal, cancellation, expiry, or end of the approved range), with the rule born from the approval, once without a grant; when the requester is erased, deleted, or reasons and ticket erased if a grant depends on them; when an approver is erased, their reasons erased | P, PO, AU, SYS | clear in the database; HMAC in the chain (`reason_hmac`, `ticket_hmac`) |
| Emergency accesses | `emergency_access`: person, account, protocol, dates, **reason** (10 to 500 characters, free text), **ticket number**, answer of the ticketing tool, who ended it, **reviewer**, conclusion and **review note** (free text) | F2, F4 | IL | `sessions_days` after the end, **never before the review** (recalled every day once late; sessions and recordings kept until then, erasure of the account postponed); when the person is erased, deleted, or reason and ticket erased if a grant depends on them; when the reviewer is erased, their note erased | P (including the identity of the reviewer and their note), PO, SYS; ticketing tool of the organisation if configured (number, account, resource; name of the person with `send_requester` only) | clear in the database; HMAC in the chain (`reason_hmac`, `ticket_hmac`) |

## 2. Connections and sessions (database of the core)

| Data | Table, field | Purpose | Basis | Default period | Recipients | Protection |
|---|---|---|---|---|---|---|
| Login session | `login_session`: person, channel (`cli`, `web`), start, expiry (8 h at most), revocation (`revoked_by`, `revocation_reason`), fingerprint of the certificate | F1 | IL | `sessions_days` after the expiry, once without a grant | P, AU, SYS | clear (certificate as H) |
| Portal session | `web_session`: **source address** (IPv4, or /64 prefix in IPv6), `authenticated_at`, `last_activity_at`, fingerprint of the cookie, source and subject of the identity provider (`idp_subject`, `idp_session`) | F1 | IL | with its login session | AU, SYS | cookie as H; the rest clear |
| Device authorisation (`ostena login --device`) | `device_authorization`: **address of the client** (`client_addr`), user code, person who approves, dates | F1 | IL | deleted by the next authorisation request, once expired | SYS | device code as H |
| Address of an access request | `access_grant.client_addr`: **IP address** from which the access was requested or resumed, to decide again on a session in progress (ADR-0064) | F1 | IL | erased when the session closes, or within two hours if none followed | SYS | clear |
| Alert destination | `alert_destination`: **e-mail addresses** of the sender and of the recipients (20 at most), identifier of the mail server, date of the last delivery (ADR-0066) | F1 | IL | until an administrator deletes it | AD, SYS | clear; password, address of a channel and key in AEAD |
| Privileged accounts of the directory | no table: memory of the core only, at the request of an administrator (identifier, display name, direct groups, dates of the last sign-in and of the password; ADR-0067) | F4 | IL | thirty minutes, or the stop of the core | AD | never written; the audit keeps only their number |
| SSO flows in progress | `federated_flow`: source, type, person (WebAuthn), dates | F1 | IL | deleted one hour after they expire, when a next flow is created, or with their login session | SYS | secret of the browser as H |
| Grant | `access_grant`: login session, right, target, account, protocol, issue, consumption | F1, F2 | IL | `sessions_days` after the expiry, once without a session | AU, SYS | clear |
| Access session | `access_session`: opening, closing, reason for the end, bytes in each direction | F1, F2 | IL | `sessions_days` after the end, once the recording is removed | P, AU, SYS | clear |
| Index of the recording | `session_transcript`: state, seal (size, SHA-256), fingerprint of the `exec` command (`command_hmac`, `command_len`), wrapped key (`wrapped_key`, `key_kid`) | F2, F3 | IL | with its access session; wrapped key destroyed when the recording is purged (`key_destroyed_at`) | AU, SYS | command as HMAC; key as AEAD |
| Legal hold | `retention_hold`: session, **reason** (10 to 256 characters), `held_at`, `held_by` | F2 | IL, OL | until the hold is lifted | AU, SYS | clear |

## 3. Recordings of the sessions (files of the core)

Directory `core.ssh.transcripts_dir` (for example `/var/lib/ostena/transcripts`, mode 0700), one file per session, append only then immutable (`core.audit.worm`). Purpose F3, basis IL (or OL). Period: `recordings_days` after the sealing, then a purge sealed by `recording.purged` and cryptographic erasure. Recipients: P (their own sessions, in the portal), AU (any session, mandatory reason for someone else's), SYS (with the master key loaded in the service). Protection: R5 in production (`CFG-P035`), LUKS.

| Protocol | File, format | Content | What is **not** recorded |
|---|---|---|---|
| SSH | asciicast v2 ([ADR-0016](../adr/0016-transcripts-des-sessions.md)) | what the terminal displays, with the instant; header: size, instant, `command` of an `exec` (in clear in the file), title `ostena <session>`, `TERM`; for a transfer (`sftp`, `scp`, `rsync`), the text of the command, the names of the files, their size and their SHA-256 fingerprint (except `rsync`) ([ADR-0010](../adr/0010-acces-ssh-natif.md)) | the keystrokes; the content of the files transferred |
| RDP | Matroska H.264 ([ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md)) | the image of the screen | keyboard, mouse, touch, not even their instants; clipboard and redirected drives |
| VNC | Matroska H.264, VNC profile ([ADR-0029](../adr/0029-acces-vnc.md), § 10) | the image of the screen, 5 images per second at most | keyboard, mouse |
| Web applications | journal `web-jsonl-v1` ([format](../formats/web-jsonl-v1.md)) | per request: instant, origin, method, **path** (without query or fragment), status, volumes, duration, refusal code | bodies, header values, cookies, content of the sign-in form |
| Web applications in the isolated browser | Matroska, JPEG images ([format](../formats/mkv-web.md)) | the image of the page, 2 per second at most, the lines of the journal above, and per file exchanged: **name**, direction, size, fingerprint | keyboard, mouse; bodies, header values, cookies; content of the files and of the clipboard |

A recording resumed by another core has one file per resumption, under the same rules. During the session, an encrypted state file (`<session>.state`, 168 bytes) goes with it on both nodes: positions, and 3 bytes at most of the output of the terminal; it is deleted once the recording is sealed.

**Search index** ([ADR-0046](../adr/0046-recherche-dans-l-historique.md)): tables `search_passage` and `search_period` of the database of the core. Keyed, truncated fingerprints of the words displayed by the SSH sessions and of the paths of the web sessions, with the identifier of the session and the instant; no word, no name. Same purpose, same period and same purge as the recording. Recipients: P (their sessions), AU (all of them, with a reason).

The recorded screen can show personal data of **third parties** (customers, users of a service, employees) displayed by the administered systems, and secrets that are displayed. This is the most sensitive data of the system: see the [DPIA template](modele-aipd.md).

## 4. Audit chain (database of the core, then exports)

Tables `audit_record` and `audit_head`: one record per event, insert only for the service. Purpose F2, basis IL (or OL). Period: `audit_days` by epochs. Recipients: AU (reading, export), SYS, SIEM (copy, without the names by default), P (their events in the export per person). Protection: integrity (HMAC chain, heads signed in ECDSA P-256, optional RFC 3161 timestamping); confidentiality: LUKS.

Since migration 45 ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)), the chain no longer carries any name: a text that designates a person is a **reference** of 32 bytes there, and the table `audit_name` (§ 4 bis) keeps what opens it. The earlier records stay in clear until their epoch is withdrawn.

Fields that designate or describe a person (names of the fields of `crates/ostena-audit/src/event.rs`, module `field`; classification in `names.rs`). D = designates directly, I = indirectly, L = free text:

| Field | Content | Typical events |
|---|---|---|
| actor (`actor`) | I: UUID of the user, in clear; D: system account of an administrator, I: address of a peer, **by reference** | all |
| `user_id`, `login_session`, `access_session` | I: identifiers (UUID) of the person and of their sessions | `login.succeeded`, `access.session_opened`, `recording.viewed`… |
| `name`, `display_name` | D: sign-in identifier and display name, **by reference**; in clear if they name a resource, a gateway group or a node | `user.created`, `login.succeeded`, `identity.user_provisioned` |
| `name_hmac`, `length` | for an **unknown** identifier when a sign-in is refused: fingerprint and length only | `login.refused` |
| `client_addr`, `peer_addr`, `source` | I: IP address of the machine or of the peer, **by reference**; the port is apart (`client_port`, `peer_port`), in clear | `login.succeeded`, `login.refused`, `recording.viewed` |
| `directory_dn`, `principal` | D: name in the directory, Kerberos principal or that of the provider, **by reference** | `identity.*`, `login.federated` |
| `identity_source` | identity source, in clear | `identity.*`, `login.federated` |
| `account` | D: target account, often a named one, **by reference** | `access.ssh_granted`, `access.session_opened` |
| `resource`, `host`, `user_group`, `destination`… | machines and objects of the inventory, in clear: avoid putting a person's name there | `access.*`, `right.*` |
| `command_hmac`, `length` | fingerprint of the command of an SSH `exec`, never its text | `access.ssh_exec` |
| `reason_hmac` | fingerprint of the reason of an access request, of a decision or of an erasure | `access_request.*`, `emergency.opened`, `emergency.reviewed`, `user.erased` |
| `ticket_hmac`, `ticket_length` | fingerprint and length of the ticket number of a request, never the number | `access_request.created`, `emergency.opened` |
| `emergency_access`, `verdict`, `ticket_check` | emergency access, opinion of the reviewer, answer of the ticketing tool; people are there only by their UUID | `emergency.*`, `access.session_opened` |
| `earlier_approvers` | UUIDs of the people who accepted before the last one | `access_request.approved` |
| `factors`, `origin` | factors deleted (`password`, `totp`, `webauthn`); origin of an erasure (`retention`, `command`); the person is there only by their UUID | `user.factors_erased`, `user.erased` |
| `reason` | L: reason for replaying someone else's session, reason of a hold, technical reasons of a refusal, **by reference**; in clear if the value comes from a list of the product | `recording.viewed`, `retention.hold_added`, `retention.hold_removed` |
| `query_hmac`, `passages` | keyed fingerprint of the words of a search, never their text; number of excerpts shown | `recording.searched`, `recording.excerpt_shown` |
| `role` | role exercised (`audit`) for replaying someone else's session | `recording.viewed` |
| `sha256`, `size` | seal of a recording or of an export per person | `transcript.sealed`, `recording.purged`, `user.data_exported` |

### 4 bis. Names of the chain (`audit_name`, database of the core)

| Column | Content | Period |
|---|---|---|
| `text` | name, identifier, DN, account, address or reason | until the account of `subject` is erased, at the latest until the last epoch that uses it is withdrawn |
| `subject` | UUID of the person concerned; empty if the event designates none | same |
| `reference`, `salt` | what binds the text to the chain | same |
| `first_seq`, `last_seq` | records that use it | same |

Purpose F2, basis IL (or OL). Recipients: AU (display, export `--names`), P (their events), SYS, SIEM only with `siem_names`. The service can delete only the rows of an erased account.

### 4 ter. Journal of the vault (database of the vault, then exports)

The [vault](../exploitation/coffre-fort.md) has its own database and its own chain (`audit_record`, `audit_head`), in the same format, with its table `audit_name`. Purpose F2, basis IL (or OL).

| Data | Content | Typical events |
|---|---|---|
| administrator actor | `uid:<n>` of the system account that runs the command (0 with `sudo`), by reference | shares, records, keys, exports |
| peer actor | IP address of whoever presents a pairing token, by reference | `vault.peer_refused`, `vault.peer_enrolled` |
| `account` | target account of the record, often a named one, by reference | `secret.released`, `secret.rotated`, `secret.shown` |
| `user_id` | UUID, given by the core, of the person to whom a password is shown | `secret.shown` |
| `access_session`, `checkout` | identifiers of the session or of the request, to be matched with the journal of the core | `secret.released`, `secret.shown` |
| reason (`reason`) | words of the product only, in clear: no free text | `vault.entry_erased`, `vault.rotation_ordered` (also in the journal of the core, with the person who asked and the target account) |

- **Period**: **no automatic limit**. This journal has neither epochs nor purge, and the erasure of an account in the core does not reach it. Only the owner of the schema of the vault can delete rows of `audit_name`; the organisation sets the rule `[[to be set]]`.
- **Recipients**: administrators of the vault and of its database; auditors, by export. Nothing goes to the SIEM.

## 5. Gateway agent

The agent has no database and writes no recording on its disk ([ADR-0016](../adr/0016-transcripts-des-sessions.md), [ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md)).

| Data | Where | Period | Protection |
|---|---|---|---|
| Recording stream in transit | memory: buffer of 1 MiB (SSH) during the reconnection grace period (`[agent.ssh] reconnect_grace_secs`, 60 s by default, 300 at most); bounded queues in RDP (8 MiB) and VNC (16 MiB) | until the acknowledgement of the core | memory of the process; mTLS tunnel |
| End-of-session reports (reason, bytes, final host of an RDS farm) | `reports.queue`, queue on disk of 1,024 reports at most ([ADR-0012](../adr/0012-chaine-d-audit-du-core.md), PR 11d) | until the acknowledgement of the core | AEAD (AES-256-GCM under `reports.key`) |
| Information notice | memory, pushed by the core | — | not personal |

## 6. Copies outside the database, under the responsibility of the organisation

See [conservation-hors-produit.md](conservation-hors-produit.md): SIEM export, exports of the chain (`ostena core audit export`, withdrawn epochs), exports per person (`ostena audit user-export`), recordings taken away from the portal by an auditor, backups of the database and of `/var/lib/ostena`, system logs (journald) of the core and of the agents. To these are added the **name directories** (`--names`), which give the names back to the exports of the chain ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)). In the system log of the core and of the vault, a line about a known person carries only their UUID; the address remains for an unknown one (refused connection, rate limiting, for example `login.exchange_timeout`). That of the agent can carry the address of the machine and the account name presented to the RD Gateway.

## 7. Data not collected

No e-mail address (except the recipients of the alerts, section 2), no telephone number, no photograph, no location data other than the IP address of the machine; no keystroke, no keyboard or mouse input; no content of a transferred file; no body of a web request; no telemetry to the project or to a third party (offline operation).

## Known limits

Observed in the code of `dev` of 2026-12-22, to be taken into account in the record of processing activities and the DPIA:

1. **What remains after an account is erased** ([ADR-0033](../adr/0033-conservation-et-purge.md), § 7): its name in the old audit records (point 2) and in the journal of the vault (§ 4 ter); its recordings until `recordings_days`; a target account name if it is a named one (`target_account.name`, `access_grant.account`); the free text written by others (reason of a hold, reason and ticket of a colleague's request); the name of the system account of an administrator who ran a command (`created_by`, `granted_by`, `revoked_by`); the copies outside the bastion (§ 6). An **active** account has no term: a periodic review of the accounts remains the responsibility of the organisation.
2. **Names in clear in the audit records older than migration 45**, until their epoch is withdrawn. In the later ones, an erased person can no longer be named ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)), except through what is attached to no user: system accounts of the administrators, target accounts registered in the inventory, free text written by others.
3. **Information notice**: displayed on the sign-in page of the portal, in the native SSH banner and as a consent message through the RD Gateway. The direct RDP door (`mstsc` on the listener of the agent) and native VNC cannot display it, for want of a message in these protocols; no grant for these doors can be obtained outside the portal. Details and means of compensating: [informing people](information-des-personnes.md#where-it-is-displayed).
4. **No machine name, e-mail address or telephone number** has a field in the chain; a name typed in a reason, a name of a resource or of a group nevertheless enters it as text.
