<!-- source: 8b18e2efb111 -->
# ADR-0012: Audit chain of the core

- **Status**: Accepted. Implemented in the M1 batch: format and verifier (PR 3a), integration into the core (PR 3b).
- **Revised**: 2026-11-26 — separate roles of the database (ADR-0011): insertion only for the service; `core.migration_reverted`.
- **Date**: 2026-11-15
- **Revision**: 2026-11-25, events of the transcripts and codes `AUD-E017` to `AUD-E020`, `AUD-W005` to `AUD-W008`; `transcript.refused` of the protective class (milestone M1, PR 8, ADR-0016)
- **Revision**: 2026-11-27, continuation of work package L6 (milestone M2, PR 11): append-only storage of the sealed files (field `immutable` of `transcript.sealed`, `REC-E006`, `CFG-P024`)
- **Revision**: 2026-11-27, RFC 3161 timestamping of the heads (milestone M2, PR 11b): `audit.head_timestamped`, `audit.timestamp_failed`, `AUD-E021`, `AUD-W009`, `TSP-E001` to `TSP-E007`
- **Revision**: 2026-11-27, syslog TLS export in OCSF (milestone M2, PR 11c): `audit.forwarded`, `audit.forward_failed`, `SYS-E001`, `SYS-E002`, `AUD-E022`, `CFG-V021`
- **Revision**: 2026-11-27, encrypted queue of the session reports of the agent (milestone M2, PR 11d): `agent.reports_lost` (granting), messages `report_ack` and `reports_lost` of the tunnel (ADR-0008)
- **Revision**: 2026-12-27, `access_history.read` also from the portal, channel `web`, before the response ([ADR-0060](0060-page-securite-et-tableau-de-bord-vivant.md))
- **Revision**: 2026-12-27, `vault.rotation_ordered` also in the chain of the core (granting, before the sending to the vault), one per account ([ADR-0059](0059-coffre-dans-le-portail.md))
- **Revision**: 2026-12-27, fields `permissions`, `valid_until` and group of the scope of `user.role_granted` and `user.role_revoked` ([ADR-0057](0057-droits-d-administration-en-detail.md))
- **Revision**: 2026-11-26, events of the portal and classes (`web_session.*`, `user.role_granted`, `user.role_revoked`), field `channel` of the sign-ins (milestone M2, PR 8a, ADR-0020)
- **Revision**: 2026-11-27, access request of the portal: `access.web_granted` (granting), `access.web_refused` (best effort) (milestone M2, PR 8b, ADR-0020)
- **Revision**: 2026-11-30, device authorisation: `device.requested` and `device.approved` (granting), `device.denied` (protective), field `device_request` (milestone M2, PR 15b, ADR-0021)
- **Revision**: 2026-11-27, gateway of the portal: `gateway.opened` (granting), `gateway.refused` and `gateway.closed` (best effort) (milestone M2, PR 8b, ADR-0020)
- **Revision**: 2026-12-07, web applications: `web_app.launched` (best effort) (milestone M3, PR 7a, ADR-0030)
- **Revision**: 2026-11-30, RDP targets: fields `rdp_port`, `rdp_mode` and `rdp_target_name` of `resource.created` (with `certificate_sha256`), field `protocol` of `access.web_granted` and `access.web_refused` (milestone M2, PR 13c, ADR-0019)
- **Revision**: 2026-11-30, Kerberos of the portal: field `enctype` of `login.succeeded` (type of the ticket, AES-SHA1 deviation of ADR-0009 visible sign-in by sign-in)
- **Revision**: 2026-12-08, reason of a replay (milestone M3, GDPR work package, R8, ADR-0023): field `reason` of `recording.viewed`, mandatory and in clear when the role audit replays the session of another user
- **Revision**: 2026-12-07, epochs of the chain (milestone M3, PR R4, ADR-0034): `audit.epoch_closed`, `audit.epoch_started`, `audit.epoch_retired` (granting), field `epoch` (also in `audit.exported`), `AUD-E023`; an export that ends with a closed epoch is not `AUD-W004`; the foreign key `audit_head.record_seq` is removed (migration 25), the withdrawal of an epoch by the owner of the database is the only deletion admitted by the triggers
- **Revision**: 2026-12-07, retention and purge (milestone M3, PR R3, ADR-0033): `recording.purged`, `retention.purged`, `retention.hold_added`, `retention.hold_removed` (granting), `AUD-W010`, `AUD-W011`; a file purged by a `recording.purged` consistent with its seal is no longer `AUD-E017`
- **Revision**: 2026-12-07, native RDP (milestone M3, work package L10, PR 8b2, ADR-0028): `access.native_granted` (granting, field `door`, also carried by `access.web_granted` and `access.web_refused`), `rdp.listener_certified` (granting), `rdp.listener_refused` (best effort)
- **Revision**: 2026-12-08, pseudonymised SIEM export (milestone M3, GDPR work package, R8, gap E9): `core.audit.siem_pseudonym_key`; names, addresses, accounts and reasons sent to the collectors as HMAC-SHA-256 pseudonyms, the chain unchanged
- **Revision**: 2026-12-07, encryption of the recordings (milestone M3, PR R5b, ADR-0035): fields `encrypted` and `recording_kid` of `transcript.sealed` (the seal covers the encrypted file, verifiable without a key), field `crypto_erased` of `recording.purged` (wrapped key destroyed in the same transaction)
- **Revision**: 2026-12-08, signed `.rdp` files (milestone M3, PR 8c2, ADR-0028): `access.rdp_file_issued` (granting, fields `ttl_secs`, `rdp_file_mode`, `signature_algorithm`); the field `door` of `access.native_granted` can be `rdp-file`
- **Revision**: 2026-12-07, native VNC (milestone M3, PR 6b, ADR-0029): fields `vnc_port`, `vnc_security`, `vnc_legacy`, `vnc_auth` and `vnc_target_name` of `resource.created` (with `certificate_sha256`); the field `door` of `access.native_granted` can be `vnc-native`, and `protocol` of `access.web_refused` can be `vnc`. No new type of event on the core side
- **Revision**: 2026-12-08, export of the data of a person (milestone M3, GDPR work package, R6): `user.data_exported` (granting), written before serving the document of `ostena audit user-export` to the role `audit`, with the person (`user_id`), the fingerprint and the size of the document (`sha256`, `size`), the number of events (`events`), the positions of the chain read (`first_seq`, `last_seq`) and the start of the range requested (`valid_from`)
- **Revision**: 2026-12-22, erasure of the accounts (milestone M3, GDPR work package, R11, ADR-0033, § 7): `user.erased` (granting, fields `user_id`, `origin`, and `length`, `reason_hmac`, `kid` or `retention_days`), `user.factors_erased` (protective at the deactivation, granting in the hourly pass, field `factors`); neither carries a name
- **Revision**: 2026-12-22, SIEM of the laboratory (milestone M3, line 12): the signed heads also leave for the collectors (`MSGID` `head`, OCSF event `audit.head`), `ostena audit verify-siem` proves that a received copy is complete and intact against an export; `AUD-E024` to `AUD-E027`, `AUD-W012`
- **Revision**: 2026-12-23, CEF format of the SIEM export (milestone M3, F-14): `format = "cef"` per collector, OCSF remaining the default; `verify-siem` reads both formats
- **Revision**: 2026-12-23, RDP and VNC resource: field `vnc_certificate_sha256` of `resource.created` when `certificate_sha256` already designates the RDP certificate; before, a resource with both certificates pinned was refused (`AUD-E001`, duplicate field)
- **Revision**: 2026-12-23, log of the vault (milestone M4, PR 7b, [ADR-0038](0038-coffre-fort.md), section 9): a second chain in the same format, with its identifier and its key; events `vault.*`, whose classes are in ADR-0038; `ostena-audit::store` shared by the two writers; no `AUD-W003` when the previous head covers `vault.sealed` or `vault.stopped`
- **Revision**: 2026-12-23, history of the rights (milestone M4, PR 4, ADR-0040): `access_history.read` (granting), written before serving the response of `ostena audit access-at` to the role `audit`, with the instant requested (`at`), the person (`user_id`), the resource and the account requested, the number of accesses (`results`), the fingerprint and the size of the document; fields added: `valid_from` to `right.granted` and `access_rule.created` (start of validity; absent before: the time of the record), `ssh_host_sha256` to `resource.created` (SHA-256 of the SEC1 point of the pinned host key; without it, it was not known whether the resource was served in SSH), `purged_history` to `retention.purged`
- **Revision**: 2026-12-23, multiple approvals and tickets (milestone M4, PR 3, [ADR-0039](0039-approbations-multiples-et-tickets.md)): `access_request.approval_added`, `approval_requirement.set`, `approval_requirement.removed` (granting); fields `approvals`, `approvals_required`, `earlier_approvers`, `ticket_required`, `ticket_length` and `ticket_hmac`; the ticket number never enters the chain in clear
- **Revision**: 2026-12-23, end of session (milestone M4): `access.session_closed` goes from "best effort" to granting
- **Revision**: 2026-12-23, pair of nodes (milestone M4, PR 12a, [ADR-0041](0041-haute-disponibilite.md)): `core.pair_keys_exported`, `core.pair_solo`, `core.pair_restored` (granting)
- **Revision**: 2026-12-24, active core (milestone M4, PR 12b, [ADR-0041](0041-haute-disponibilite.md)): `core.node_activated` (granting), first record of each start after `audit.chain_started`, before any listener; fields `node` (in a pair), `term`, `timeline`, `clean` and `reason` (`first_start`, `restart`, `promotion`); `clean = false`: the previous core did not finish in order, at most 256 "best effort" events may be missing before
- **Revision**: 2026-12-23, RDS farms (milestone M4, PR 6b, [ADR-0042](0042-fermes-rds.md), section 7): `rdp_farm.member_set`, `rdp_farm.load_balance_info_set` (granting), `rdp_farm.member_removed` (protective), fields `farm_member` and `load_balance_info`; `access.session_closed` carries `redirected_to` (the host of the farm where the session lived, according to the agent) and `redirected_to_declared` (true if it was a member of the farm at the closing), absent without a redirection
- **Revision**: 2026-12-24, incoming SCIM (milestone M4, PR 16, [ADR-0040](0040-historique-des-droits.md), section 9): `identity.user_updated`, `scim.client_created`, `scim.token_issued`, `scim.departures_allowed`, `scim.group_linked` (granting), `scim.client_revoked`, `scim.group_unlinked` (protective), `scim.departures_refused`, `scim.client_refused` (best effort); fields `scim_client`, `scim_group`, `departures`, `departures_limit`, `addresses`, `released`; actor `core` named `scim:<client>` for what a client changes. With a deactivation, `identity.user_updated` becomes protective
- **Revision**: 2026-12-24, pairing of the vault (milestone M4, PR 8, [ADR-0038](0038-coffre-fort.md), section 3): `core.vault_paired` (granting, written before the installation of the identity; a failure is recorded too), `core.vault_renewed` (best effort); fields `peer_id`, `grant_set_version`, `grant_set_sha256`. The events `vault.*` of the pairing are in the chain of the vault, with `envelope_sha256`
- **Revision**: 2026-12-24, release of the secrets (milestone M4, PR 9a, [ADR-0038](0038-coffre-fort.md), sections 5, 9 and 10): `target_account.custody_set` (granting, field `custody`: `local` or `vault`); `access.session_opened` carries `custody` = `vault` and the sign-in session when the secret comes from the vault. In the chain of the vault: `secret.released` (granting, with the consumption of the jti; fields `path`, `direct` or `relayed`, and `destinations`) and `secret.release_refused` (protective, with the code)
- **Revision**: 2026-12-24, SSH certificates of the vault (milestone M4, PR 10, [ADR-0038](0038-coffre-fort.md), sections 9 and 11): `access.session_opened` carries `custody` = `vault` for SSH too. In the chain of the vault: `vault.ssh_authority_created` and `vault.peer_addresses_set` (granting); `secret.released` of a certificate carries `serial`, `valid_until` and `fingerprint`
- **Revision**: 2026-12-24, rotation of the passwords (milestone M4, PR 11, [ADR-0038](0038-coffre-fort.md), sections 9 and 12), in the chain of the vault only: `vault.rotation_set`, `vault.rotation_ordered`, `secret.rotation_prepared`, `secret.rotation_started`, `secret.rotated`, `secret.rotation_checked`, `secret.versions_destroyed` (granting), `secret.rotation_failed`, `secret.rotation_incident` (protective); fields `next_version` and `method`
- **Revision**: 2026-12-24, review of the rights (milestone M4, PR 17, [ADR-0040](0040-historique-des-droits.md), section 10): `recertification.opened`, `recertification.postponed`, `recertification.extended`, `recertification.cancelled`, `recertification.closed`, `right.confirmed`, `right.restored` (granting), `right.suspended` (protective by a reviewer, granting by the core: without a record, the right stays), `recertification.reminder`, `recertification.open_refused`, `right.dormant` (best effort); fields `campaign_id`, `reviewed_rights`, `undecided`, `confirmed`, `withdrawn`, `expired`, `spared`, and `purged_reviews` of `retention.purged`
- **Revision**: 2026-12-24, emergency access (milestone M4, PR 15, [ADR-0039](0039-approbations-multiples-et-tickets.md), sections 11 and 12): `emergency.opened`, `emergency.reviewed`, `emergency.review_overdue` (granting), `emergency.ended` (protective), `emergency.refused`, `emergency.review_reminder`, `access_request.ticket_refused` (best effort); fields `emergency_access`, `emergency_secs`, `review_due_at`, `notices`, `verdict`, `ticket_check`, and `purged_emergencies` of `retention.purged`; critical **alerts** sent to the collectors without waiting for their turn ("Syslog TLS export in OCSF")
- **Revision**: 2026-12-25, supervisor required (milestone M5, [ADR-0045](0045-supervision-des-sessions-en-direct.md), section 7): `supervision_requirement.set`, `supervision_requirement.removed` (granting, with the scope); field `supervised` of `access.web_granted` and of `access.session_opened`, present when it is true
- **Revision**: 2026-12-25, Windows LAPS (milestone M5, [ADR-0049](0049-acces-aux-parcs-windows-existants.md), section 1): the field `custody` of `target_account.custody_set` and of `access.session_opened` can be `laps`
- **Revision**: 2026-12-25, closing of the Windows sessions by the target (milestone M5, [ADR-0026](0026-fermeture-des-sessions-windows-des-cibles.md), section 8): `resource.session_end_set` (granting), with `target_ends_sessions`
- **Revision**: 2026-12-25, RemoteApp (milestone M5, [ADR-0048](0048-remoteapp.md), section 5): `resource.remote_app_set` (granting); field `remote_app` of `access.session_opened`, present when the resource opens an application
- **Revision**: 2026-12-24, viewing of a password (milestone M4, PR 19, [ADR-0038](0038-coffre-fort.md), sections 9 and 13): `checkout.created`, `checkout.approval_added`, `checkout.approved`, `checkout.ordered`, `checkout.shown` (granting), `checkout.denied`, `checkout.cancelled` (protective), `checkout.refused` (best effort); in the chain of the vault, `vault.checkout_set`, `secret.shown` (granting), `secret.show_refused` (protective); fields `checkout` and `approvers`
- **Revision**: 2026-12-24, pseudonyms of the chain (milestone M4, PR 23, [ADR-0036](0036-pseudonymes-de-la-chaine-d-audit.md)): the texts that designate a person are written by reference, their opening stays in the table `audit_name` (migration 45); fields `client_port` and `peer_port`; `ostena core audit export --names`, `ostena audit read`, `verify-siem --names`; the SIEM export carries only the references by default, `core.audit.siem_names` adds the names; code `AUD-E028`. Format of the records and `ostena audit verify` unchanged
- **Revision**: 2026-12-24, resumption of a recording (milestone M4, PR 13b, [ADR-0041](0041-haute-disponibilite.md)): fields `segment` and `final` of `transcript.sealed`, absent from a recording of a single file; `AUD-W013`; `AUD-E019` and `AUD-E020` cover the segments. An older verifier refuses such a chain (`AUD-E020`) instead of calling it intact
- **Revision**: 2026-12-24, resumption of a portal session (milestone M4, PR 14, [ADR-0041](0041-haute-disponibilite.md)): `gateway.resumed` (granting)
- **Revision**: 2026-12-24, replacement of the SSH authority of the vault (milestone M4, line 10, [ADR-0038](0038-coffre-fort.md), section 11), in the chain of the vault only: `vault.ssh_authority_prepared`, `vault.ssh_access_checked`, `vault.ssh_authority_switched`, `vault.ssh_authority_destroyed` (granting)
- **Revision**: 2026-12-24, heads with a double signature (milestone M5, PR 1, [ADR-0044](0044-signatures-durables-hybrides.md)): head v2 (ECDSA P-256 and ML-DSA-65), fields `hybrid_public_1` to `hybrid_public_8` of `audit.signing_started` and of `audit.epoch_started`, `AUD-E029`
- **Revision**: 2026-12-25, search in the history (milestone M5, line 11, ADR-0046): `recording.searched` and `recording.excerpt_shown` (granting), fields `query_hmac` (keyed fingerprint of the words searched for, never their text) and `passages`
- **Revision**: 2026-12-25, recording of the isolated browser (milestone M5, [ADR-0013](0013-applications-web-et-navigateur-isole.md)): field `isolated` of `access.session_opened`, present when it is true; `format` of `transcript.sealed` can be `mkv-web` (file `<session>.mkv`). An older verifier refuses such a seal (`AUD-E020`)
- **Revision**: 2026-12-25, Ostena as an identity provider (milestone M5, line 12a, [ADR-0047](0047-ostena-fournisseur-d-identite.md)): `federation.asserted` and `federation.client_changed` (granting), `federation.code_replayed` (protective), `federation.refused`, `federation.token_issued` and `federation.logout_sent` (best effort). A federated session closes by `access.session_closed`, written by the core; in SAML (line 12b), same events, without `federation.token_issued` nor `federation.logout_sent`
- **Revision**: 2026-12-26, administration of the people in the portal ([ADR-0052](0052-administration-des-personnes-et-des-droits.md)): `user.enabled`, `user.invited` and `user.invitation_used` (granting); field `advice` (code of the advice that the person overrode); fields `length`, `reason_hmac` and `kid` of `user.disabled` when a reason is given
- **Revision**: 2026-12-26, administration of the rights in the portal (ADR-0052, section 5): field `on_request` of `access_rule.created`; field `advice` of `access_rule.created` (`ADV-E002`, `ADV-E003`), and of `recertification.opened`, `right.confirmed` and `right.suspended` (`RVW-E005`) when a person reviews their own rights
- **Revision**: 2026-12-26, administration of the gateways in the portal ([ADR-0053](0053-administration-des-passerelles.md)): `agent.renamed` (granting); field `advice` of `gateway_group.updated` (`ADV-E004`, very wide network)
- **Revision**: 2026-12-26, administration of the destinations in the portal ([ADR-0054](0054-administration-des-destinations.md)): `resource.changed` (field `changed_settings`, the names of the changed settings, and the settings like `resource.created`), `resource.enabled`, `resource.deleted`, `resource.tested` and `target_account.enabled` (granting); `resource.disabled` and `target_account.disabled` (protective)
- **Revision**: 2026-12-26, log read in the portal ([ADR-0055](0055-journal-coffre-et-vue-d-ensemble.md)): `audit.journal_read` (granting, written before answering), fields `topic` (in clear, the themes separated by commas, `-` in front of an excluded theme, `all` without a theme), `looked_for` (the text searched for and the other filters, by reference), `results`, `first_seq` and `last_seq`; `target_account.custody_set` also through the portal (`channel = web`)
- **Revision**: 2026-12-27, verification of the accesses ([ADR-0056](0056-parcours-de-bout-en-bout.md), section 10): field `keep_unanswered` of `recertification.opened`, field `kept` of `recertification.closed`
- **Revision**: 2026-12-28, machine of the gateway ([ADR-0062](0062-machine-de-la-passerelle.md)): `ADV-E005` in the field `advice` of `gateway_group.updated`, alone or after `ADV-E004` (codes separated by a comma)
- **Revision**: 2026-12-28, update of the agents in the portal ([ADR-0063](0063-mise-a-jour-des-agents-depuis-le-portail.md)): `agent.release_added`, `agent.update_ordered` (granting), `agent.update_finished` (written at each end, successful or not, with the code), `agent.update_cancelled` (protective); fields `release` (version of the file) and `when_idle`
- **Revision**: 2026-12-30, alerts outside the portal ([ADR-0066](0066-alertes-hors-du-portail.md)): `alert_destination.created`, `alert_destination.changed`, `alert_destination.deleted` and `alert.tested` (granting), `alert.failed` and `alert.restored` (best effort, at the first failure and at the return), `agent.silent`, `agent.back` and `right.ending_soon`; fields `alert_destination`, `topics`, `with_names`, `enabled` and `count`; `ADV-E006` in the field `advice`
- **Revision**: 2026-12-30, discovery in the directory ([ADR-0067](0067-decouverte-dans-l-annuaire.md)): `identity.discovered` (granting), fields `machines` and `privileged_accounts` (numbers, no name)

## Context

The core takes decisions that an auditor must be able to reconstruct and whose integrity they must be able to prove: enrolment and revocation of the agents, renewal of the certificates, refused tunnels, weakening options, starts and migrations. Until now, these events go only to the structured log (ADR-0011), which protects neither against deletion nor against modification.

Constraints:

- an auditor verifies an export **offline**, on their machine, **without any secret** and without access to the core;
- the administrator who operates the core must not be able to erase or rewrite a trace without it showing;
- the format is read by code exposed to hostile data (an export can be manufactured): a **strict, canonical, fuzzable** decoder, without a dependency;
- constant memory: a chain can count millions of records;
- algorithms frozen according to the ANSSI guides (ADR-0009); room reserved for RFC 3161 timestamping and for post-quantum hybrid signatures.

CLAUDE.md announced an "HMAC chain". This ADR retains a public hash chain signed by ECDSA (see below); CLAUDE.md will be aligned separately.

## Decision

### Crate

New crate `ostena-audit`, independent of the platform and without a database. Dependencies: `ostena-crypto` and `thiserror`, no new third-party crate. It supplies the format of the records, a constructor of events, the signed heads, the export container, the streaming verifier and fuzzing entry points. The core uses it to write in the database, sign the heads and export, with the same verifier to check its own segments (section "Integration into the core").

### Record v1

Canonical binary encoding, big-endian integers:

| Size | Field | Rule |
|---|---|---|
| 1 | version | 1, otherwise `AUD-E002` |
| 16 | chain identifier | drawn at random at the start of the chain |
| 8 | seq | from 1, without a gap |
| 32 | previous hash | hash of the record `seq − 1`; null if and only if `seq = 1` |
| 8 | time (Unix ms) | clock of the core |
| 1 | result | 0 success, 1 refusal, 2 failure |
| 1 | type of actor | 0 core, 1 administrator, 2 agent, 3 peer, 4 user (ADR-0014) |
| 1 + n | actor | UTF-8, at most 128 bytes, without a control character |
| 1 + n | event | ASCII `[a-z0-9_.]`, from 3 to 64 bytes |
| 1 | number of fields | at most 32 |
| … | fields | length of the name (`u8`), name `[a-z0-9_]` of 1 to 32 bytes, **strictly increasing** byte by byte; type (`u8`); length (`u16`); value |

Types of value: 1 text (UTF-8, at most 1024 bytes, without a control character), 2 integer `u64` (8 bytes), 3 bytes (at most 256), 4 UUID (16 bytes), 5 boolean (1 byte, 0 or 1). No extra byte, at most 8192 bytes in total.

- **Hash of a record**: `SHA-256("ostena-audit-record-v1" ‖ 0x00 ‖ body)`.
- **Strict decoder**: everything that is not the unique canonical encoding is refused (`AUD-E001`), so that `encode(decode(b)) == b` for any accepted `b`. One same event has only one representation, hence only one hash. The absence of a control character in the actor and the texts also avoids the injection of escape sequences in the auditor's terminal.
- **Events**: the type `EventKind` lists the events written by the core: `audit.chain_started`, `audit.signing_started`, `audit.events_lost`, `audit.break_acknowledged`, `audit.exported`, `audit.journal_read` (ADR-0055), `core.node_activated`, `core.started`, `core.stopped`, `core.vault_paired`, `core.vault_renewed`, `core.pair_keys_exported`, `core.pair_solo`, `core.pair_restored`, `core.migrated`, `core.migration_reverted` (these last two written by `ostena core migrate`, actor the migration account), `core.database_not_peer`, `config.waiver`, `core.registry_unavailable`, `core.registry_restored`, `enroll.token_issued`, `enroll.token_consumed`, `enroll.token_rejected`, `agent.enrolled`, `agent.certificate_renewed`, `agent.revoked`, `agent.renamed` (ADR-0053), `agent.silent`, `agent.back`, `right.ending_soon`, `alert_destination.created`, `alert_destination.changed`, `alert_destination.deleted`, `alert.tested`, `alert.failed`, `alert.restored` (ADR-0066), `agent.release_added`, `agent.update_ordered`, `agent.update_cancelled`, `agent.update_finished` (ADR-0063), `agent.revocation_applied`, `agent.renewal_refused`, `tunnel.agent_connected`, `tunnel.refused`, `resource.display_name_set` (ADR-0037), `recording.searched`, `recording.excerpt_shown` (ADR-0046), and those of the SSH access and of the inventory (ADR-0014): `grant.key_activated`, `grant.key_withdrawn`, `access.ssh_granted`, `access.ssh_refused`, `access.session_opened`, `access.session_refused`, `access.session_closed`, `agent.reports_lost` (ADR-0012, PR 11d), `ssh.host_certified`, `ssh.host_key_refused`, `login_session.revoked`, `login_session.revocation_applied`, `user.created`, `user.disabled`, `user.enabled`, `user.invited`, `user.invitation_used` (ADR-0052), `resource.created`, `resource.changed`, `resource.disabled`, `resource.enabled`, `resource.deleted`, `resource.tested`, `target_account.disabled`, `target_account.enabled` (ADR-0054), `rdp_farm.member_set`, `rdp_farm.member_removed`, `rdp_farm.load_balance_info_set`, `target_account.created`, `target_account.custody_set` (ADR-0038), `right.granted`, `right.revoked`, `gateway_group.updated`, and those of `ostena login` (ADR-0010): `login.succeeded`, `login.refused`, `login.locked`, `user.password_set`, `user.totp_enrolled`, `user.totp_reset`, `user.unlocked`, and those of the transcripts (ADR-0016): `access.ssh_exec`, `transcript.sealed`, `transcript.refused`, and those of the SSH transfers and forwardings (ADR-0010): `access.ssh_transfer`, `access.ssh_forward`, `access.ssh_request_refused`, and those of the portal (ADR-0020): `web_session.expired`, `web_session.source_changed`, `web_session.reauthenticated`, `user.role_granted`, `user.role_revoked`, `access.web_granted`, `access.web_refused`, `gateway.opened`, `gateway.resumed` (ADR-0041, section 9), `gateway.refused`, `gateway.closed`, and those of the identity sources (ADR-0021): `identity.sync_completed`, `identity.source_unavailable`, `identity.source_restored`, `identity.user_provisioned`, `identity.user_reenabled`, `login.federated`, `identity.logout_propagated`, `webauthn.credential_registered`, `webauthn.credential_disabled`, `user_group.created`, `user_group.member_added`, `user_group.member_removed`, and those of the access decision point (ADR-0022): `policy.installed`, `policy.invalidated`, `access_rule.created`, `access_rule.revoked`, `account_group.created`, `account_group.member_added`, `account_group.member_removed`, `admin.role_cumulation_used`, and those of the time windows (ADR-0031): `access_schedule.created`, `source_network.created` (ADR-0064), `resource.time_zone_set`, and those of the device authorisation (ADR-0021, `ostena login --device`): `device.requested`, `device.approved`, `device.denied`, and that of the replay of the recordings (ADR-0023): `recording.viewed`, and those of the retention (ADR-0033): `recording.purged`, `retention.purged`, `retention.hold_added`, `retention.hold_removed`, and those of native RDP (ADR-0028): `access.native_granted`, `rdp.listener_certified`, `rdp.listener_refused`, and that of the web applications (ADR-0030): `web_app.launched`. The changes of the inventory made from the portal (ADR-0020, PR 16b) carry the user as actor (`user:<id>`) and the field `channel` = `web`, `audit.name_hmac_computed`, `access.session_deadline_changed`, `access_request.created`, `access_request.approved`, `access_request.denied`, `access_request.expired`, `access_request.cancelled`, and that of the export of the data of a person (M3 plan, R6): `user.data_exported`, `access_history.read`, and those of the erasure of the accounts (ADR-0033, § 7): `user.factors_erased`, `user.erased`, `audit.epoch_closed`, `audit.epoch_started`, `audit.epoch_retired`, `access.rdp_file_issued`, and those of the multiple approvals (ADR-0039): `access_request.approval_added`, `approval_requirement.set`, `approval_requirement.removed`, `supervision_requirement.set`, `supervision_requirement.removed`, `access_request.ticket_refused`, and those of the backups (ADR-0043): `backup.created`, `audit.restored`, and those of the emergency access (ADR-0039, section 11): `emergency.opened`, `emergency.refused`, `emergency.ended`, `emergency.reviewed`, `emergency.review_reminder`, `emergency.review_overdue`, and those of the live supervision (ADR-0045): `access.session_cut`, `access.session_message_sent`, `access.session_observed`, `access.session_observation_ended`, and those of Ostena as an identity provider (ADR-0047): `federation.asserted`, `federation.refused`, `federation.token_issued`, `federation.code_replayed`, `federation.logout_sent`, `federation.client_changed`. The decoder accepts any well-formed name, so that an old verifier reads a more recent chain.
- **Names of fields** (`ostena_audit::field`): none contains a fragment that the redaction of the logs masks (`key`, `token`, `secret`…), so that the same names serve in the structured log: `kid` for a key identifier, `p256_public` for a public key, `enrollment_id` for an enrolment token (never the token itself). A test checks it.

### SHA-256 chaining and ECDSA heads rather than an HMAC

Each record carries the hash of the previous one; the core periodically signs the end of the chain with ECDSA P-256 (a *head*).

Alternative rejected: an HMAC chain, where each link is authenticated by a secret key.

- **Public verification**: with a signature, the auditor and the administration commands verify with the public key alone. With an HMAC, they would have to be entrusted with the key, which also allows links to be forged, or the verification would have to be centralised on the core.
- **An HMAC brings nothing against a compromised core**: whoever controls the core holds the HMAC key as well as the signing key, and can rewrite the end of the chain in both cases. What protects then are the heads already out of the core (external copy, earlier export), and a signature is verified wherever they are kept.
- **Residual window**: between two heads, an administrator who writes directly in the database (without going through the core) can modify the last records not signed yet and compute their hashes again. This window is bounded by the cadence of the heads, and the export reports it (`AUD-W001`, uncovered records).
- An HMAC can be **added later** as an additional column, without changing the format of the records nor of the heads, if a requirement asks for it.

### Head v1

182 fixed bytes, big-endian. Signed part (118 bytes):

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | version | 1, otherwise `AUD-E002` |
| 1 | 16 | chain identifier | |
| 17 | 8 | head number | from 1, without a gap |
| 25 | 8 | seq covered | last record covered, at least 1 |
| 33 | 32 | hash of this record | |
| 65 | 32 | hash of the previous head | null if and only if number = 1 |
| 97 | 8 | time (Unix ms) | |
| 105 | 4 | heartbeat (s) | at least 1: a head is produced at least as often |
| 109 | 1 | algorithm | 2 (ECDSA P-256 / SHA-256), like the grants; otherwise `AUD-E002` |
| 110 | 8 | kid | first 8 bytes of the SHA-256 of the uncompressed SEC1 public key, same definition as the grants (ADR-0004) |

Then the signature `r ‖ s` of 64 bytes, low-S form, strictly verified by `ostena-crypto` (ADR-0004), over `"ostena-audit-head-v1" ‖ 0x00 ‖ signed part`. The **head hash**, taken up by the next head, is `SHA-256("ostena-audit-head-hash-v1" ‖ 0x00 ‖ signed part ‖ signature)`.

- **Text form**: `ostena-audit-head-v1:` followed by 364 lower-case hexadecimal digits, strict decoding. It can be copied in a ticket, an e-mail or a second system, and serves as an external head.
- **Trusted keys**: at most 16, indexed by kid (the current key and the previous ones of the chain).

### Export v1

Container read and written as a stream:

- header of 40 bytes: magic `OSTAUD\0\x01`, chain identifier, time of the export (Unix ms), first seq;
- frames: type (`u8`), length (`u32`, at most 8192), content. Type 1: record body as stored; 2: head; 3: reserved for an RFC 3161 token, refused in v1; `0xFF`: end, with the number of records and of heads;
- order: record k, then the heads whose covered seq is k;
- **partial export** (first seq above 1): the first frame is the anchoring head N, with `covered seq + 1 = first seq`;
- nothing after the end frame; an absent end frame, a wrong count, a frame that is too long or of an unknown type are errors (`AUD-E004`).

### Verifier

The verifier receives, in the order of the chain, the anchor if any, the records and the heads. It keeps only the current end, the last head and counters: constant memory. It verifies:

- the format of each element, the chain identifier, the sequence of the seq and the chaining of the hashes;
- the signature of each head, its correspondence with the end of the chain at its position, the sequence of the head numbers and of the head hashes;
- the external heads: each must be valid, and the export must contain its covered seq with the same hash. Seq absent: truncation; different hash: divergence (`AUD-E013`). An external head earlier than the start of a partial export (outside the anchor) is not comparable and is ignored;
- the freshness: gap between heads and age of the last head at the moment of the export.

It continues after an error (an unreadable record is assumed to occupy the expected place) and keeps at most 1000 findings, the others being counted. Options: external heads, clock tolerance (5 s by default), tolerance of lateness of a head beyond its heartbeat (60 s by default).

Command: `ostena audit verify <export> --key <public key file>... [--head <text or file>]... [--json]`, on all the platforms. The keys are the files `ostena-p256-public-key-v1` and `ostena-hybrid-public-key-v1` written by `ostena ca key new`. Exit codes:

| Code | Meaning |
|---|---|
| 0 | chain intact, entirely covered by a signed head |
| 1 | at least one error |
| 2 | warnings only |
| 3 | usage or input/output error (including the syntax errors of the command line) |

### Codes

Stable codes, never renumbered nor reused. Each message starts with its code, between square brackets.

| Code | Severity | Meaning |
|---|---|---|
| `AUD-E001` | error | malformed record |
| `AUD-E002` | error | version or algorithm not supported |
| `AUD-E003` | error | malformed head |
| `AUD-E004` | error | export malformed, truncated or unreadable |
| `AUD-E005` | error | different chain identifier |
| `AUD-E006` | error | unexpected seq (deletion, reordering, duplicate) |
| `AUD-E007` | error | chaining of the hashes broken |
| `AUD-E008` | error | invalid head signature |
| `AUD-E009` | error | unknown kid |
| `AUD-E010` | — | reserved |
| `AUD-E011` | error | head inconsistent with the end of the chain |
| `AUD-E012` | error | sequence of the heads broken (number or hash of the previous head) |
| `AUD-E013` | error | truncation or divergence with respect to an external head |
| `AUD-E014` | error | partial export without a trusted anchor |
| `AUD-E015` | error | cryptographic failure (signature of a head, drawing of a chain identifier) |
| `AUD-E016` | error | more than 16 trusted keys |
| `AUD-W001` | warning | end of the chain not covered by a head (with the number of records) |
| `AUD-W002` | warning | clock that goes backwards beyond the tolerance |
| `AUD-W003` | warning | gap between two heads greater than the heartbeat plus the tolerance, except after a head that covers the closing of a vault (`vault.sealed`, `vault.stopped`, ADR-0038) |
| `AUD-W004` | warning | last head older than two heartbeats at the moment of the export |
| `AUD-E017` | error | sealed transcript absent from the directory without a later `recording.purged` that takes up its fingerprint (`--transcripts`, ADR-0016, ADR-0033) |
| `AUD-E018` | error | transcript modified since its sealing (size or SHA-256) |
| `AUD-W005` | warning | transcript file without a seal in the export |
| `AUD-W006` | warning | transcript sealed as incomplete (with its code `REC-E…`) |
| `AUD-E019` | error | SSH session opened in the export (`access.session_opened`) without a `transcript.sealed`, or without the seal of its last file (ADR-0041), although it should have ended (`--transcripts`) |
| `AUD-E020` | error | `transcript.sealed` with absent or malformed fields, second seal for the same file, or `segment` that does not follow the previous one |
| `AUD-W007` | warning | SSH session without a sealed transcript, perhaps still open at the instant of the export (`--transcripts`) |
| `AUD-W008` | warning | transcript seal later than the last signed head (`--transcripts`) |
| `AUD-E021` | error | invalid timestamp of a head: malformed fields, hash different from that of the head, head not read yet, or token refused by the anchors of the authority (`--tsa-ca`, with its code `TSP-E…`) |
| `AUD-W009` | warning | time of a timestamp earlier than that of the head it covers, beyond the tolerance and the accuracy of the token |
| `AUD-W010` | warning | transcript purged at its term (`recording.purged`, ADR-0033) whose purge record is not covered yet by a signed head (`--transcripts`) |
| `AUD-W011` | warning | transcript purged in the export but still present in the directory, as sealed: deletion failed or not done yet (`--transcripts`) |
| `AUD-E023` | error | epochs broken (ADR-0034): closed epoch without its closing head or without an `audit.epoch_started` that names it, epoch started without a closing just before, malformed epoch record, or exports of epochs that do not follow one another |
| `AUD-E024` | error | copy of a SIEM (`ostena audit verify-siem`): record covered by a received head, but absent from the copy (gap) |
| `AUD-E025` | error | copy of a SIEM: event received that no record of the export gives (altered, forged, or pseudonymised under another key), or added name that is not that of the directory of the names (`--names`) |
| `AUD-E026` | error | copy of a SIEM: received head malformed, not signed by a trusted key, carried by an event other than its own, or different from another head received under the same number |
| `AUD-E027` | error | copy of a SIEM: no valid head of the chain received, completeness not proven |
| `AUD-W012` | warning | copy of a SIEM: messages of another chain, not compared |
| `AUD-W013` | warning | first files of a recording sealed before the start of the export (epochs, ADR-0034) |
| `AUD-E028` | error | malformed directory of the names (ADR-0036) |
| `AUD-E029` | error | head in ECDSA P-256 alone after a head with a double signature (ADR-0044) |

### Reserved room

- **RFC 3161 timestamping**: carried out by PR 11b (see the continuation), in records of the chain and not in an export frame. The frame of type 3 remains reserved and refused.
- **Hybrid heads v2**: carried out ([ADR-0044](0044-signatures-durables-hybrides.md)). The records do not change.

### Integration into the core

#### Schema (migration `0002_audit_chain`)

- `audit_record`: `seq` (key, at least 1), `body` (the encoded body, from 73 to 8192 bytes: `MIN_RECORD_LEN` and `MAX_RECORD_LEN`), `hash` (32 bytes), `event` (name, for the index `(event, seq)`), `recorded_at`.
- `audit_head`: `head_no` (key, at least 1), `record_seq` (reference `audit_record`), `body` (182 bytes, or 3,499 for a head v2 since migration 47), `hash` (32 bytes), `signed_at`; index on `record_seq`.
- **Append-only**: triggers `BEFORE UPDATE OR DELETE` (per row) and `BEFORE TRUNCATE` on both tables, which raise `insufficient_privilege`; `REVOKE UPDATE, DELETE, TRUNCATE … FROM PUBLIC`. Since migration 25 (ADR-0034), a single exception: the withdrawal of a closed epoch by the owner of the schema.
- **Contiguity**: a trigger `BEFORE INSERT` imposes `seq = max + 1`, `head_no = max + 1` and a head that does not go beyond the last record.
- **Separate roles** (ADR-0011, amendment of 2026-11-26): the role of the service, `ostena_app`, has only `SELECT` and `INSERT` on these tables, without owning them: it can neither modify, nor delete, nor empty, nor disable a trigger, and the core refuses to start if such a right is granted to it (`CORE-E013`). Only the owner of the schema, `ostena_owner`, taken by `ostena core migrate`, still can, like any administrator of the database. **The integrity remains cryptographic** (chaining, signed heads, check of the core and `ostena audit verify`): in M1, with a single owning role, these protections stopped only errors.

#### Writing

- Each addition takes the transaction advisory lock `AUDIT_LOCK_KEY` (above 2^62, it cannot cross that of the migrations of sqlx), reads the end of the chain, checks it against its content and inserts the next record. The lock is held until the end of the transaction: the seq follow the order of the commits, without a gap.
- The addition is **the last statement before the `COMMIT`**, in a `READ COMMITTED` transaction.
- **Only `ostena core run` starts a chain**: identifier drawn at random, `audit.chain_started` at seq 1, under the same lock, hence a single time even if several processes start together, and logged at the warning level so that an unexpected new chain shows. It refuses (`CORE-E011`) if it finds heads without any record. An addition on an empty chain fails (`CORE-E010`, "audit chain not initialised: start the core"): a granting operation is then refused, a protective operation committed all the same. Thus, an administration command never silently replaces emptied tables with a brand new chain.
- The actor of an administration command is the user of the database (`system_user`, `peer:<account>` in production).

#### Classes of write failure

| Class | Events | If the record cannot be written |
|---|---|---|
| **Granting** | `identity.discovered` (before returning the reading, ADR-0067), `alert_destination.created`, `alert_destination.changed`, `alert_destination.deleted`, `alert.tested` (ADR-0066), `agent.release_added`, `agent.update_ordered` (ADR-0063), `audit.journal_read` (before answering, ADR-0055), `vault.rotation_ordered` (before the sending to the vault, ADR-0059), `resource.changed`, `resource.enabled`, `resource.deleted`, `resource.tested` (before the trial), `target_account.enabled` (ADR-0054), `agent.renamed` (ADR-0053), `user.enabled`, `user.invited`, `user.invitation_used` (in the transaction that replaces the factors, ADR-0052), `federation.asserted` (in the transaction that consumes the grant and opens the session), `federation.client_changed` (ADR-0047), `resource.session_end_set` (ADR-0026, section 8), `resource.remote_app_set` (ADR-0048), `supervision_requirement.set`, `supervision_requirement.removed` (ADR-0045, section 7), `recording.searched`, `recording.excerpt_shown` (before showing a result, ADR-0046), `access.session_message_sent` (before the sending of the message, ADR-0045), `access.session_observed` (before showing anything at all, ADR-0045), `checkout.created`, `checkout.approval_added`, `checkout.approved`, `checkout.ordered`, `checkout.shown` (ADR-0038, section 13), `emergency.opened`, `emergency.reviewed`, `emergency.review_overdue` (ADR-0039, section 11), `recertification.opened`, `recertification.postponed`, `recertification.extended`, `recertification.cancelled`, `recertification.closed`, `right.confirmed`, `right.restored`, `right.suspended` by the core (ADR-0040, section 10), `identity.user_updated`, `scim.client_created`, `scim.token_issued`, `scim.departures_allowed`, `scim.group_linked` (ADR-0040, section 9), `agent.enrolled`, `agent.certificate_renewed` (chosen from the insertion of the row `agent`), `enroll.token_issued`, `enroll.token_consumed`, `audit.signing_started`, `core.node_activated` (ADR-0041), `core.vault_paired` (before the installation of the identity, ADR-0038), `core.pair_keys_exported` (before the writing of the envelope, ADR-0041), `core.pair_solo` and `core.pair_restored` (written after the change, which stays done if the write fails), `backup.created` (written after the file, which stays if the write fails), `audit.restored` (just after the restored end; without it, the database is not to be used, ADR-0043), `core.migrated`, `core.migration_reverted` (written by `ostena core migrate` after the change of the schema, which stays done if the write fails: the command then exits with the error `CORE-E010`), `config.waiver`, `core.started`, `audit.break_acknowledged`, `audit.exported`, `grant.key_activated`, `grant.key_withdrawn`, `access.ssh_granted`, `access.web_granted` (in the transaction that records the grant), `gateway.opened`, `gateway.resumed` (in the transaction that marks the grant as presented), `access.session_opened`, `ssh.host_certified`, `gateway_group.updated`, `user.created`, `resource.created`, `rdp_farm.member_set`, `rdp_farm.load_balance_info_set`, `target_account.created`, `target_account.custody_set`, `right.granted`, `login.succeeded`, `login.federated` (in the transaction that opens the session of a federated source), `web_session.reauthenticated` (in the transaction that replaces the digest of the cookie), `user.role_granted`, `user.password_set`, `user.totp_enrolled`, `user.unlocked`, `transcript.sealed` (with the sealed state of the row `session_transcript`; a failure leaves it `recording`, and it is sealed as incomplete at the next start), `access.session_closed` (in the transaction that closes the session, before the acknowledgement given to the agent: without a write, the agent sends the report again), `agent.reports_lost` (written before the acknowledgement given to the agent: without a write, the agent sends the notice again), `device.requested` and `device.approved` (in the transaction that creates or approves the device authorisation), `recording.viewed` (in its own transaction, before serving the file, ADR-0023), `recording.purged` (in the transaction that marks the recording as purged, before the removal of the file), `retention.purged` (in the transaction of the deletions), `retention.hold_added` and `retention.hold_removed` (in the transaction of the hold, ADR-0033), `access.native_granted` (in the transaction that records the grant of the direct door), `rdp.listener_certified` (before the sending of the listener certificate, ADR-0028), `user.data_exported` and `access_history.read` (in their own transaction, the role `audit` checked again, before serving the document), `user.erased` (in the transaction of the erasure) and `user.factors_erased` of the hourly pass (ADR-0033, § 7), `audit.name_hmac_computed`, `audit.epoch_closed`, `audit.epoch_started`, `audit.epoch_retired`, `access.rdp_file_issued` | written in the transaction of the change; the failure cancels and refuses it (`TUN-E029` on the tunnel side, `CORE-E010` otherwise); the core refuses to start |
| **Protective** | `agent.update_cancelled` (ADR-0063), `resource.disabled`, `target_account.disabled` (ADR-0054), `federation.code_replayed` (ADR-0047), `access.session_cut` (in the transaction that writes the order, ADR-0045), `checkout.denied`, `checkout.cancelled`, `emergency.ended`, `right.suspended` by a reviewer (ADR-0040, section 10), `scim.client_revoked`, `scim.group_unlinked`, `agent.revoked`, `enroll.token_rejected` (failures, burning, code), `login_session.revoked`, `user.disabled`, `user.factors_erased` (in the transaction of the deactivation), `right.revoked`, `rdp_farm.member_removed` (with `rdp_farm.load_balance_info_set` when the last member takes the load balancing information away), `login.locked`, `user.totp_reset`, `login.refused` for a known account (in the transaction that counts the failure or reads the account again), `user.role_revoked`, `user_group.member_removed`, `web_session.expired` and `web_session.source_changed` (in the transaction that revokes the session), `transcript.refused` (in its own transaction, after the stop of the stream), `device.denied` (in the transaction that refuses the device authorisation), `access.session_deadline_changed` | written in a savepoint; the change is committed all the same; the failure is logged (`audit.append_failed`, error level) and counted |
| **Best effort** | `alert.failed`, `alert.restored`, `agent.silent`, `agent.back`, `right.ending_soon` (these last three taken up at the next round, ADR-0066), `agent.update_finished` (ADR-0063), `federation.refused`, `federation.token_issued`, `federation.logout_sent` (ADR-0047), `access.session_observation_ended` (ADR-0045), `checkout.refused`, `emergency.refused`, `emergency.review_reminder`, `access_request.ticket_refused`, `recertification.reminder`, `recertification.open_refused`, `right.dormant`, `core.vault_renewed`, `scim.departures_refused`, `scim.client_refused`, `tunnel.agent_connected`, `tunnel.refused` (identified agent), `agent.renewal_refused`, `agent.revocation_applied`, `core.registry_unavailable`, `core.registry_restored`, `core.stopped`, `access.ssh_refused`, `access.web_refused`, `gateway.refused`, `gateway.closed`, `access.session_refused`, `ssh.host_key_refused`, `login_session.revocation_applied`, `login.refused` for an unknown name (no row to lock; length and keyed fingerprint of the name, never the name, ADR-0016), `access.ssh_exec`, `access.ssh_transfer`, `access.ssh_forward`, `access.ssh_request_refused`, `rdp.listener_refused`, `web_app.launched` | bounded queue of 256 events, written by a single task in batches (one lock per batch), with a resumption; the lost events are counted, then recorded by `audit.events_lost` (number, first and last instant) as soon as the chain can be written again. `core.stopped` is written synchronously, in 2 s at most |

Stay in the log only: the refusals of an unauthenticated peer (unknown token, refused handshake) and the events of the listeners.

#### Heads

- **Key**: `[core.audit] signing_key`, a P-256 key generated on the core by `ostena ca key new` and transmitted like the other keys of the core (encrypted systemd credential, file tolerated until 2027-04-30). Its public key is distributed to the auditors. It is announced in the chain by `audit.signing_started` (kid, public key of 65 bytes, heartbeat): after a change of key, the core anchors its check on the last head signed by the old key, whose public key it finds in this record.
- **Check before signature**: under the same lock, the core passes the segment since the previous head (the anchor) through the verifier again, checks that the record covered by the anchor is still there with the same hash, that the column `hash` corresponds to the body, and that the records that it has written itself since the anchor (at most `head_max_records`) have kept their seq and their hash. It then signs the next head, inserts it and logs `audit.head_signed` with the head in text form, its number and the seq covered.
- **Break**: if the check fails, the core logs `audit.chain_broken`, stops signing and `ostena core run` refuses to start (`CORE-E011`). An administrator who has noted and documented the break acknowledges it (`ostena core audit acknowledge-break --seq N`, record `audit.break_acknowledged`): the next check accepts the breaks located before this record and from N, then the signature resumes. The break remains visible to any verifier.
- **Cadence**: a head after each granting or protective record written by the core and at each notification on the channel of the register (the administration commands notify with their record); every `head_interval_secs` (60 s by default) if the end has moved; as soon as `head_max_records` (1000) records are not covered; every `heartbeat_secs` (300 s) even without a change; at start, after the check, and at the stop. At most one head per second.

#### Export and commands

- `ostena core audit export --out <file> [--from-head N]`: streaming export, constant memory (pagination by key of 500 rows, heads merged by covered seq, order of the frames checked at the writing), in a read-only `REPEATABLE READ` snapshot; file created in mode 0600, never overwritten; then `audit.exported`.
- `--names <file>`: also writes the directory of the names of the export, to be kept apart (ADR-0036).
- `ostena core audit head`: the last head, in text form, to be kept outside the bastion.
- `ostena core audit verify --key <public key>…`: verification of the whole chain in the database, same exit codes as `ostena audit verify`.
- `ostena core audit acknowledge-break --seq N`: acknowledgement of a break.

Operating procedure: [verification of the audit](../exploitation/audit-verification.md).

#### Codes of the core

`CORE-E010` (audit write impossible) and `CORE-E011` (inconsistent audit chain), in the table of ADR-0011.

### Continuation: sealed audit (milestone M2, work package L6)

Work package L6 completes the chain: append-only storage of the files that it seals, timestamping of the heads, export to a SIEM, queue of the agent when the core is unreachable. Each part arrives in its PR (11a, 11b…) and is added here.

#### Append-only storage of the sealed files (PR 11a)

Until now, a sealed transcript was protected only by its permissions (0400) and by its fingerprint in the chain: the account of the service, or an error, could truncate it, rewrite it or delete it, which only the verification revealed.

- **Linux attributes** (`ostena_platform::worm`): at its creation, the file is opened in append mode (`O_APPEND`), with its final permissions (0400: the descriptor remains writable), then marked **append-only** (`chattr +a`): it can no longer be truncated, rewritten, renamed nor deleted, only lengthened through the descriptor of the core. At the sealing, after the synchronisation, it becomes **immutable** (`chattr +i`): no modification any more, neither of content, nor of permissions, nor of name.
- **Setting**: `[core.audit] worm`, `"required"` by default; it holds for all the sealed files (transcripts, then RDP recordings, PR 14). At start, the core checks with a probe file that the directory of the transcripts allows it (Linux, file system that handles these attributes: ext4, XFS, Btrfs, tmpfs; capability `CAP_LINUX_IMMUTABLE` of the service); otherwise it refuses to start (`REC-E006`). `"disabled"` comes back to the permissions alone: weakening `CFG-P024`, refused in production, logged in development.
- **Seal**: `transcript.sealed` carries the boolean field `immutable`, read on the disk after the sealing (never assumed). An auditor thus knows which files were protected. Since ADR-0035, it also carries `encrypted` and `recording_kid` when the file is encrypted; the sealed size and SHA-256 are then those of the encrypted file.
- **Resumption**: a file left append-only by a stop of the core is sealed immutable at the next start; if the setting has gone to `"disabled"` in the meantime, the attribute is removed and the file becomes read only.
- **No new dependency**: the calls `FS_IOC_GETFLAGS` and `FS_IOC_SETFLAGS` go through `libc`, already used by `ostena-platform`, the only crate where `unsafe` code is admitted (`// SAFETY:` comments and tests).
- **Outside Linux**: no equivalent; the core runs only under Linux.

Limits: these attributes do not stop an account that itself holds `CAP_LINUX_IMMUTABLE` (root, or the service, which needs it to set them): it can remove them. They protect against any other account and against errors, and the audit chain remains the proof of integrity. A hardware WORM storage or an object locked outside the bastion remains the means of a protection against root. The retention is automated since milestone M3 (ADR-0033): the core itself removes the attribute and the file at their term, after having written `recording.purged`.

#### RFC 3161 timestamping of the heads (PR 11b)

A signed head proves the integrity of what it covers, not its date: whoever holds the signing key can rewrite the chain and sign new heads with the date they want. A timestamp token of a third party (RFC 3161) on the hash of a head proves that this head existed at that time.

- **Setting**: section `[core.audit.timestamping]`, absent by default (no timestamping): `url` (`http://host[:port]/path`, without credentials nor a fragment), `ca` (PEM file of the anchors of the authority, 16 at most, read at start: an unreadable file refuses the start), `interval_secs` (600 by default, 60 to 86400), `timeout_secs` (10 by default, 1 to 60). The absence of the section weakens nothing of what existed: it is not a waiver.
- **Cadence**: at each interval, the core timestamps the last head if it has changed since the last token. As the heartbeat produces a head even without activity, this comes down to one token per interval: a proof of freshness dated by a third party.
- **Request** (RFC 3161, section 2.4.1): SHA-256 digest of the head, random nonce of 64 bits, `certReq` true. HTTP transport (section 3.4): a `POST` `application/timestamp-query`, response 200 of 16 KiB at most, with a delay.
- **Check before writing**: status granted, nonce and digest identical to the request, then the whole token like the verifier (below). A refused token is never written.
- **Profile of the token** (`ostena_crypto::tsp`, strict DER decoder without a decoding dependency): `SignedData` with a single signer, `TSTInfo` v1; SHA-256 digests only (imprint, attribute `messageDigest`); ECDSA P-256 / SHA-256 signature over the signed attributes; attribute `signingCertificateV2` (RFC 5816) mandatory, SHA-256 digest of the signing certificate, which must be the one designated by `sid`; signing certificate carried by the token or present among the anchors; extended usage `id-kp-timeStamping` alone and critical (RFC 3161, section 2.3); chain to an anchor of `ca`, valid at `genTime`, checked by `rustls-webpki`. The algorithms are not negotiated: a token of another family is refused (`TSP-E003`).
- **Record**: `audit.head_timestamped` ("best effort" class, through the queue of the recorder) carries `head_no`, `head_hash`, `stamped_at` (`genTime`, in ms), `policy` (OID of the policy of the authority) and the DER token cut into binary fields `tst_01` to `tst_24` of 256 bytes (6 KiB at most), for a binary field of a record holds 256 of them. The token is in the chain: it is covered by the next head, exported without changing the export format, and the record remains verifiable without the authority.
- **Failures**: each missed attempt is logged (`audit.timestamp_failed`, with its code); the first of a series is also recorded in the chain (`audit.timestamp_failed`, fields `code` and `reason`), the next successful one is logged (`audit.timestamp_restored`). The core continues to work: the timestamping blocks no operation.
- **Verification**: `ostena audit verify --tsa-ca <pem>` (and `ostena core audit verify --tsa-ca`) checks each `audit.head_timestamped`: the designated head must have been read (among the last 64, or older than the last one read), with the same hash; the token is verified against the anchors given, with the same profile, and `genTime` must be equal to `stamped_at`. A discrepancy is `AUD-E021`; a token earlier than its head (beyond the clock tolerance and the accuracy `accuracy`) is `AUD-W009`. Without `--tsa-ca`, the form and the link to the head are verified, not the token. The summary gives the number of tokens, of verified tokens, and the last timestamp (head and UTC time).

Codes of `ostena_crypto::tsp` and of the core:

| Code | Meaning |
|---|---|
| `TSP-E001` | malformed timestamp token or response (strict DER, bounded sizes, mandatory attribute absent) |
| `TSP-E002` | timestamp refused by the authority (status and text of the authority) |
| `TSP-E003` | algorithm not admitted (only SHA-256 and ECDSA P-256 / SHA-256) |
| `TSP-E004` | invalid signature of the token |
| `TSP-E005` | certificate of the authority refused (chain, validity at `genTime`, extended usage, absent) |
| `TSP-E006` | token foreign to the request (digest or nonce) |
| `TSP-E007` | authority unreachable or outside the protocol (connection, delay, HTTP status, size) |

Choices:

- **In the chain rather than as an export frame**: the reserved room provided for a frame of type 3. A record avoids a migration (the token has no table), keeps a single export format, and puts the token under the protection of the chain. The cutting into 24 fields is the price of the limit of 256 bytes per binary field, without changing the record format v1.
- **HTTP without TLS**: the request carries only a digest, the response is signed and entirely verified. An intermediary can only make a timestamping fail, which shows (`audit.timestamp_failed`), never have a false one accepted. It is the transport of RFC 3161, and that of the usual authorities.
- **New dependency**: `rustls-webpki` becomes a direct dependency of `ostena-crypto` (already present through `rustls`, same version, ISC) for the validation of the chain of the authority with the extended usage `id-kp-timeStamping`. The HTTP client is that of `hyper`, already present (feature `client` added to the core).
- **In CI and offline**: a test authority (`ostena_crypto::tsp::testing::TestTsa`, feature `testing`) produces real tokens; the test of the core serves it over HTTP on the loopback. The parser of the responses has its `proptest` tests and its fuzz target `tsp_response`, whose corpus is replayed in tests.

Limits: the authority must sign in ECDSA P-256 / SHA-256; an RSA authority is refused (`TSP-E003`). The revocation of the certificate of the authority (CRL, OCSP) is not checked: the auditor chooses their anchors and can remove them. A timestamp proves that a head existed at a time, not that it has not been replaced afterwards: the exports, or the timestamped heads, must be kept outside the bastion.

#### Syslog TLS export in OCSF (PR 11c)

The chain is the proof; a SIEM receives a copy of it, continuously, for correlation and alerting.

- **Setting**: each `[[audit.outputs]]` of the configuration file of the core is a collector: `kind = "syslog"`, `address = "host:port"`, `transport = "tls"` (default), and a table `tls`: `ca` (PEM bundle of the authorities of the collector, only trust), `server_name` (name expected in its certificate, the host of `address` by default), and for the mutual authentication `certificate` (PEM chain of the core) with `private_key` (ECDSA P-256 key, systemd credential only). The inconsistencies of `tls` are refused at validation (`CFG-V021`). At start, the core refuses any other audit output (file, standard output, syslog in clear or without `tls`) and reads the bundles and keys before writing anything at all (`CORE-E007`, `CORE-E006` for an unreadable key). Without an output, nothing changes.
- **Transport** (RFC 5425): TLS 1.3 over TCP, frozen profile of the tunnel (`ostena_crypto::tls::syslog`, ADR-0009: `TLS_AES_256_GCM_SHA384`, `SecP256r1MLKEM768`, ECDSA P-256), octet-counting frames (`MSG-LEN SP SYSLOG-MSG`).
- **Message** (RFC 5424): facility 13 (*log audit*), severity according to the outcome (success: 6, refusal: 5, failure: 4), time of the record (RFC 3339, milliseconds, UTC), `HOSTNAME` of the machine, `APP-NAME` `ostena`, `MSGID` `audit`, no structured data, and the OCSF event in JSON as `MSG`. The JSON is in ASCII (any other character escaped as `\uXXXX`): no BOM.
- **OCSF event** (schema 1.3.0), one per record, class *Base Event*:

| OCSF field | Value |
|---|---|
| `class_uid`, `category_uid`, `activity_id`, `type_uid` | 0, 0, 99 (*Other*), 99 |
| `message`, `metadata.event_code` | name of the event (`agent.enrolled`…) |
| `metadata.uid` | `<chain>:<seq>`, unique: a collector discards a duplicate by this field |
| `metadata.correlation_uid`, `metadata.sequence` | chain identifier, seq |
| `metadata.product` | `Ostena`, version of the binary; `metadata.log_name`: `audit`; `metadata.version`: `1.3.0` |
| `time` | time of the record (ms) |
| `severity_id` | success 1 (*Informational*), refusal 3 (*Medium*), failure 4 (*High*) |
| `status_id`, `status`, `status_detail` | 1 *Success* or 2 *Failure*; `success`, `refused` or `failure` |
| `actor.user.name`, `actor.user.type_id` | actor; user 1, administrator 2, core 3 (*System*), agent and peer 99 (`type`: `Agent`, `Peer`) |
| `unmapped` | all the fields of the record, under their name; binaries in hexadecimal, UUIDs in text |

  The events are all in the generic class: sorting them by OCSF family (authentication, API activity…) is a possible evolution, without a change of the transport.
- **At-least-once delivery**: the core sends the chain in order, in batches of 256, and reads what follows every second. The **position** of a collector (last seq written and flushed to it) is itself a record of the chain, `audit.forwarded` (fields `destination` and `last_seq`, best effort), at most once per minute and only if other records have been sent since. At start and after each lost connection, the sending resumes after the last position: at worst, one minute of records arrives twice, nothing is missing. A new destination receives the whole chain from seq 1. No migration: the position is read again in `audit_record` through its event index.
- **Alerts** (PR 15 of milestone M4): `emergency.opened` and `emergency.review_overdue` are critical (OCSF 5, syslog 2, CEF 10) whatever their result. Their writing wakes the export up, even during a wait before a new attempt; if it is late, they go ahead, then leave again at their place in the order. The position counts only what left in order: the resumption and the proof of completeness do not change, and the collector discards the duplicate by `metadata.uid`. The list is closed (`ostena_audit::siem::ALERTS`): one more alert is decided here.
- **Failures**: a collector that is unreachable or refuses the handshake (`SYS-E001`), a connection lost during the sending (`SYS-E002`): logged at each attempt (`audit.forward_failed`), recorded once per series (`audit.forward_failed`, fields `destination`, `code`, `reason`), the return logged (`audit.forward_restored`). New attempt after 1 s, then a delay doubled up to 60 s. The export blocks no operation of the core.
- **Reading of the frames**: `ostena_audit::siem` writes the messages and strictly reads back frames and RFC 5424 headers (`FrameDecoder`, `parse_message`, code `AUD-E022`), for the tests and for whoever checks what a collector received. Property tests and fuzz target `syslog_frame`, whose corpus is replayed in tests.
- **Pseudonymisation** (milestone M3, GDPR work package, R8, gap E9; **modified by ADR-0036**: without a setting, the export carries only the references of the chain, no name in clear any more; with the key, the pseudonyms are added after the event; `core.audit.siem_names` adds the names in their place. The text that follows describes the key and the computation, unchanged): with `core.audit.siem_pseudonym_key` (32 bytes, preferably a systemd credential, file tolerated like the other keys of the core, `CFG-P011`/`CFG-P012`), the core replaces in what it sends to the collectors, and only there, the texts that designate a person by `ps-` and the first 16 bytes, in hexadecimal, of `HMAC-SHA-256(key, "ostena/siem-pseudonym/v1\0" ‖ text)` (`ostena_audit::siem::pseudonymized`, `ostena_core::forwarding::Pseudonyms`): fields `name`, `display_name`, `directory_dn`, `principal`, `account`, `reason`; IP address of `client_addr` and `peer_addr`, without the port; actor of an administrator or of a peer. The UUIDs (users, sessions, agents), the fingerprints and the other fields stay: one same text keeps one same pseudonym, correlation and alerting remain possible, the resolution is made only on the bastion. `metadata.uid` and the rest of the OCSF event do not change. The setting holds for all the collectors; without it, the export stays in clear (option, M3 plan). The chain, its export and `ostena audit verify` are not touched. Changing the key changes all the pseudonyms.

Limits: RFC 5425 has no application acknowledgement; "written and flushed" does not prove the reception, hence the resumption after the position and the deduplication by `metadata.uid`. A message can exceed 8 KiB (up to 64 KiB for a record of 8 KiB with binary fields): the collector must accept messages of this size. The collector must offer `SecP256r1MLKEM768` and an ECDSA P-256 certificate (for example OpenSSL 3.5 or more recent on the collector side). The heads also leave for the SIEM since milestone M3 (next paragraph); the revocation of the certificate of the collector is not checked. The throughput is bounded by the reading (256 records per round trip): well above the writing pace of the chain.


#### Heads to the SIEM and proof of the received copy (milestone M3, line 12)

A head is useful against truncation and rewriting only if a copy of it is kept outside the bastion ("Accepted risks"). The SIEM collector is that place, already fed continuously.

- **Heads sent**: each signed head leaves for each collector, after the records that it covers: RFC 5424 message of severity 6, `MSGID` `head`, and an OCSF event *Base Event* `audit.head` (`metadata.uid` `<chain>:head:<number>`, `metadata.sequence` the covered seq, time of the head, actor the core) whose `unmapped` carries the text form (`head`, verifiable with the public key alone), `head_no` and `record_seq` (`ostena_audit::siem::head_message`). Never pseudonymised: a head carries only hashes. After a reconnection, the last head that covers the position leaves again, then all the following ones. No setting: a collector that does not want the heads filters them by `MSGID`.
- **Proof**: `ostena audit verify-siem --received <copy> --export <export> --key <public key> [--pseudonym-key <key>] [--format frames|lines]` (`ostena_audit::siem::check`), offline. It verifies the export like `ostena audit verify`, then: each message is a strict message of `ostena` (`AUD-E022`); each received head is signed by a trusted key and its event is exactly the one that the core writes (`AUD-E026`); the export contains the record covered by each received head, with the same hash (`AUD-E013`, truncation or rewriting after the reception); any record of the export up to the last one covered by a received head is in the copy (`AUD-E024`); any received event is, byte for byte, that of a record of the export (`AUD-E025`), the version of the product aside (the core may have been updated) and, with `--pseudonym-key`, with the same pseudonyms. Without a received head, the completeness is not proven (`AUD-E027`). The duplicates (at-least-once delivery) are counted, not held against it; the records later than the last received head are "not received yet". Exit codes of `ostena audit verify`.
- **Memory**: one hash and the `metadata.uid` per distinct received event, and the heads of the chain; the export is read as a stream. For a very large copy, one verifies in slices (partial export `--from-head` and the copy of the same period).
- **What the copy does not allow alone**: an OCSF event carries neither the body of the record nor its hash, the proof therefore requires the export. Sending the hash of each record would allow the copy to be verified without the bastion, but would open again, on a pseudonymised export, the confirmation of a guessed name by computing the hash again (the pseudonym is keyed precisely to prevent it): rejected.
- **Laboratory**: a test collector (example `siem_collector` of `ostena-audit`, image `ostena/siem-lab`, outside the product) and `lab/siem-check.sh` play the proof end to end, in CI (job `docker`); see `docs/exploitation/siem.md`.

#### CEF format (milestone M3, F-14, 2026-12-23)

Some SIEMs do not read OCSF. Each `[[audit.outputs]]` chooses its format, `format = "ocsf"` (default) or `"cef"`: *ArcSight Common Event Format*, version 0, according to its public specification. Everything that precedes holds for both: transport, RFC 5424 header, `MSGID`, order, positions, resumption, heads, pseudonyms.

- **Mapping** (`ostena_audit::siem::cef`, complete table in `docs/exploitation/siem.md`): a key of the CEF dictionary when it has the same meaning (`rt`, `suser`, `src`, `duser`, `dhost`, `dpt`, `outcome`, `reason`, `externalId`…), a labelled custom field for what a SIEM correlates (chain, code, sessions, resource, bytes), and `Ostena<Field>` for all the rest: no field of the record is omitted. Severity 1, 5 or 8, that is *Low*, *Medium*, *High* as in OCSF.
- **`suid` and not `suser` for a user**: the record carries only their UUID, not their name. Putting it in `suser` would mislead the rules that expect a name.
- **Escaping**: `\` and `|` in the header; `\`, `=`, `\n` and `\r` in the values. The specification says nothing of the other control characters: they become U+FFFD, like U+2028 and U+2029, so that a message always fits on one line. A property test reads the events back with a strict CEF parser and finds exactly the expected fields, whatever the texts.
- **Lengths**: those of the dictionary, a text that is too long is cut and ends with `…`. A SIEM that cut by itself would make the event different from the one that the core wrote, and the copy unprovable.
- **Proof**: `verify-siem` computes the event again in the received format, and compares to the byte, the version of the product aside. A copy can mix the two formats. For a cut text, it is proven that the event is indeed that of the core, not that it says everything.
- **Limits**: the types are lost (everything is text); the keys `Ostena<Field>` require a mapping in some SIEMs; the event does not carry the hash of the record, for the reason given above. No CEF version 1 (IPv6 addresses in `src`, 64-bit counters), which not all the collectors read. No commercial SIEM has been tried.

Rejected: an RFC 3164 syslog header, often associated with CEF. It has neither a year, nor a time zone, and `verify-siem` requires a strict header.

#### Encrypted queue of the session reports of the agent (PR 11d)

The report of a session (`session_closed`: reason, bytes in each direction, and since PR 6b of milestone M4 the final host of an RDS farm) makes `access_session` pass to the closed state and writes `access.session_closed`. Until now it was sent once: lost if the core was unreachable beyond the grace, or if the agent restarted. It now goes through a queue on the agent.

- **Acknowledgement**: each report carries a number (`report_id`) and the end time (`closed_at`, Unix seconds). The core applies it, then answers `report_ack`. The agent keeps the report until this acknowledgement and sends the whole queue again at each connection, then every 30 s what remains without a response. The core applies a report once: a new sending of a session already closed is acknowledged without changing anything. The end time is that of the agent, bounded by the time of the core and never before the opening: a report that arrives late keeps the real time of the end.
- **Encrypted**: the queue (`reports.queue`, in the directory of the anti-replay journal) is a single AES-256-GCM envelope (`ostena-crypto`, associated data `ostena-report-queue-v1`), under a key specific to the queue (`reports.key`, 32 bytes drawn at the first start, private permissions like the key of the agent). Each change rewrites the file atomically (private file, synchronised, renamed). Since M5, a single task writes, outside the sessions: the changes that arrived during a write leave together in the next one (thousands of sessions can end at the same instant), and a report is sent only once in the file. Before, two simultaneous ends could get in each other's way and leave a report in memory only. The end of a session always waits for its report to be written. A key of another length stops the start.
- **Bounded, without a silent loss**: 8,192 reports at most (1,024 before M5). A report that does not fit is discarded, logged at once (`agent.report_queue_full`, error) and counted. The count, with the first and the last instant, leaves for the core like a report (`reports_lost`), before the reports kept. The core writes it in the chain (`agent.reports_lost`, fields `agent_id`, `lost_count`, `first_ms`, `last_ms`, `complete`), then acknowledges it: the notice is removed only once written. A report discarded while the notice is on its way leaves in a following notice. An unreadable file (altered, other key) is put aside (`reports.queue.corrupt-<timestamp>`, `agent.report_queue_unreadable`) and reported in the same way, unknown number (`complete` false). A failure to write the file is logged (`agent.report_queue_write_failed`): the queue stays in memory and leaves as soon as the link allows it.
- **Protocol**: the version remains 1 (additions of messages and of fields, agent and core delivered together; ADR-0008).

This queue is the only session data kept on the disk of the agent; the transcripts are never written there (ADR-0016). It contains only the report (session identifier, reason bounded to 128 characters, bytes, time), no secret.

Limits: the key is beside the queue, on the same machine: the encryption protects a copy of the file alone or a backup, not against an administrator of the agent. The delivery is at least once: a restart between the writing of a notice by the core and its acknowledgement can write it twice. `access.session_closed` is granting since 2026-12-23: the acknowledgement follows the writing of the event, in the transaction that closes `access_session`. Before, a core killed between the acknowledgement and the writing of its queue lost the event without counting it. Counterpart: as long as the chain cannot be written, the session stays open in the database and its report waits at the agent.

## Consequences

- An auditor verifies an export with an `ostena` binary and the public key, offline, without a secret. The decoders are a few hundred lines without a dependency, covered by two fuzz targets (`audit_decode`, `audit_verify`) whose corpora are replayed in tests on the stable toolchain, and by a model of the chain in `proptest` that applies a random alteration to each export.
- The format is not a standard: a third-party tool implements it according to this ADR. Any evolution goes through a new version, and the unknown versions are refused.
- **Accepted risks**:
  - **Truncation**: deleting the end of the chain and the heads that cover it gives a consistent export. It is detectable only with an external copy of a more recent head (`AUD-E013`) or by the freshness (`AUD-W004`, last head too old at the moment of the export). The operating procedures will have to provide for the regular taking of heads out of the core.
  - **Compromised core**: whoever controls the core and its signing key can rewrite the whole part of the chain that is not covered yet by a head taken out of the core. No internal mechanism (HMAC included) remedies it; only the external heads and the timestamping by a third party (PR 11b) bound it.
  - **Long-lived classical signatures**: a head must remain verifiable for years. ECDSA P-256 is not resistant to a quantum computer; the question will be examined again with the ML-DSA-65 hybrid heads (ADR-0009). A future forgery would require breaking the public key, and an RFC 3161 timestamp earlier than that date would make it visible.
  - **SHA-256 and not SHA-384**: the ANSSI guide recommends digests of at least 384 bits if a post-quantum security is aimed at (ADR-0009). SHA-256 is retained to stay aligned with ECDSA P-256 / SHA-256 and with the grants; a passage to SHA-384 would be made with a new version of the records and of the heads.
- The code `AUD-E004` also covers an error in reading the file; the command distinguishes it by its exit code 3.
- **Cost for the enrolment**: the granting record adds about 0.5 ms to the writing of an enrolment or of a renewal (local measurement, PostgreSQL 16 in a container: 5.1 ms instead of 4.5 ms, the synchronisation of the `COMMIT` dominating). The signature of a head is not made on this path, but it holds the lock for the time of the check of the segment (7.5 ms for 600 records), which the cadence bounds by `head_max_records`.
- **Complete erasure**: an administrator of the database can empty both tables. The core then refuses any granting operation until its restart, which creates a new chain (different identifier, `audit.chain_started` as a warning). This erasure is proven only by the heads kept outside the bastion (other chain identifier, `AUD-E005` or `AUD-E013`) or by the chain identifier that the auditor has noted. A hardening is noted in the points to settle (state kept outside the database).
- **Truncation seen from the inside**: the check of the core starts from the last head present in the database. A truncation that also deletes the heads that covered the end passes this check; only the external heads and the freshness reveal it, hence the procedure of copying the heads outside the bastion. A truncation under the last head (records deleted, head kept) is a break, which can be acknowledged only once the chain has gone back beyond the seq covered by this head.
