<!-- source: f44871939e3b -->
# ADR-0038: Separate vault

- **Status**: Proposed
  - PR 1 of the [M4 plan](../plan-m4.md): this document, without code. PRs 7 to 11, 19 and 20 implement it (section 17).
  - PR 7a: unsealing, master keys, format at rest, database, sheets and `ostena vault …`. Details brought by the implementation: sections 7, 8, 15 and 17.
  - PR 7b: sealed log of the vault (section 9), which lifts the refusal of the production mode (`VLT-E024`, withdrawn).
  - PR 8: authority and listener of the vault, pairing of the core and of the agents, renewal, revocation. Details: sections 3, 4, 9, 15 and 17.
  - PR 9a: release for RDP and VNC, relay by the core, source of the secret per account, reconciliation of the two logs. Details and deviations: sections 4, 5, 6, 9, 10, 14, 15 and 17. Remain the web applications (PR 9b) and the SSH certificates (PR 10).
  - PR 10: SSH authority of the vault and certificates of 5 minutes, for the native and portal SSH sessions. Details and deviations: sections 9, 10, 11, 14 and 15.
  - PR 9b: web applications. Details: sections 5, 10, 14, 15 and 17.
  - PR 11: rotation of the passwords, Active Directory and Linux. Details and deviations: sections 4, 9, 12, 14, 15 and 16.
  - PR 19: viewing of a password and screens of the portal. Section 13 rewritten: the password no longer goes in clear through the core. Details: sections 9 and 15.
  - Replacement of the SSH authority (remainder of PR 10). Details: sections 9, 11, 15 and 16.
  - 2026-12-27: from the portal, a paired core can **request** the vault to change a password as soon as no session uses it ([ADR-0059](0059-coffre-dans-le-portail.md)). It still can neither deposit a secret, nor change a destination, nor enrol an agent.
- **Date**: 2026-12-23
- **Complements**: ADR-0004 (grants), ADR-0008 (tunnel, enrolment), ADR-0009 (vault, hybrid cryptography), ADR-0010 (keys of the agent on the targets), ADR-0019 (secrets of the RDP accounts), ADR-0029 and ADR-0030 (VNC and web secrets)

## Context

Today, the secrets of the targets live on the agents:

- one file per account for RDP, VNC and the web applications (`accounts_dir`), encrypted by DPAPI under Windows or by a systemd credential bound to the TPM under Debian; an administrator of the agent can decrypt them (ADR-0019, consequences);
- a permanent SSH key per agent, deposited in `authorized_keys` on the targets (ADR-0010).

Three defects follow from this. A compromised agent gives away **all** the secrets of its group, not only those of the open sessions. A password changes only if somebody changes it by hand, on the target and on each agent. And nothing attests, outside the bastion, which secret served which session.

Constraints:

- the vault is added to a platform **in service**, without a reinstallation nor a session cut; without a vault, everything works as today;
- it never lives on the bastion, and **opens no connection to it**;
- it refuses a grant already consumed, a grant of another zone, an account different from that of the grant and a gateway that is not enrolled;
- the grant carries the authorisation, never the secret (ADR-0004), and its format can hardly grow any more (7 bytes);
- the cryptography is that of ADR-0009: P-256 + ML-KEM-768 envelope, ECDSA P-256 + ML-DSA-65 signatures, everything in `ostena-crypto`;
- offline operation.

## Decision

### 1. Threat model

| Attacker | What they obtain | What bounds it |
|---|---|---|
| Disk, database or backup of the vault stolen | encrypted secrets, the names of the accounts and of the targets | master key absent from the disk (section 7) |
| Compromised agent (root) | the secrets of the **active** sessions that it carries, those of the grants that it receives as long as it is compromised, the Kerberos tickets in cache | one secret per grant, single use, group of the agent, rotation after a session (section 11), revocation |
| Compromised core | **it can sign grants** for any user and any account, and open sessions through an honest agent | it receives no secret: envelope for the agent (section 6), destination set by the vault (section 5), ceilings and alerts, log of the vault |
| Core **and** agent compromised together | all the secrets releasable to the group of this agent, at the pace of the ceilings | groups authorised per secret, ceilings, independent log; it is a major incident, which nothing here prevents |
| Administrator of the bastion | nothing on the vault | another machine, other accounts, another administrator |
| System administrator (root) of the unsealed vault | everything | out of reach of the software: hardening, two people, exported log |
| Network between bastion and vault | nothing, even later with a quantum computation | hybrid TLS 1.3, and a hybrid envelope on top |

The vault **does not replace the access decision**: the core decides, the vault verifies that what is requested of it corresponds to a signed decision, a single time. It reduces what the compromise of the core yields; it does not make it harmless.

### 2. Separation: machine, database, administrator, package

- **Dedicated machine**, physical or virtual, in a zone that the agent and the core reach, and which does not reach the bastion. The combination with a core or an agent on the same machine is refused in production (`CFG-P037`, section 15).
- **Its own database**: PostgreSQL 16 local to the vault, through a Unix socket and `peer`, with the same owner / service separation as ADR-0011 (`ostena_vault_owner`, `ostena_vault_app`) and its own series of migrations.
- **Its own administrator**: the administration is done on the vault, by `ostena vault …`, under a system account distinct from that of the service. No role of the core administers the vault; the core can neither deposit a secret there, nor change a destination, nor enrol an agent.
- **Crate `ostena-vault`, role of the single binary**, without a dependency on `ostena-core` nor the reverse. The common formats stay in their crates (`ostena-grant`, `ostena-audit`, `ostena-crypto`). The code is loaded only if the role `vault` is launched; its footprint on an agent is measured by `xtask footprint`.
- **Its own package** `ostena-vault` (Debian 12), with its service account, its hardened systemd unit and its offline bundle.

### 3. Identities and pairing

**The vault has its own authority**, created at the initialisation: ECDSA P-256, whose fingerprint is displayed once and noted by the administrator of the vault. It signs the server certificate of the vault and the client certificates of the core and of the agents **for the vault**. It is distinct from the root and from the issuing CA of the core (ADR-0008): a compromised core issues agent certificates, it must not issue any that the vault accepts.

**The vault only listens.** The pairing scheme considered first had the vault call the core; it contradicts the flow rule and it is abandoned.

*Core.* (1) `ostena vault peer token --role core` on the vault: token of 256 bits, single use, 15 min. (2) `ostena core vault pair` on the core, address and fingerprint read in `[core.vault]`, token typed without an echo or read on the standard input: the core connects, accepts only the authority whose fingerprint is given, proves the possession of its new key, presents the token and the public grant keys. (3) The vault displays the fingerprint of the grant keys; the administrator of the vault compares it with the one displayed by the core, then validates (`ostena vault peer confirm <id> --fingerprint …`). Nothing is releasable before.

*Agent.* `ostena vault peer token --role agent --group <uuid> --agent <uuid>` then `ostena agent vault-enroll`. The agent creates two keys: a P-256 mTLS key and a **hybrid envelope key** (P-256 + ML-KEM-768). The vault records both with the identifier of the agent and its group. The token itself is **never sent**: the request carries an HMAC under the token, on the direct path as tomorrow through the relay of section 6 (PR 9), where the core will see the message pass.

Common rules, taken from the enrolment of ADR-0008: token consumed before the issue, burnt at the third failure, proof of possession bound to the channel, security event on a suspicious failure, no PKCS#10. The listener serves the pairing only as long as a token is valid.

- **Duration**: client certificates of 90 days, renewed before their term through the existing channel, with a new key.
- **Rotation of the grant keys**: the core announces the new key through its authenticated channel. The vault accepts it and writes it in its log as a security event. Requiring a human validation at each rotation would bring nothing against a compromised core, which already holds the active key.
- **Revocation**: `ostena vault peer revoke`, immediate effect, connections closed. Revoking an agent at the core does not revoke it at the vault automatically if the core is unreachable or compromised: the incident procedure requires **both** actions; the core also transmits its revocations, which the vault applies (a revocation only restricts).

**Implementation (PR 8).**

- *Authority*: P-256, 20 years, drawn at the first unsealing that finds none. Its key is encrypted under the master key (binding of type `0xfe`): a sealed vault issues nothing. No rotation of the authority: changing it requires pairing everything again.
- *Proof*: the client signs with its new key, and seals by HMAC-SHA-256 under the token, one same statement: nonce of the vault for this connection, fingerprint of the server certificate, identifier of the token, digest of what it declares (grant keys, or identifier, group and envelope key), new public key. A captured request cannot be replayed, neither on another connection, nor before another server, nor with other keys.
- *Tokens*: in the memory of the vault only (64 at most), lost when it is closed again or stopped. Spent before the issue, hence lost too if the issue fails. A new token for the same agent cancels the previous one. The token names the agent and its group: it serves no other.
- *Register*: one row per peer, tagged under the master key. A modified row, envelope key included, is no longer accepted. The revocation erases the tag; it works with a sealed vault.
- *Envelope key*: received in the request of the agent, under the token that the administrator of the vault made for it. No message of the core carries any.
- *Fingerprint of the grant keys*: SHA-256 of a domain, of the version of the set and of the sorted keys with their withdrawal date; a set that carries hybrid keys has its own domain and adds them, a set without a hybrid key keeps its fingerprint. After the validation, a set of a higher version is admitted on its own and logged; an equal or lower version is refused (`VLT-E021`).
- *Renewal*: at two thirds of the duration, with a new key that signs the request. The old certificate remains valid until the first use of the new one, then it is refused: a lost response locks nobody out, and a stolen key does not survive the renewal.
- *Files*: the identity of the core is in `core.vault.state_dir/identity.pem`, that of the agent in `vault-identity.pem` beside the log of the grants, in 0600. They are not systemd credentials: the service writes them again at each renewal. The database of the core keeps nothing of it.
- *Revocations of the core*: the core announces its revoked agents, once per start then at each new revocation, within the minute. The vault applies them only from a validated core, and only to agents.

### 4. Protocol

TCP, TLS 1.3 with the frozen profile of the tunnel (`SecP256r1MLKEM768`, AES-256-GCM, P-256 certificates, neither resumption nor 0-RTT), client certificate required outside the pairing. Strict JSON messages prefixed with their length, 16 KiB at most, one request and one response at a time per connection, like the enrolment protocol. No HTTP: no browser nor third-party tool speaks to the vault. The agent keeps a connection open so as not to pay for the handshake at each session. The decoder has its fuzz target (`vault_protocol`).

**Implementation (PR 8).** Crate `ostena-vault-proto`, linked by the vault, the core and the agent: neither the core nor the agent link `ostena-vault`.

- Two ALPN protocols. `ostena-vault/1`: client certificate required and present in the register. `ostena-vault-pair/1`: without a certificate, a single request, served only as long as a token is open.
- The vault speaks first: version and nonce, or `VLT-E001` if it is sealed. Requests: `pair`, then `status`, `renew`, `grant-keys` and `revoke-agents`; the last two are admitted only from a core. The names `release` and `released` are reserved for PR 9 and refused until then.
- Bounds, fixed: handshake and request in 5 s each, silence of 15 min between two requests, 256 connections, 16 per address, 32 unauthenticated. Behind a NAT, 16 connections are shared by all the agents of the address.
- A revocation closes the open connections of the peer at once, without waiting for the next request.
- An internal error of the vault is never described to a client: it receives a code, the detail stays in the log of the service.

**Implementation (PR 9a).** `release` and `released` are served; `relay`, admitted from the core only, carries a request of an agent. A message is 32 KiB at most, instead of 16: the envelope of a secret of 4096 bytes and its destinations did not fit in it. The agent keeps a connection open and uses it again within 5 min, without a maintenance message; beyond that, it opens another. A reused connection that turns out to be dead is worth a second attempt, a single one, on a fresh connection. Each attempt is bounded to 2 s.

**Implementation (PR 11).** `sessions-ended`, admitted from a validated core only, carries the jti (256 at most per message) of the closed sessions that used a password of the vault. The core sends it with its other announcements, every minute, for the sessions closed 24 h ago at most. A jti unknown to the vault is ignored. A compromised core can lie: it brings a rotation forward or delays it, nothing more.

**Since [ADR-0059](0059-coffre-dans-le-portail.md).** `change`, admitted from a validated core only, requests to change the password of accounts designated by resource and by name. The response says, account by account, what was done; never a value.

### 5. Release bound to the grant

**Sheet of a secret**, written by the administrator of the vault: resources (UUID of the core) and account, type, authorised gateway groups, and **destinations**: address or name, port, and proof of identity of the target (SSH host key, certificate fingerprint, or name under a PKI).

**Request of the agent**: the signed grant (184 bytes, or 3,501 with a double signature: the only one admitted as soon as the core has a hybrid key, [ADR-0004](0004-format-des-grants.md)), the identifier of the sign-in session, the account, a nonce, the whole signed by its key. The agent presents it after having verified and consumed the grant on its side and received the session parameters, as today.

The vault checks, in this order:

1. certificate of the agent known and not revoked (`VLT-E002`);
2. signature and validity of the grant, by `ostena-grant` and the paired key set (`GRT-E…`);
3. audience of the grant equal to the group **under which the vault enrolled** this agent (`VLT-E003`);
4. account: `Binding::of(sign-in session, account)` equal to the binding of the grant (`VLT-E004`). The grant does not name the account, but it allows the one presented to be verified (ADR-0004);
5. secret existing for (resource, account), and group among its authorised groups (`VLT-E005`);
6. ceilings (`VLT-E006`): releases per minute and per hour, per agent and in total; an excess refuses and alerts;
7. **consumption of the jti in the database of the vault** (`VLT-E007`), in the same transaction as `secret.released`, committed before the sending.

The single use of the vault is independent of those of the agent and of the core: a compromised core cannot "forget" a jti for the vault. A jti is kept one hour after the expiry of the grant, as on the agent. A response lost after step 7 burns the grant: the user requests another.

**The response carries the secret and its destinations.** The agent compares the pinned destination of the session (ADR-0005) and the identity of the target with those of the vault, and refuses if there is a discrepancy (`VLT-E008`), before using the secret. Without this check, a compromised core would send an honest agent to present the password to a machine of the attacker: in RDP delegation, that machine would receive it in clear.

**Erasure.** The secret is held in a `Secret<…>`, never written on the disk of the agent nor cached between two sessions. RDP and VNC erase it after the authentication. **A web application in `Basic` or in a header keeps it until the end of the session**, because it leaves with each request (ADR-0030); a form erases it after its sending. The TGT cache of the agent is indexed by the version of the secret and emptied when it changes.

**Implementation (PR 9a).**

- *Order*: the seven checks are made in the order above. The grant is spent, and the secret decrypted, only once the first six have passed. A core that is not validated (section 3) causes nothing to be released: its grant keys do not count, and it does not relay.
- *Ceilings* (`[vault.limits]`): per agent, 60 per minute and 600 per hour; for all, 300 and 3000. They are counted in the database: a restart does not reset them to zero.
- *Barrier*: a grant issued before the last unsealing, plus 5 s for the clocks, is refused (`VLT-E007`). It holds at **each** unsealing and not only after a restoration, which the vault cannot recognise. Cost: the sessions requested within the 5 s that follow the opening are refused, the user starts again.
- *Two validated cores* (pair of nodes): the key set of the highest version prevails; at an equal version, both count. A replaced core is revoked.
- *When*: the agent requests the secret as soon as the session opens, before reaching the target, because the grant lives only 60 s.
- *Destinations*: all the addresses of the session must be covered by the sheet, with the proof of identity that the agent will really require of the target. In an RDS farm (ADR-0042), **each member** must be a destination of the sheet: the broker can send the session to any of them. A target without a proof of identity (old VNC security, ADR-0029) cannot have its secret in the vault: `VLT-E008`, without spending the grant.
- *Deviation, erasure in RDP*: the password stays in its `Secret<…>` **until the end of the session**, not only until the authentication. The redirection to a farm member and the closing of a session (ADR-0026) authenticate again, when the grant is already spent. In VNC, it is erased after the handshake.
- *Refusals recorded*: `secret.release_refused`, at most 60 per agent and per minute, so that a compromised agent does not fill the chain. The log of the service has them all.

**Implementation (PR 9b), web applications.**

- *Same request, same seven checks* as RDP and VNC, directly or through the core. The agent requests the secret at the opening of the session of the application, before the first request to the target.
- *Proof of identity*: that of ADR-0030. A web destination carries `spki-sha256=` (the pinned public key fingerprint) or `pki-name=` (the name, under the customer's PKI).
- *Each origin* of the application must be a destination of the sheet: the secret leaves for the one that requests it, and a page can lead from one to the other. An origin designated by a **name** is covered only by a destination of the same name, never by an address: the proxy resolves this name again at each connection. An origin without pinning and designated by an address has no verifiable identity: `VLT-E008`.
- *Erasure*: the password of a form is removed from the session at the moment of the sending, and erased as soon as the body of the request is written. In `Basic` or in a header, it lives as long as the session.
- *Application without a played authentication* (`none`: the user signs in by hand): nothing is requested from the vault, even if the account is there.
- *Version of the tunnel*: the message `session_params` of an application in the vault is of version 3. An older agent would have read it without understanding where the secret comes from, and would have looked for its file: the core refuses it the session.

### 6. Envelope and relay of the isolated zones

The secret always travels in a **hybrid envelope** for the key of the requesting agent (`ostena-crypto`, PR 2), even on the direct path; the associated data bind the agent, the jti, the secret, its version and the nonce of the request. A single format, a single code path to test.

- **Direct path**, by default: agent → vault.
- **Relayed path**, `[agent.vault] via = "core"`: an agent of an isolated zone has an outgoing flow only to the core. It hands it the signed request through the tunnel; the core carries it to the vault on its own connection and gives back the envelope. The core reads the metadata, which it already knows, not the secret. It can refuse to relay or delay, not read, replay (jti, nonce) nor substitute itself for the agent (signature, envelope key recorded by the administrator of the vault).

The envelope key is therefore **never** accepted from the core: it is what makes the relay blind.

**Implementation (PR 9a).**

- The request and the response are the same bytes on both paths. The associated data of the envelope also bind a digest of the destinations: the core cannot add one.
- The tunnel gains `vault_request` and `vault_answer` (version 2 of the messages). An older agent knows neither them, nor the source `vault`: the core does not answer it "local" instead, the session fails.
- The core relays only well-formed messages, within a limit per agent. It does not attest who requests: the vault recognises the agent by its signature alone, and believes the core on nothing.
- **Pairing of an isolated agent**: `ostena agent vault-enroll` goes through the service of the agent, already running, hence through its tunnel. The core sees the request pass, not the token (section 3). The renewal follows the same path.
- **Limit**: the envelope encrypts, it does not sign. A compromised core can manufacture a response with a password **of its choice** and its own destinations. It learns nothing this way: it would have its own value presented. It cannot have the real one presented elsewhere.

### 7. Master key and unsealing

Three levels: the **unsealing secret** (256 bits) opens the versioned **master keys**; a master key wraps one **data key per version of a secret**.

- **Shamir 3 out of 5 by default.** `ostena vault init` draws the secret, uses it, displays the five shares once, and forgets it. The sharing is that of `ostena-crypto::sealed` (`vsss-rs`), today frozen at 2 out of 3 for the root: it is made configurable without changing the format of the root.
- **Sealed start.** After a restart, the vault listens but answers "sealed" (`VLT-E001`) to any request, until three custodians type their share by `ostena vault unseal`, on site or each through their administration session. The shares never go through the command line nor through the network of the bastion. The waiting shares are erased after 15 min.
- **TPM 2.0 as an option** (`[vault.unseal] tpm = true`): the secret is also sealed by `systemd-creds --with-key=tpm2`, and the vault restarts on its own. **Compromise**: whoever starts the original machine obtains an open vault; the five custodians keep only the recovery. And the envelope of the TPM is not post-quantum. The option is therefore a weakening: refused in production without a justified waiver dated one year at most (`CFG-P038`), logged at each start. Shamir is always created, even with the TPM: a dead motherboard must not take the secrets away.
  **Not there yet (PR 7a)**: `[vault.unseal]` is refused as an unknown field. The option requires `CFG-P038`, a secret sealed again at each change of custodians, and a machine with a TPM to test it.
- **PKCS#11 hardware module**: postponed (M4 plan).
- **Memory**: keys in `Secret<…>`, memory dumps and `ptrace` forbidden by the systemd unit, no swap (checked at start). `ostena vault seal` closes again at once.

**Initialisation.** `ostena vault init` leaves the vault **sealed**: the first unsealing proves that the shares have been copied correctly. As long as it has not taken place, `init --restart` starts again with new shares; afterwards, never.

**Input of the shares.** One share per command, at the masked prompt or through the standard input. A single input at a time, bound to a use: a share given to unseal does not serve to change the custodians. A wrongly copied share is refused alone (checksum); well-formed shares that open nothing are all erased. The delay of 15 min runs from the first share. A share of the vault and a share of the root (ADR-0008) do not have the same checksum domain: one is never taken for the other.

**Rotation of the master key** (`ostena vault rotate-key`, three shares). The open vault does not keep the unsealing secret; yet the new key must be sealed under it: the quorum is therefore needed. The new key serves the following writes; a background task wraps the data keys again and redoes the tags, one sheet per transaction. An abrupt stop loses nothing: it resumes at the next unsealing. The old key is destroyed when nothing depends on it any more, which the foreign keys of the database also verify. An altered sheet keeps its old key, is reported, and does not stop the others.

**Change of custodians, in two steps.** Replacing the shares at one go would leave a vault that nobody opens if the machine stops between the write and the display, or if a share is wrongly copied.

1. `ostena vault rekey start`, with three current shares: a new unsealing secret is drawn, each master key is **also** sealed under it, the new shares are displayed. The old ones remain valid.
2. `ostena vault rekey confirm`, with a quorum of the **new** shares: in one transaction, they replace the old ones, which no longer open anything.

`ostena vault rekey cancel` abandons between the two. The data are never touched. The rotation of the master key is refused as long as a change is waiting.

### 8. Format at rest

```text
secret  = version u8 ‖ suite u16 ‖ kid of the master key (8) ‖ wrapped data key ‖ AES-256-GCM(clear)
clear   = length u16 ‖ secret ‖ zeros up to a multiple of 64 bytes
ad      = "ostena/vault/secret/v1\0" ‖ identifier of the vault ‖ identifier of the secret ‖ version number ‖ type
```

Details of the implementation (`ostena-crypto::vault`, suite `0x0201`):

- the `kid` is authenticated with the **wrapped data key**, not with the secret: a rotation redoes the envelope of 32 bytes without decrypting the password;
- the `kid` (8 bytes) is derived from the master key by HKDF: a key is not accepted under another name;
- the padding hides the length of the password from whoever steals the database; a secret is 4096 bytes at most;
- a sealed master key (72 bytes) is bound to the vault; it is encrypted under a key derived from the unsealing secret;
- the sheet is kept as the **exact JSON bytes** that were tagged, and is decoded only once the tag is verified. It carries the number of the version in service: deleting the last version, or putting an old one back, shows;
- the table that says which sheet covers an account is only an index, deduced from the sheet; `ostena vault secret check` compares the two and opens each version.

**Limit**: putting the **whole** database back in an earlier state gives an authentic state. No encryption sees it; it is the role of the log (section 9) and of the restoration barrier (section 14).

The associated data forbid moving a ciphertext to another sheet or restoring an old version under a new number. The suite identifier is specific to the encryption at rest: those of PR 2 (`0x0001` for the envelope, `0x0101` for the signature) are not reused, PR 7 reserves a new one in the same list. An unknown suite is refused, an old suite remains readable until the re-encryption. The encryption at rest is symmetric (AES-256): the hybrid serves only for the exchanges. **Destinations, groups and accounts are authenticated with the secret** (a tag under a derived key): modifying a destination in the database, without the key, makes the sheet unusable (`VLT-E009`).

### 9. Log of the vault

- **Its own chain**, in the format of ADR-0012 (`ostena-audit`), with its signing key and its identifier. Since milestone M5, heads with a double signature (ECDSA P-256 and ML-DSA-65, [ADR-0044](0044-signatures-durables-hybrides.md)); a vault created before keeps its P-256 key until `ostena vault audit upgrade-key`.
- The mechanics of writing in the database are today in `ostena-core`; PR 7 extracts what is common rather than copying it.
- `secret.released` is **granting**: no write, no release. It carries jti, agent, group, secret, version, session and path (direct or relayed), never the secret nor its fingerprint.
- **Reconciliation**: `ostena audit reconcile <export of the core> <export of the vault>`, offline, requires that each release correspond to a grant and to a session of the core, and reports the releases without a session, the sessions without a release and the different destinations. It is what an auditor sees when one of the two sides lies.
- The export to a SIEM by the vault is postponed: in M4, export by file and heads collected by the audit procedure.

**Implementation (PR 7b).** Tables `audit_record`, `audit_head` and `audit_signing_key` of the database of the vault, append-only for the service (rights and triggers, as at the core). `ostena-audit::store` carries what the core and the vault share: re-reading of the end of the chain and check of a segment before signature. The SQL queries stay in each crate.

**Implementation (PR 9a).** `ostena audit reconcile <core> <vault> --core-key … --vault-key …` first verifies the two chains with their keys: comparing forgeable logs would prove nothing. It then reconciles `secret.released` and `access.session_opened` (field `custody` = `vault`) by the jti.

| Code | Finding |
|---|---|
| 1 | chain not intact; release without a session (`release_without_session`); two releases for one grant (`released_twice`); different agent, sign-in session, resource or account (`other_binding`); destination outside the sheet (`other_destination`); secret released for an account declared local (`undeclared`) |
| 2 | session without a release (`session_without_release`: vault unreachable, sealed, refusal, or abandoned session); release outside the period of the export of the core (`release_out_of_range`) |
| 0 | the two logs agree |

An address on one side and a name on the other cannot be compared offline: these rows are counted separately ("not comparable"), without changing the code. Limit: `access.session_opened` says where the **core** sent the session. If the core writes the right destination and gives another to the agent, it is the refusal of the agent (`VLT-E008`) that protects, not the reconciliation.

*Signing key.* A P-256 key, drawn at the **first unsealing**, never replaced. Its public half is in clear in the database; its private half is encrypted under the master key, with a binding (type `0xff`) that no sheet can carry, and wrapped again in the transaction of each rotation. A file or a credential beside the service would have made it available with the vault sealed, hence also to whoever steals the disk: rejected.

*Open vault*: each record is covered by a head signed **in the same transaction**; a heartbeat head is signed at least every hour. *Sealed vault*: the key is not in memory. Start, shares given or refused, export and stop are **chained but not signed**; the first head after the opening covers them, after a check of the segment. `vault.sealed` and `vault.stopped` of an open vault leave under a last head: the master keys are erased first, and a silent database does not delay the closing by more than 5 s.

*Classes.* A **granting** act is written in the transaction of its record: no write, no act (`VLT-E028`). A **protective** act is done all the same; the failure goes to the log of the service (`vault.journal_failed`, error level).

| Class | Events |
|---|---|
| Granting | `vault.started` (without it, the service does not start), `vault.initialised`, `vault.unsealed` with `audit.signing_started`, `vault.rekey_started`, `vault.rekey_confirmed`, `vault.master_rotated`, `vault.master_destroyed`, `vault.sheet_created`, `vault.version_added`, `vault.checked` (the result is not given without a record), `vault.authority_created`, `vault.server_certified`, `vault.peer_invited`, `vault.peer_enrolled`, `vault.peer_confirmed`, `vault.grant_keys_changed`, `vault.peer_renewed`, `secret.released`, `audit.exported`, `audit.break_acknowledged` |
| Protective | `vault.share_given`, `vault.share_refused`, `vault.entry_erased`, `vault.rekey_cancelled`, `vault.sheet_disabled`, `vault.peer_refused`, `vault.peer_certificate_retired`, `vault.peer_revoked`, `secret.release_refused`, `vault.sealed`, `vault.stopped` |

**PR 10**, two granting events: `vault.ssh_authority_created` (`fingerprint`, `p256_public`) and `vault.peer_addresses_set` (`addresses`; empty: none any more). For SSH, `secret.released` also carries `serial`, `valid_until` and `fingerprint` (the certified key).

**Replacement of the SSH authority**, four granting events: `vault.ssh_authority_prepared`, `vault.ssh_access_checked`, `vault.ssh_authority_switched` (switch and return) and `vault.ssh_authority_destroyed` (withdrawal and abandonment), with the fingerprint of the authority.

**PR 11.** Granting: `vault.rotation_set` (`method`; `none`: removed), `vault.rotation_ordered` (`reason`: `rotate`, `force`, `check`), `secret.rotation_prepared` (`next_version`, `reason`), `secret.rotation_started` (before any sending), `secret.rotated`, `secret.rotation_checked`, `secret.versions_destroyed` (`versions`). Protective: `secret.rotation_failed` (`code`, step in `reason`), `secret.rotation_incident`. Never the password nor its fingerprint.

**PR 19.** At the vault, granting: `vault.checkout_set` and `secret.shown` (`checkout`, the request; the person and `approvers`). Protective: `secret.show_refused`. At the core, granting: `checkout.created`, `checkout.approval_added`, `checkout.approved`, `checkout.ordered` (before the order leaves) and `checkout.shown` (before the envelope goes to the page); protective: `checkout.denied`, `checkout.cancelled`; best effort: `checkout.refused`. The field `checkout` links the two chains; `ostena audit reconcile` **does not reconcile it yet**. A request that expires is not logged.

The actor is `uid:<n>`, given by the kernel, `vault` for what the service does alone, or, through the network, the authenticated core or agent, otherwise the address. An unknown token goes only to the log of the service: a stranger does not fill the chain. A sheet is designated by its identifier, its account, its version and the SHA-256 of the recorded sheet (resources, groups, destinations); **never a secret, a share, nor the fingerprint of either**. Stay in the log of the service alone: the requests refused for their form or the state of the vault, the refused callers, and `ostena vault migrate` (the version of the schema is in `vault.started`).

*A single writer.* The service, alone on its database, remembers the end that it wrote. A database that ends elsewhere, or an inconsistent segment, gives `VLT-E029`: no granting act any more, unsealing included, until `ostena vault audit acknowledge-break --seq N`. The break remains visible to any verifier. Emptied tables do not pass for a new installation: the service refuses to start if heads or the signing key exist without a record.

*Reading.* `ostena vault audit export`, `head` and `public-key` go through the local socket. The export records `audit.exported` **before** reading, and contains it. `ostena audit verify` verifies it like an export of the core: code 0 if the vault is open, 2 (`AUD-W001`) if it is sealed, because the end is not signed yet. The silence of a closed vault is not `AUD-W003`; `AUD-W004` remains reported, for a chain truncated down to a closing would have the same form.

*Limits.*

- What is written with the vault sealed can be removed by the administrator of the database during a stop of the service, without a trace, as long as no head covers it.
- A chain truncated **with** its heads, or a whole restored database, shows only with a head kept elsewhere (`AUD-E013`).
- Whoever obtains the master key and the database has the signing key: only the heads already collected contradict them. The only change provided for is the passage to the double signature, once (ADR-0044); replacing it after a compromise would require a new vault.
- Neither RFC 3161 timestamping, nor epochs or purge: the chain of the vault only grows.

### 10. Types of secrets and coexistence

| Type | Use | Form released |
|---|---|---|
| `password` | RDP, VNC, web application | the password |
| `ssh-certificate` | SSH to a target that trusts the SSH CA of the vault | a certificate of 5 min |
| `ssh-key` | SSH to a target that does not know certificates | **not retained in M4**: the key of the agent (ADR-0010) remains for these targets |

**Switch account by account.** The session parameters say where the secret comes from (`local`, the default, or `vault`). Moving an account: deposit it in the vault, switch its source at the core, check a session, then delete the file on the agents. **No fallback** from the vault to the local file: an automatic fallback would allow the vault to be bypassed by making it unreachable. As the core can lie about the source, the protection comes from the **deletion** of the local file; `ostena agent status` lists those that remain.

**Implementation (PR 9a).** `ostena core account source <account> vault --resource <resource>` (column `target_account.secret_source`, migration 40, reversible as long as no account is in the vault). The event `target_account.custody_set` is granting. The setting holds from the next session; the open sessions are not touched. Since M5, a third source exists, `laps` ([ADR-0049](0049-acces-aux-parcs-windows-existants.md)): the vault has no role in it.

- RDP and VNC: native and browser. The agent whose `[agent.vault]` is missing refuses the session (`VLT-E012`); it does not look for a file.
- **Web application**: `Basic`, header and form (PR 9b). `INV-E010`, which refused them in the meantime, is withdrawn and will not be reused.
- **SSH**: a certificate of section 11, native and browser (PR 10). The session never comes back to the key of the agent.

### 11. SSH certificates of 5 minutes

The agent creates one P-256 key per session, in memory, and sends the public key with the grant. The vault gives back a user certificate signed by **its** SSH CA: principal = target account, validity of 5 min (minus 60 s at the start for the clocks), critical option `source-address` = addresses of the agent recorded at the vault, extensions limited to the functions of the grant, key identifier = jti. A certificate serves only to open the connection: the session continues after its expiry.

The target needs only `TrustedUserCAKeys` and, advised, `AuthorizedPrincipalsFile`: configuration, no agent. This CA is distinct from the one that certifies the users to the bastion (ADR-0010). The codec is that of `ostena_ssh::cert`, whose bounds (single extension admitted) will be widened for this type alone. A key stolen on an agent is worth 5 min, from its addresses, for one account.

**Implementation (PR 10).** `ostena_ssh::target_cert` issues (vault) and checks (agent); `ostena-vault` links `ostena-ssh` without `russh`. Migration 5 of the vault.

- *Authority*: a P-256 key created at the first unsealing of this version, encrypted under the master key and wrapped again at each rotation, like the authority of the peers from which it is distinct. `ostena vault ssh-ca` gives the line for `TrustedUserCAKeys`, **open vault only**: sealed, it could not distinguish its key from another put in its database. Its replacement is described below.
- *Sheet*: type `ssh-certificate`, without a value nor a version. Its destinations all carry a host key (`ssh-host-key=`), and the other types never carry any. An account can have one sheet of each type on one same resource.
- *Request*: `release` gains `session_key`, the public key and a signature by this key of the whole request. Without this proof, an agent could have the key of another certified. The signature of the agent also covers the key, under a domain distinct from that of the passwords: a relay can neither remove it nor change it.
- *Order*: the seven checks and the single use of section 5, without a change. An SSH grant without a key, or another grant with a key, is refused.
- *Response*: the certificate travels in the envelope of section 6. It is not secret, but the envelope binds it to the destinations and to the request. The agent then verifies that it is for its key, this account, this grant, and nothing wider.
- *Addresses of the agent*: `ostena vault peer addresses <agent> <address…>`, 8 at most, declared by the administrator of the vault. The agent does not choose them: compromised, it would widen them. Without an address, refusal `VLT-E033`, grant not spent. They survive a new pairing, not a revocation.
- *Extensions*: `permit-port-forwarding`, `permit-agent-forwarding` and `permit-X11-forwarding` according to the grant; `permit-pty` always, because the grant has no "terminal" right; never `permit-user-rc`. **Limit**: file transfer has no extension in OpenSSH, the agent alone refuses it.
- *Serial number*: 53 random bits, exact in a JSON number. `sshd` writes `ID <jti> (serial <n>) CA …`; `ostena audit reconcile --json` gives the same list (`certificates`).
- *Moment*: the certificate is requested before reaching the target. If it is refused, the target is not called.
- *No fallback*: a session of an account in the vault never tries the permanent key, even if the target still accepts it. The user sees `SSH-E025` and the code of the vault.
- *Rollback*: the reverse migration destroys the authority. An earlier version sees the SSH sheets, and the agents whose addresses are declared, as altered.

**Replacement of the authority.** Migration 9 of the vault; commands `ostena vault ssh-ca prepare`, `check`, `confirm`, `switch`, `revert`, `withdraw`, `cancel` and `status`.

- *Two authorities, one state*: from the preparation to the withdrawal, the database contains two authorities, and a state row authenticated under the master key says which one signs. A simple column would have let whoever writes in the database recall the old one. `TrustedUserCAKeys` admits several lines: the targets trust both in the meantime.
- *Access*: a machine, by its host key, and an account, drawn from the `ssh-certificate` sheets and from the sheets with Linux rotation. Each is confirmed for each authority, by a **connection** of the vault (certificate with a forced command, without an extension) or, if it does not reach the target, by the **content of the file** given by the administrator. The state says which of the two.
- *Refusals* (`VLT-E036`): the switch requires the trust of each access in both authorities, hence the return is always possible; the return, in the old one; the withdrawal, in the new one, the fingerprint of the old one typed, and no certificate of the old one still within its validity.
- *An altered sheet holds nothing back*: it opens nothing, and otherwise a damaged row in the database would be enough to prevent an emergency replacement. `status` counts them.
- *Interruption*: each step is a transaction with its record in the log. The authority is no longer kept in memory but read again at each use: a lost response of the database cannot leave the service and the database in disagreement.
- *Rollback of the version*: the reverse migration is refused during a replacement.
- *Limits*: the check does not replay the `source-address` restriction of the agents. A whole row of an old database remains authentic until the rotation of the master key, to be launched after a compromise. Removing the old line from the targets remains the responsibility of the operations team: the vault does not verify it.

### 12. Rotation of the passwords

**The vault reaches the targets itself**: domain controllers in LDAPS, Linux machines in SSH. Going through the agent would make it know passwords outside any session, which criterion 2 forbids. The vault applies `ostena-scope` (declared addresses, pinned IP, floor), and refuses the addresses of the bastion by the infrastructure rule (`SCP-E016`). Consequence: **a target that the vault cannot reach has no automatic rotation in M4** (isolated zone); its sheet says so.

- **Active Directory**: *reset* of `unicodePwd` in LDAPS by a dedicated account, to which this right alone is delegated on the organisational units concerned. The change by the account itself is rejected: the minimum age of the password can forbid it after each session. TLS profile of the directories (ADR-0009, option `CFG-P021` included). `ostena-ldap` today only knows how to read: PR 11 adds to it the `modify` operation alone, without exposing it to the core.
- **Linux**: SSH with a certificate of section 11 for a rotation account, and a single and fixed command authorised by `sudo`; the password goes through the standard input. The SSH targets by certificate generally do not need a rotation.
- **Generation**: 24 characters at least by default, alphabet and length configurable by policy, randomness of `ostena-crypto`.

**When.** Scheduled, on demand, and **after the session**: when the last session using this version is closed. As the vault calls nobody, it is the core (or the agent) that announces it. This announcement is not a guarantee: failing that, the rotation takes place at the maximum deadline of the released session. There is no rotation under an active session, except on an explicit order, given to the vault itself: the order of a core always waits for the end of the sessions ([ADR-0059](0059-coffre-dans-le-portail.md)).

**State machine**, each passage written and committed in the database **before** the next action:

```text
stable(vN) ─ prepare ──> prepared(vN, vN+1 encrypted) ─ apply ─> applied? ─ verify ─> stable(vN+1), vN archived
                               └── stop, error or lost response ──> reconcile
```

- The new password is encrypted and committed in the database before leaving for the target: no failure can lose it.
- **Reconcile**: one attempt with vN+1, then one with vN, on the same server. One of the two works: we conclude. Neither: state `incident`, alert, both versions kept, no release nor automatic attempt any more, so as not to lock the account.
- A single job per account (row lock). During the rotation, a release waits 5 s at most, then fails (`VLT-E010`).
- **The last valid version is never deleted**; the old ones are destroyed after a configurable duration (30 days by default), useful after the restoration of a target.

**Implementation (PR 11).** The engine is in `ostena-vault::rotation`, without a connection; the targets are reached by the binary (`vault_targets`), through `ostena-scope`.

| Step written in the sheet | Valid password | Release | At the restart |
|---|---|---|---|
| none | vN | vN | nothing |
| `prepared` | vN | vN | vN+1, **the same one**, is sent |
| `applying` | vN or vN+1 | `VLT-E010` | attempt of vN+1, then of vN |
| `incident` | unknown | `VLT-E010` | nothing, until an administrator |

- The step is in the **authenticated sheet**. The table `rotation` carries only a copy of it and the deadlines: modified by hand, it brings a job forward or delays it, it does not change which password is in service.
- **A request believed lost can still arrive.** That is why the target that keeps vN brings back to `prepared` and not to "nothing": the same vN+1 is sent again until the proof. In the meantime vN is released; if the request arrives at that moment, a session can fail, no password is lost.
- **The proof decides, not the response**: after each sending, even announced as successful or refused, the vault authenticates on the same server with vN+1, then if need be vN. Two attempts at most per pass. A response that does not judge the password (account locked, expired, silent server) concludes nothing. In LDAP, only the code 49 with `data 52e`, or without a detail, is worth "wrong password".
- **Waits after a failure**: 1, 5, 15, 60 then 360 times `retry_secs` (60 s); 1 then 5 times as long as the valid password is not known, for nothing is released. An interrupted rotation resumes after `retry_secs`.
- **Incident**: an order `run` makes one more pass of two attempts; `secret new-version` records the password known by the administrator and closes the incident. Nothing else gets out of it.
- **Deviation**: a release waits **1.5 s**, and not 5 s: the agent waits only 2 s for each attempt (section 4).
- **Active sessions**: each release of a password is noted with its latest end (end of the grant, maximum duration of a session, 60 s). The row disappears when the core announces the end, or at this deadline. The order `--force` overrides it.
- **Active Directory**: the sheet `rotation-account` carries the account that resets; it has neither a resource nor a group, is never releasable, and its only destination is **the** domain controller, by its name and not that of the domain: the proof is made on the server that received the change. Its own password is not rotated automatically.
- **Linux**: `sudo -n /usr/sbin/chpasswd`, imposed by the certificate itself (`force-command`, neither terminal nor forwarding, 5 minutes). The rotation account remains the equivalent of root on the machine: `chpasswd` also changes the password of root. The certificate has no `source-address`. The target must accept passwords in SSH **from the vault**, otherwise the rotation is refused before any sending: it could not be proven.
- **Passwords**: 32 characters by default, 24 to 127, uniform draw, all the classes present. Punctuation without `:`, quotation marks nor backslash.
- **Destruction**: a version is destroyed `keep_days` after its replacement, never the one in service, nor during a rotation that is not concluded. It also holds for the sheets without a rotation as soon as `[vault.rotation]` is present. The service receives for this the right `DELETE` on `secret_version`.
- The jobs are done **one by one**, without a lock on the keys nor on the database during the exchanges: the vault seals itself and releases the other accounts during this time.
- `ostena-ldap` compiles the writing only with its option `modify`, requested by the binary for the vault. As the binary is single, the code is also present on a core, which does not call it.
- **Limits**: never tried against a real Active Directory, only against the test directory of the repository in LDAPS. The internal copies of `russh` and of `rustls` are not erased.

An account shared by several resources has **one** sheet. A service account, used by scheduled tasks or Windows services, is not rotated: the vault does not know these dependencies.

### 13. Viewing of a password (PR 19)

Showing a password to a person, for a use outside the bastion: console of an appliance, machine cut off from the network. During this time, nothing is recorded and nothing is limited: it is the exception, not another way of opening a session.

**Two locks, closed by default**, held by two administrators: `ostena vault checkout allow <sheet> --minutes N` at the vault (5 to 60 minutes, 15 by default), refused for a sheet without a rotation (a sheet that is not admitted answers `VLT-E035`), and `[core.vault] checkout = true` at the core.

**The path.**

1. The person makes a request, with a reason and if need be a ticket. They must **already** have a right on this account at this moment; a prohibition, on any protocol, prevails. The request gives no new right.
2. Another person of the role `policy` accepts, or two if the requirement of ADR-0039 says so for this resource. Authentication of less than 5 minutes to request and to accept, as for ADR-0039.
3. Within the hour, the person displays it, once. For a local account, the authentication must be less than 2 minutes old. The core checks everything again: right, approvers still active and still in the role.
4. The page draws a single-use P-256 key pair (WebCrypto, private half not extractable). The core signs an **order** that names the request, the person, the approvers, the resource, the account and the key of the page. Signature domain `ostena-checkout-v1`, distinct from that of the grants: one never serves for the other. It is valid for 30 s; the vault refuses one of more than 60 s.
5. The vault verifies the order, consumes it (`VLT-E007` afterwards), writes `secret.shown`, then seals the password **for this key**. The core relays the envelope without being able to open it.
6. The page displays it for 60 s, then erases it. Nothing in the address, the history nor the storage; the clipboard only through the button **Copier** ("Copy"), with the warning that the bastion does not empty it.
7. At the deadline of the sheet, the rotation leaves, **even under an active session**. Until then, nobody else can see this password (`VLT-E010`), and neither can the rotation be removed nor the sheet disabled. If the target does not answer, the new attempts follow the waits of section 12.

**The envelope of the browser** (`ostena_crypto::browser_envelope`, suite `0x0002`): ECDH P-256, HKDF-SHA-256, AES-256-GCM. The authenticated data carry the request, the sheet, its version and the deadline. The clear text has a fixed size of 512 bytes: the length of the password does not show.

**Deviation from ADR-0009, accepted on 2026-12-24 by the maintainer of the project, the display remaining disabled by default: this envelope is classical, not hybrid.** WebCrypto does not offer ML-KEM. Adding it in WebAssembly would bring in an unaudited implementation, outside `ostena-crypto`, for this use alone. The deviation is bounded: both hops (vault to core, core to browser) are already in hybrid TLS, hence only the core sees the envelope; the password is changed within the hour, so that decrypting it years later gives nothing. **Exit**: pass to P-256 + ML-KEM-768 when the browsers offer it in WebCrypto; the suite identifier is provided for that.

**What this protects, and what this does not protect.**

- Protected: an honest but observed core. Neither its memory, nor its logs, nor its database, nor its backups contain the password.
- **Not protected: a compromised core.** It serves the code of the page and signs the orders: it can therefore have a password shown to it. What bounds it is at the vault: the admitted sheets only, `shown_per_hour` (20 by default), one display at a time per account, the rotation, and `secret.shown` in a log that it does not control. Admit the viewing only for the accounts that need it.
- The envelope does not prove to the page that it comes from the vault: a compromised core can show a false value. It learns nothing by it.
- A JavaScript string cannot be erased on demand: the password stays in the memory of the browser until the garbage collection.

**Rejected.** The password in clear in the core for the time of the display, planned at first for the portal: the core does not need to know it. The command `ostena vault-checkout` on the user's machine, planned by default: it is **postponed**. It alone would take away from the core the control of the code that opens the envelope.

**A lost response** after the act of the vault leaves the request accepted at the core and consumed at the vault: the next attempt gives `VLT-E007`, and the password changes all the same. Make a new request.

**Codes of the core.**

| Code | Meaning |
|---|---|
| `CKO-E001` | display not enabled on this bastion |
| `CKO-E002` | unknown account or resource |
| `CKO-E003`, `CKO-E004` | prohibition; no right at this moment |
| `CKO-E005` | secret outside the vault |
| `CKO-E006`, `CKO-E007` | request already open for this account; too many open requests (10) |
| `CKO-E008` to `CKO-E011` | ticket malformed, required, refused by the tool, silent tool |
| `CKO-E012` | unknown request |
| `CKO-E013`, `CKO-E014` | one's own request; not in the role `policy` |
| `CKO-E015` to `CKO-E017` | already decided or expired; refusal without a reason; already accepted by this person |
| `CKO-E018`, `CKO-E019` | not usable (not accepted, expired, already served); approvals that no longer hold |
| `CKO-E020` | key of the page refused |
| `CKO-E021`, `CKO-E022` | vault unreachable or invalid response; access decision unavailable |
| `CKO-E023` | a supervisor must follow the sessions of this account (ADR-0045, section 7): its password is not displayed |
| `CKO-E024` | access closed from this network (ADR-0064) |

### 14. Unavailability, latency, backup

- **Failure closed.** Vault unreachable, sealed or refusing: the session that depends on it does not open, with a readable code. The **open sessions continue** and the accounts that stayed local are not touched. No emergency cache.
- **A single active vault in M4**, with a documented restoration. A second node is postponed: the single use of the jti requires a common database. It is a new dependency for the opening of the sessions, to be told to the operations team.
- **Latency**: nothing on the path of an established session. Objective at the opening, to be measured in PR 9: 20 ms at p99 on a local network over an already open connection, 5 ms more through the relay, delay of 2 s before failure. To be compared with the budget of 5 s.
  **Measured (PR 9a)**, from the request of the agent to the decrypted secret, real binaries in a **debug** version, on a single shared machine, 100 VNC sessions per path:

  | Path | p50 | p99 | max |
  |---|---|---|---|
  | direct, series 1 | 4.95 ms | 7.00 ms | 7.05 ms |
  | through the core, series 1 | 7.33 ms | 13.18 ms | 14.73 ms |
  | direct, series 2 | 6.03 ms | 8.85 ms | 10.75 ms |
  | through the core, series 2 | 8.85 ms | 11.94 ms | 12.10 ms |

  The objective of 20 ms is held on both paths. The relay adds 2.4 to 2.8 ms at the median, and 3.1 to 6.2 ms at p99: the 5 ms aimed at were exceeded once out of twice. To be measured again in an optimised version, on a real network, in the laboratory.
  **Measured (PR 10)**, from the creation of the session key to the checked certificate, under the same conditions, 100 sessions per row, to a real `sshd`:

  | Path | p50 | p99 | max |
  |---|---|---|---|
  | direct, native | 6.75 ms | 9.60 ms | 9.93 ms |
  | direct, portal | 6.64 ms | 8.24 ms | 9.19 ms |
  | through the core, native | 9.22 ms | 11.01 ms | 11.28 ms |
  | through the core, portal | 8.98 ms | 13.53 ms | 14.22 ms |

  The objective of 20 ms is held. The relay adds 2.3 to 2.5 ms at the median, 1.4 to 5.3 ms at p99. Another series, on a more heavily loaded machine, reached 18.4 ms at p99 through the core.
  **Measured (PR 9b)**, from the request of the agent to the decrypted secret, same conditions, 50 web sessions per path (the p99 is therefore the maximum):

  | Path | p50 | p99 | max |
  |---|---|---|---|
  | direct | 6.57 ms | 11.75 ms | 11.75 ms |
  | through the core | 8.65 ms | 30.00 ms | 30.00 ms |

  **The objective of 20 ms is not held at p99 through the core in this series**, on a machine loaded by other compilations. To be taken up again in the laboratory.
- **Backup** (ADR-0043): the database is encrypted by construction, and useless without three shares. **Restoring an old database** brings back old passwords and forgets consumed jti: at the first unsealing after a restoration, the vault sets a barrier (any grant issued before is refused, like the repair of the anti-replay, ADR-0004) and reconciles each account before releasing it.
  **Deviation (PR 11)**: the vault does not recognise a restored database, hence it does not reconcile by itself. The operations team launches `ostena vault rotation check --all`: each password is tried once, a refusal becomes an incident. To be studied with PR 20.

### 15. Configuration and reserved codes

- Vault: `[vault]` (explicit listener, database, `state_dir`), `[vault.unseal]`, `[vault.limits]`, `[vault.rotation]`, `[vault.scope]`. Agent: `[agent.vault]` (address, fingerprint of the authority, `via`). Core: `[core.vault]`. The vault is also declared in `[[agent.infrastructure]]`.
- A section is admitted only in the version that reads it: after PR 9a, `[vault]` knows `control_socket`, `listen`, `state_dir`, `[vault.database]` and `[vault.limits]`; `[core.vault]` and `[agent.vault]`, `address` and `authority_fingerprint` (and `state_dir` for the core, `via` for the agent: `direct`, the default, or `core`, which does without `address`). The rest is refused as an unknown field. Without `listen`, the vault has no network face; all the interfaces (`0.0.0.0`, `::`) are refused.
- PR 11: `[vault.rotation]` (`directory_ca`, `directory_tls_min_version`, `keep_days`, `retry_secs`, `timeout_secs`) turns the rotation on; `[vault.scope]`, in the format of the group policies, says what the vault can reach, and must declare the addresses of the core (`[[vault.scope.infrastructure]]`). Without `[vault.rotation]`, the vault reaches nobody.
- PR 19: `[vault.limits] shown_per_hour` (20) and `[core.vault] checkout` (`false`).
- `CFG-V028`: consistency of these sections. `CFG-P037`: vault and another role on the same machine (PR 7a: in the same configuration file; the detection on the machine comes with the packages, PR 20). `CFG-P038`: unsealing by TPM without a valid waiver.

| Code | Meaning |
|---|---|
| `VLT-E001` | vault sealed |
| `VLT-E002` | unknown or revoked peer |
| `VLT-E003` | group of the grant different from that of the agent |
| `VLT-E004` | account or session different from those of the grant |
| `VLT-E005` | no releasable secret for this account and this group |
| `VLT-E006` | ceiling of releases reached |
| `VLT-E007` | grant already consumed at the vault |
| `VLT-E008` | destination of the session different from that of the secret |
| `VLT-E009` | altered sheet or ciphertext |
| `VLT-E010` | account in rotation or in incident |
| `VLT-E011` | pairing token refused |
| `VLT-E012` | vault unreachable or invalid response |
| `VLT-E013` | PostgreSQL database of the vault unreachable or query failed |
| `VLT-E014` | PostgreSQL server refused (version, authentication other than `peer`) |
| `VLT-E015` | schema of the database absent, lagging behind or modified |
| `VLT-E016` | roles of the database absent or too powerful |
| `VLT-E017` | vault not initialised |
| `VLT-E018` | vault already initialised |
| `VLT-E019` | share wrongly copied, of another use or already given |
| `VLT-E020` | well-formed shares that do not open this vault |
| `VLT-E021` | request out of bounds or impossible in this state |
| `VLT-E022` | unknown sheet |
| `VLT-E023` | account already covered by another sheet |
| `VLT-E024` | withdrawn (production mode refused without a sealed log, PR 7a only); never reused |
| `VLT-E025` | local command channel |
| `VLT-E026` | unsuitable machine or environment (swap space active, second service on the same database) |
| `VLT-E027` | cryptographic failure |
| `VLT-E028` | act refused: its record in the log of the vault failed |
| `VLT-E029` | log of the vault broken: the database no longer contains what the vault wrote there |
| `VLT-E030` | identity of the core or of the agent at the vault absent, already there, unreadable or impossible to write |
| `VLT-E031` | no peer with this identifier |
| `VLT-E032` | certificate of the listener impossible to issue or to write |
| `VLT-E033` | no address declared for this agent: no SSH certificate |
| `VLT-E034` | target of a rotation unreachable, silent, or which keeps the old password |
| `VLT-E035` | viewing of this password not admitted at the vault |
| `VLT-E036` | step of the replacement of the SSH authority refused: it would close an access |

The user sees only "accès au secret impossible" ("access to the secret impossible") and the code; the detail goes in both logs.

**Limit (PR 9b)**: for a web application, the user does **not** see the code. The core has already given the launch URL when the agent queries the vault; the session closes and the page says that the gateway could not open the application (`APP-E007`, since 2026-12-27; previously `APP-E002`, which wrongly blamed the launch code). The code `VLT` is in the log of the agent.

### 16. Tests of the exit criteria

| Criterion of the M4 plan | Expected proof |
|---|---|
| Addition without interruption | laboratory: an SSH session and an RDP session stay open during the installation, the pairing and the switch of an account |
| Four refusals | one test per refusal (`VLT-E002`, `E003`, `E004`, `E007`), direct and relayed, with a check that no secret gets out |
| No connection to the bastion | firewall of the laboratory in logging and blocking: zero packet initiated |
| Compromised gateway | root on the agent, three open sessions among ten accounts: search for the secrets in memory and on disk, forged requests; only the three are exposable |
| Compromised core | grant signed to an attack machine: `VLT-E008`, password never sent; relay spied on: unreadable envelope |
| Rotation | abrupt stop injected at each transition, lost response, unreachable target: never a lost password, never more than two attempts |

Added to these are the property tests of the state machine, the fuzzing of the protocol and of the formats at rest, and the restoration.

**Done (PR 11)**, criterion "Rotation": `ostena-cli/tests/vault_rotation.rs` kills the real binary (SIGKILL) at seven moments of an Active Directory rotation (before and after each write, request received, done without a response, proof in progress) and at two moments of a Linux rotation (real `sshd`, `sudo` and `chpasswd`); it resumes on its own and the password in service is tried. `ostena-vault/tests/rotation.rs` cuts and causes the failure of 250 random passes against an in-memory target.

**Done (replacement of the SSH authority)**: `ostena-cli/tests/vault_ssh_ca.rs` replaces the authority under a session open from start to finish, with two real `sshd`, and kills the vault (SIGKILL) during the preparation, the switch and the withdrawal, then after each; at each step a session opens and `sshd` says which authority signed.

### 17. Division

| PR | Takes up |
|---|---|
| 2 | envelope, hybrid signature, suite identifiers |
| 7 | sections 2, 7, 8, 9: crate, database, unsealing, sheets, log, CLI |
| 8 | sections 3, 4: pairing, protocol, revocation |
| 9 | sections 5, 6, 10, 14: release, relay, destinations, switch, measurements |
| 10 | section 11 |
| 11 | section 12 |
| 19 | section 13 |
| 20 | package, bundle, guide, addition to a node in service; `CFG-P037` |

PR 7 is split: 7a (sections 2, 7 and 8: unsealing, format, database, sheets of the type `password` and CLI) and 7b (section 9: log, and lifting of the refusal of the production mode). PR 9 too: RDP and VNC first, web afterwards. PR 8 is done at one go; the relay (`via = "core"`) and the use of the envelope key came with PR 9a.

**After PR 9a**, there remained: for PR 9b, the web applications and the lifting of `INV-E010` (done); for PR 10, SSH (done); for PR 11, `VLT-E010` and the announcement of the end of a session (done); for PR 20 and the laboratory, the proofs "addition without interruption", "no connection to the bastion" and "compromised gateway" of section 16.

## Consequences

- A stolen or compromised agent no longer gives away all the secrets of its group, but those that it uses. As long as local files remain, this gain does not exist for those accounts.
- The compromise of the core remains serious: it opens sessions. It no longer gives a password, and leaves a trace in a second log that it does not control.
- The operations team gains a machine to run, five custodians, and a dependency at the opening of the sessions. After a power cut, three people are needed, or the compromise of the TPM must be accepted.
- The administrator of the vault types the destinations a second time. It is intended: taking them from the core without a check would cancel the protection of section 5. The core can supply a proposal, which the administrator validates.
- The SSH certificates require a configuration line on each target; the others keep the key of the agent.
- A target trusts the SSH authority of the vault for **all** its accounts, except if `AuthorizedPrincipalsFile` bounds it. A compromised vault therefore opens these targets.
- CLAUDE.md and ADR-0009 do not change; `ostena-crypto::sealed` becomes configurable, `ostena-ldap` gains a write, `ostena_ssh::cert` a type of certificate, and the audit chain a common layer.

**Known limits.**

- Root on the unsealed vault reads everything.
- A password without a rotation, once released to a compromised agent, remains known to the attacker until it is changed.
- A Kerberos ticket obtained with a secret survives its rotation until its expiry (10 h at most in the cache of the agent, ADR-0019). Active Directory can also accept the old password in NTLM for a configurable time after a change.
- No rotation in an isolated zone, for network equipment, databases nor service accounts; no high availability of the vault; no hardware module.
- A **whole** row of the register of the peers, or the whole database, put back in an earlier state is authentic: a revoked peer would become valid again. Same limit as section 8, same answers.
- Each node of a pair of cores (ADR-0041) has its own identity at the vault. A waiting node cannot pair (its database is read only): pair it after its first promotion.
- Classical mTLS certificates (P-256): the authentication is not post-quantum, the confidentiality is (ADR-0009, accepted risk).
