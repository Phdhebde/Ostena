<!-- source: c34c95944662 -->
# ADR-0004: Format of the grants

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revision**: 2026-11-11, ECDSA P-256 / SHA-256 signature (algorithm 2) instead of Ed25519, absent from the ANSSI guides (ADR-0009)
- **Revision**: 2026-11-25, format v2 (184 bytes): signed binding to the login session and to the target account (milestone M1, PR 5a); v1 is refused
- **Revision**: 2026-11-26, bit 9 of the rights: SSH X11 forwarding (milestone M2, PR 4a), without a new version
- **Revision**: 2026-12-07, bit 10 of the rights: writing in a web application (milestone M3, PR 7a, ADR-0030), without a new version
- **Revision**: 2026-12-24, format v3 (3,501 bytes), in double signature ECDSA P-256 and ML-DSA-65, wherever the grant does not go through a password field (milestone M5, [ADR-0044](0044-signatures-durables-hybrides.md)); v2 remains that of the native clients
- **Revision**: 2026-12-25, bit 11 of the rights: supervisor required (milestone M5, [ADR-0045](0045-supervision-des-sessions-en-direct.md), section 7), without a new version. The other bits grant; this one restricts. An agent that does not know it refuses the grant, like any unknown bit
- **Revision**: 2026-12-23, bytes 6 and 7, reserved until then: maximum size of a transferred file (milestone M3), without a new version

## Context

The core authorises a session and gives the user a *grant*: a short token that the gateway (agent) verifies before opening the session to the target. The grant carries the authorisation, never a secret. Constraints:

- it must often travel through a native client, in a field meant for an identifier or a password: it must be **compact**;
- the algorithm is frozen (ECDSA P-256 / SHA-256, ADR-0009) and **must not be negotiable** by the token;
- the decoder receives hostile data: it must be **simple, strict and fuzzable**;
- a grant serves **only once**, even after a restart of the agent.

## Decision

### Encoding: home-made fixed binary

Alternatives studied:

| Option | Size | Reason of the rejection |
|---|---|---|
| CWT / COSE_Sign1 (CBOR) | ~180–220 B | CBOR parser (dependency, attack surface), negotiable `alg` header, several possible encodings of a same grant |
| JWT / JWS | 400+ characters | JSON and double base64, history of `alg: none` and of algorithm confusion, too long for an RDP password field |
| PASETO v4.public | ~300 characters | JSON, dependency, size |
| Protobuf / postcard / bincode | ~120–160 B | dependency, non-canonical encoding (protobuf) or format tied to a library |

Retained: a **binary structure of fixed size**. The decoder reads at constant positions, without an allocation or a dependency. A grant has only one possible encoding, and no field is negotiable.

### Format v2 (184 bytes, big-endian integers)

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 3 | magic `OSG` | otherwise `GRT-E001` |
| 3 | 1 | version = 2 | otherwise `GRT-E002`; v1 (168 bytes, without a binding) is refused by its length (`GRT-E001`) |
| 4 | 1 | algorithm = 2 (ECDSA P-256 / SHA-256) | otherwise `GRT-E003`, even if the signature is valid; the value 1 (Ed25519, first draft) is refused |
| 5 | 1 | protocol: 1 SSH, 2 RDP, 3 VNC, 4 Web | otherwise `GRT-E004` |
| 6 | 2 | maximum size of a transferred file, in MiB (big-endian u16); 0: no limit | any value is admitted; an earlier version requires 0 (`GRT-E001`) |
| 8 | 8 | kid: first 8 bytes of the SHA-256 of the public key in the uncompressed SEC1 format (65 bytes, `0x04 ‖ x ‖ y`) | |
| 16 | 16 | jti: random identifier of 128 bits | |
| 32 | 16 | subject: UUID of the user in the core | |
| 48 | 16 | resource: UUID of the target in the inventory | |
| 64 | 16 | audience: UUID of the authorised group of gateways | otherwise `GRT-E011` |
| 80 | 4 | rights (bit field) | unknown bit: `GRT-E004` |
| 84 | 4 | maximum session duration (s) | 0: `GRT-E004`; above the policy: `GRT-E009` |
| 88 | 8 | iat: issue and beginning of validity (Unix s) | |
| 96 | 8 | exp: expiry, excluded (Unix s) | `exp ≤ iat`: `GRT-E004`; `exp − iat` above the policy: `GRT-E009` |
| 104 | 16 | binding: login session and target account (see below) | compared by the verifier that knows both |
| 120 | 64 | raw ECDSA P-256 / SHA-256 signature `r ‖ s` (32 + 32 bytes, big-endian), low-S form | |

Rights (unchanged since v1): clipboard to the target (bit 0), clipboard from the target (1), upload of files (2), download of files (3), redirection of drives (4), of a printer (5), of the audio (6), SSH port forwarding (7), SSH agent forwarding (8), SSH X11 forwarding (9, added in PR 4a of milestone M2), writing in a web application (10, methods that change the state and WebSocket, added in PR 7a of milestone M3). Any evolution of the format goes through a new version. **Exception**: a right bit is added without a new version, because an old verifier refuses an unknown bit (`GRT-E004`): it fails closed, never by granting more. For SSH, bits 2 and 3 (together), 7, 8 and 9 carry the functions of the right (ADR-0010, ADR-0014); for the web, bits 2, 3 (separately) and 10 (ADR-0030).

### Maximum size of a file (2026-12-23)

Bytes 6 and 7, reserved and required to be zero until then, carry the maximum size of a transferred file, in MiB (1 to 65,535, that is 64 GiB), in each direction; 0 means "no limit". They are signed like the rest.

**No new version, failure closed.** An earlier agent refuses any grant whose bytes there are not zero (`GRT-E001`, non-zero reserved bytes): it does not open the session rather than ignore the limit. A grant without a limit remains identical, byte for byte, to that of before. Consequence for the operations: update the agents of a group **before** setting a limit there, otherwise the limited accesses are refused there.

**Why the MiB and not the byte**: 16 bits were free, and the grant can only grow by 7 bytes ("Text form"). The lowest limit is therefore 1 MiB.

### Binding (v2)

The target account (up to 256 bytes) does not fit in a format of fixed size, and the RDP password field leaves only 23 bytes of margin to format v1. The grant therefore carries a **binding** of 16 bytes:

```text
binding = SHA-256("ostena-grant-binding-v1\0" ‖ sign-in session (16 bytes) ‖ length of the account (u16, big-endian) ‖ account)[0..16]
```

computed by `ostena-crypto` (`ostena_grant::Binding::of`). The length prefix prevents the account from sliding into the session. The issuer computes it from the login session and from the account that it authorises; the verifier computes it again from what it knows by other means and compares. **The grant does not make it possible to find the session or the account**: it serves only to verify.

For SSH (ADR-0010), the agent knows the login session (key identifier of the user certificate) and the account (SSH user name): it requires the binding after having consumed the jti (`TUN-E010`), so that a grant that does not match is burnt.

**What the binding guarantees**: a grant signed for session S and account A does not serve for another session or another account, even if the agent receives wrong session parameters. This adds to the check of the account in `session_params`, received through the mTLS tunnel.

**What it does not guarantee**:
- it does not say *which* account or *which* session: a reader of the grant does not learn them (this is intended, but the audit must take them from the register of the grants of the core, not from the token);
- it does not protect against a compromised core or agent, which holds the bound data;
- **truncation to 128 bits**: finding two pairs (session, account) with the same binding takes about 2^64 attempts (birthday paradox), but only if the attacker freely chooses **both** pairs. Here, one of the two is imposed: it is an account on which the user has a right, for their own session, that the core has signed. Usurping another account with this grant amounts to finding a second preimage, that is about 2^128 attempts, out of reach. A user who would have an account of their choice signed obtains a grant only for an authorised account: the collision opens to them nothing more than what they already have. 128 bits is also the size of the jti and of the identifiers of the format.

For a protocol without a login session (to come), the binding is computed with the identifier of the session that stands in for it; the choice will be recorded with this protocol.

**The grant contains only the identifier of the resource.** The agent has no database: it receives the host, the port and the target account from the core, through the tunnel authenticated in mTLS, when it asks for the session parameters. It nevertheless applies `ostena-scope` (CIDR, pinning of the resolved IP, blocking of the metadata and local addresses) to the host and to the port received.

### Signature

- **The signature covers all the bytes that precede it**, that is `bytes[0..120]`: magic, version, algorithm, kid and binding included. These bytes are preceded by a domain separation prefix, `"ostena-grant-v2\0"` (16 bytes, `"ostena-grant-v1\0"` in v1), signed but not transmitted. A signature produced by the same key for another use therefore cannot pass for a grant.
- **ECDSA P-256 / SHA-256 signature (FIPS 186-5), in the raw format of 64 bytes** `r ‖ s`, not in DER: the grant keeps its fixed size of 184 bytes (246 characters), which assertions at compile time check.
- **The verification is strict.** ECDSA is malleable: if `(r, s)` is valid, `(r, n − s)` is too. The signer therefore always produces the **low-S** form (`s ≤ (n − 1)/2`), and `ostena-crypto` refuses, before the verification of `aws-lc-rs`:
  - `r` or `s` zero, or greater than or equal to the order of the group n;
  - `s` above `(n − 1)/2` (high-S), even if the signature is mathematically valid;
  - a public key that is not an uncompressed SEC1 point located on the curve.

  A message thus has only one accepted signature per key. The anti-replay rests in any case on the jti and not on the bytes of the signature. Each refusal has its test, including an RFC 6979 high-S vector accepted by the basic ECDSA verification and refused by ours.
- **Why not Ed25519** (first draft of this ADR): EdDSA is cited neither by the guide ANSSI-PG-083 v3.00 nor by the selection guide ANSSI-PA-079 (see ADR-0009). P-256 will also make it possible to keep the signing key of the core in an HSM. Nothing was deployed: the value 1 is simply refused, without a transition period.

### Format v3, in double signature (2026-12-24)

A quantum computer able to compute the P-256 key of the core would sign grants for any user and any target. A hybrid grant does not fit in the RDP password field ("Text form"). The core therefore signs in v3 wherever this field is not involved, and keeps v2 for it.

| | v2 | v3 |
|---|---|---|
| Signed body | 120 bytes | the same fields, version = 3, algorithm = 3 |
| kid | P-256 key | first 8 bytes of the SHA-256 of the encoded hybrid key |
| Signature | ECDSA P-256, 64 bytes | `ostena_crypto::hybrid::signature`, 3,381 bytes: ML-DSA-65, then ECDSA P-256; **both must be valid**; context `ostena/grant/v3` |
| Size | 184 bytes, 246 characters | 3,501 bytes, 4,668 characters |
| Doors | native RDP (direct door, `.rdp` file, RD Gateway), native VNC | native SSH, portal sessions (terminal, desktops, web applications), vault |

**The key.** `core.grant_hybrid_key`, optional, beside `core.grant_signing_key`, which remains mandatory: the two formats coexist. `ostena ca key new --hybrid` creates it. Without it, the core signs everything in v2 and warns at each start (`grant.signing_classical`). Activation and withdrawal are sealed in the audit (`grant.key_activated`, `grant.key_withdrawn`). Unlike the audit heads, the way back is allowed: a grant lives 60 s, there is no past to protect.

**The verifier admits no fallback.** As soon as its key set contains a hybrid key in service, it refuses a v2 grant (`GRT-E015`), except in two places:

- the agent, for a grant typed or pasted in a native client: only v2 fits there;
- the core, when an agent presents a grant to it: it finds its jti in its register and compares everything that the grant says (subject, resource, rights, duration, size of the files, binding) with what it issued. A forged v2 grant does not pass: it is not in the register.

**What remains open.** Whoever would break P-256 could present a forged v2 grant at the door of a native client. The agent would accept it, then would ask the core for the parameters, and the core would refuse it (`ACC-E008`, unknown grant): no session opens. One must therefore also break the tunnel, whose key exchange is hybrid but whose authentication is ECDSA (ADR-0009).

**The grants of native clients and the vault.** The vault does not trust the core: it must admit no v2. When a session opened with a v2 grant asks for a secret of the vault, the core signs in v3 a grant with the same content and the same jti (`vault_grant` in `session_params`), which the agent presents to the vault instead. The single use is unchanged, since it bears on the jti.

**Update without a cut.** An agent says in `hello` the messages that it knows. An earlier agent receives neither the hybrid key nor a v3 grant; for the portal, it is the version of the agent chosen at the issue that decides, and this agent keeps the session as long as it is connected. The vault, for its part, requires v3 as soon as it has received the hybrid key: an earlier agent no longer obtains anything from it. Hence the order: vault, agents, core, **then** the key.

**Display orders.** The order to display a password ([ADR-0038](0038-coffre-fort.md), section 13) is signed by the same hybrid key, context `ostena/checkout/v1`, under the same rule.

**Cost**, measured on one core of the development container (3,000 trials, optimised binary): signature 0.22 ms at p50 and 0.85 ms at p99 (v2: 0.02 and 0.07 ms), verification 0.15 and 0.20 ms (v2: 0.07 and 0.11 ms). Paid once at the opening, without an effect on the latency of a session.

**Size in transit.** The v3 grant goes in the header `Sec-WebSocket-Protocol` (about 4.7 KiB), never in the URL. A reverse proxy placed in front of the portal must admit a header line of 8 KiB.

### Text form

**base64url without padding** (RFC 4648 §5), that is **246 characters**, with a strict decoding (alphabet, length and canonical final bits: 184 bytes leave 4 unused bits in the last character, which must be zero).

Checked in [MS-RDPBCGR] 2.2.1.11.1.1 (TS_INFO_PACKET): the *Password* field accepts at most **512 bytes including the null terminator**, in UTF-16 if `INFO_UNICODE` is set. 246 characters take 494 bytes (492 plus 2 for the terminator), that is **18 bytes of margin** (62 in v1). The format can only grow by 7 bytes (191 bytes, 255 characters, 512 bytes) without leaving this field. An assertion at compile time (`format.rs`) guarantees this limit. The limits specific to the interfaces of the clients (input boxes) remain to be confirmed in the laboratory.

### Order of verification and codes

1. Exact length of 184 bytes, magic, version, algorithm (`E001`, `E002`, `E003`).
2. Search of the kid: unknown (`E005`), revoked key (`E012`), withdrawn key (`E013`).
3. **Signature** (`E006`). No other field is used before.
4. Fields: protocol, rights, durations (`E001`, `E004`).
5. Audience (`E011`), maximum lifetime and session duration (`E009`).
6. Validity window: not yet valid if `iat > now + tolerance` (`E007`), expired if `now ≥ exp` (`E008`).
7. Consumption of the jti: already used, or issued before the last repair (`E010`). If the anti-replay is unavailable, the grant is refused (`E014`).

Default policy on the side of the verifier: clock tolerance of 5 s, maximum lifetime of 300 s, maximum session of 12 h. Lifetime issued by default: **60 s**. `GRT-E015`: v2 grant whereas the double signature is required. The codes `GRT-E001` to `GRT-E015` are stable. The events emitted are `grant.accepted` (jti, kid, subject, resource, protocol, rights) and `grant.rejected` (code and message).

### Key set, rotation, revocation

- The core signs with an active key (PKCS#8 in a `Secret`). The agents hold only public keys, indexed by kid.
- **Rotation**:
  1. distribute the new public key to all the gateways;
  2. make it active on the core once the distribution is finished;
  3. set a withdrawal date to the old key, at the earliest "maximum lifetime + tolerance" after the switch.
- **Immediate revocation**: a revoked key is refused at once, even before its withdrawal date, with a code distinct from "unknown kid" (`E012` against `E005`). It stays in the key set so that the refusal is explicit, and inserting it again does not lift the revocation.

### Anti-replay

- **The trait**: `ReplayStore::consume(jti, exp)`, asynchronous. It is atomic and its answer must be durable before being returned. `Chain(A, B)` chains two stores: B is consulted only if A answers "new", and a grant is accepted only if all see it for the first time.
- **Agent**: `FileReplayStore`.
  - Append-only journal: header `OSTRPL01` and barrier, then records of 28 bytes (jti, exp, CRC-32).
  - `fsync` before accepting the grant, that is 1 to 10 ms, within the budget of session establishment.
  - Exclusive lock (file `.lock`).
  - Compaction by temporary file, `fsync` and rename.
  - Retention of the entries one hour after their expiry, in case the clock goes back.
- **Core (to come)**: when the agent asks the core for the session parameters, the core verifies the grant (`Verifier::check`) and **also consumes the jti in PostgreSQL**. This covers several agents of a same group, which do not share a file. On the agent side, the chaining will be `Chain(FileReplayStore, remote consumption by the core)`.
- **Damaged journal**:
  - a truncated last record (write never validated) is deleted at the opening;
  - any other damage (header, checksum) **prevents the agent from starting**. The recovery is explicit: `ostena agent replay-store repair --path <journal>` (see `docs/exploitation/agent-anti-rejeu.md`);
  - the recovery copies the original to `<journal>.corrupt-<timestamp>` without modifying it, keeps the sound records, logs the event `replay_store.repaired` and sets a **barrier** equal to "now + maximum lifetime + tolerance". Any grant that expires before this barrier is refused (`E010`), because it may have been consumed in a lost record. The users concerned simply ask for a new grant.

### Clock

- **The agent requires a synchronised clock.** Under Debian: chrony with NTS (RFC 8915) towards internal sources. Under Windows Server, W32Time handles only NTP: trusted internal sources are needed, and NTS through a third-party component if the policy requires it.
- **If the drift exceeds the tolerance of 5 s**:
  - agent **behind** by d > 5 s: the fresh grants are refused as "not yet valid" (`E007`) until iat + d − 5, then accepted until exp + d. The window is shifted but not widened beyond d, and the jti remains single-use;
  - agent **ahead** by d: the useful lifetime falls to 60 − d s, and for d ≥ 60 s all the grants are refused as expired (`E008`).
- The messages of `E007` and `E008` invite to check the synchronisation. **To come**: the establishment of the tunnel will measure the difference with the core; beyond the tolerance, the agent will raise an alarm and refuse the sessions rather than produce incomprehensible refusals.

### Fuzzing

A `cargo-fuzz` target (`grant_decode`) exercises all the decoders: binary, text and complete verification with a public test key (RFC 6979, appendix A.2.5). It lives in `fuzz/`, outside the workspace, with a dated nightly. The CI runs it for 30 s under AddressSanitizer, under Linux, and the corpus is replayed as a test on the stable toolchain.

## Consequences

- The decoder is about a hundred lines long, without a dependency except `base64` for the text form. It is easy to audit and to fuzz.
- The format is not a standard: a third-party tool must implement it from this ADR. Any evolution imposes a new version, and the agent refuses the unknown versions.
- 184 bytes, that is 246 characters, fit in the RDP password field with a margin of 18 bytes. Only 7 bytes remain for a possible future field: a wider evolution will have to shorten an existing field (for example the expiry as a relative duration) or give up the password field.
- **Passage to v2 without a transition**: no v1 grant is deployed; v1 is refused like any unknown version. The verifier of grants knows neither the session nor the account: comparing the binding remains up to the caller (`Gateway::open_ssh_session` for SSH).
- Someone who can write in the anti-replay journal of the agent can erase jti and replay a grant that is still valid. Only the permissions of the file protect against this, as for the configuration (`CFG-P006`). The consumption by the core reduces this risk.
- Under Windows, the atomic rename does not synchronise the folder (NTFS journals its metadata); under Unix, the folder is synchronised after each replacement.
- libFuzzer is not reliable under Windows/MSVC (incompatible AddressSanitizer runtime of Visual Studio 2019, linking impossible without a sanitizer): the fuzzing is done under Linux.
