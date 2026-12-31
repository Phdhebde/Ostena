<!-- source: 5e21f5d5dc63 -->
# ADR-0009: Cryptographic choices and compliance with the ANSSI guides

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revision**: 2026-11-11, algorithms of the vault decided (P-256 + ML-KEM-768, ECDSA P-256 + ML-DSA-65)
- **Revision**: 2026-11-13, SSH deviation: cryptography of russh in `ostena-ssh`
- **Revision**: 2026-11-25, commitments of PR 6: delayed loading of `oleaut32`, checks of the imports and of the loaded modules, new measurement of the footprint; footprint deviation accepted by the project lead
- **Revision**: 2026-11-25, release profile compiled for size, hot path kept at `opt-level = 3` (PR 6bis)
- **Revision**: 2026-11-25, local identities: passwords, TOTP and HMAC-SHA-1 deviation (amendment accepted, decision of the project lead, 2026-11-25)
- **Revision**: 2026-11-25, HMAC-SHA-256 for the keyed fingerprints of the audit (ADR-0016)
- **Revision**: 2026-11-26, RDP deviation: cryptography of IronRDP and of `sspi` in `ostena-rdp`, TLS 1.2 profile of the Windows targets, NTLM rule (amendment accepted, decision of the project lead, 2026-11-26)
- **Revision**: 2026-11-26, web portal (ADR-0020): TLS groups of the listener `core.web` and `X25519MLKEM768` deviation, SHA-1 confined to `Sec-WebSocket-Accept`, OFL-1.1 licence of the embedded fonts (amendment accepted, decision of the project lead, 2026-11-26)
- **Revision**: 2026-11-26, deviation of the LDAPS directories: TLS 1.3 profile with classical exchange and RSA certificates, TLS 1.2 as an option per source (amendment accepted, decision of the project lead, 2026-11-26, ADR-0021)
- **Revision**: 2026-11-26, PR 8b: module `ostena-crypto::websocket` delivered, only use of SHA-1 in `ostena-crypto` apart from TOTP
- **Revision**: 2026-11-27, sealed audit (ADR-0012, PR 11): RFC 3161 timestamp tokens in ECDSA P-256 / SHA-256, profile of the tunnel without a deviation to the syslog collectors
- **Revision**: 2026-11-30, RADIUS second factor (ADR-0021, PR 15b): RADIUS/1.1 over `RadSec`, frozen TLS profile of the tunnel, without MD5 nor a deviation; classical RADIUS described, not implemented
- **Revision**: 2026-11-30, Kerberos of the portal (ADR-0021, PR 15b): `aes256-cts-hmac-sha384-192` (RFC 8009) in `ostena-crypto::kerberos`, without a deviation; the SHA-1 types of Active Directory stay out of the core (option described, not implemented)
- **Revision**: 2026-11-30, Kerberos of the portal: types `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96` (RFC 3962) of Active Directory admitted, RC4 and DES still refused, `require_sha2` per realm, `CFG-P027` (amendment accepted, decision of the project lead, 2026-11-30)
- **Revision**: 2026-11-30, assertions of the identity providers and of the authenticators (ADR-0021, PR 15): RSA verification (RS256, PS256) admitted provider by provider, ES256 by default; EdDSA not retained (amendment accepted, decision of the project lead, 2026-11-30)
- **Revision**: 2026-11-30, WebAuthn second factor (ADR-0021, PR 15, part 4): ES256 assertions, and RS256 under `core.web.webauthn_rs256` (`CFG-P025`); strict CBOR decoder in `ostena-authn`, signatures verified by `ostena-crypto::assertion`, without a new algorithm
- **Revision**: 2026-12-02, tile fallback of the portal (ADR-0019 section 5): `ironrdp-graphics` admitted in the WebAssembly module of the portal (`ostena-web-client`), on condition that no cryptographic code of `ironrdp-pdu` reaches the module, checked at each build (amendment accepted, decision of the project lead, 2026-12-02)
- **Revision**: 2026-12-07, native RDP (ADR-0028, PR 8): NTLM on the client side for the direct door `account#target`, TLS profile of the native listeners of the Windows agent (classical groups as a fallback, TLS 1.2 as an option), RSA signature of the `.rdp` files as a fallback (amendment accepted, decision of the project maintainer, 2026-12-07)
- **Revision**: 2026-12-07, VNC access (ADR-0029): VNC (DES) and Apple Remote Desktop (Diffie-Hellman, MD5, AES-128-ECB) authentication to the targets, declared target by target, confined to `ostena_crypto::legacy_vnc`; VeNCrypt in TLS 1.3 with the profile of the targets (accepted on 2026-12-07)
- **Revision**: 2026-12-07, recordings encrypted at rest (ADR-0035, PR R5a): AES-256-GCM by chunks with a nonce derived from the chunk number, key per recording wrapped in AES-256-GCM under a key derived (HKDF-SHA-256) from a master key of the core, in `ostena-crypto::recording`, without a deviation
- **Revision**: 2026-12-23, vault (M4 plan, PR 2): ML-DSA is stable in `aws-lc-rs` since 1.18, the blocker is lifted; construction of the hybrid envelope and signature fixed in `ostena-crypto::hybrid`; hybrid certificates remain unavailable
- **Revision**: 2026-12-24, display of a password of the vault in the portal (ADR-0038, section 13): ECDH P-256 envelope alone to the page, for lack of ML-KEM in WebCrypto (deviation accepted, decision of the project lead), disabled by default
- **Revision**: 2026-12-25, Windows LAPS (ADR-0049): the agent reads the directory with the TLS profile of the directories, without a new deviation; the DPAPI-NG decryption is done by Windows
- **Revision**: 2026-12-25, RD Gateway of the client (ADR-0049, section 2): the agent joins it with the TLS profile of the directories (TLS 1.2 as an option, `CFG-P021`) and Kerberos alone (encryption types of the RDP driver); the channel binding `tls-server-end-point` takes SHA-256, SHA-384 or SHA-512 according to the signature of the certificate, never SHA-1
- **Revision**: 2026-12-25, machines joined to Entra ID (ADR-0049, section 3) and Ostena as an identity provider (ADR-0047): RSA signatures and TLS listener with classical exchange as a fallback (amendments accepted, decisions of the project lead, 2026-12-25)

## Context

CLAUDE.md imposes algorithms frozen according to the ANSSI guides, not negotiable. This choice must be checked in the versions of the guides in force, and the arbitration recorded, for a future CSPN file. It covers:
- the session grants (ADR-0004);
- the mTLS tunnel between the agent and the core (ADR-0008, to come);
- the post-quantum transition.

References consulted on 2026-11-11:

- **[PG-083]** ANSSI-PG-083 v3.00 of 2026-03-20, "Règles et recommandations concernant le choix et le dimensionnement des mécanismes cryptographiques" (rules and recommendations on the choice and sizing of cryptographic mechanisms). It replaces v2.04 of 2020 and takes the quantum threat into account. There is no separate post-quantum annex: the post-quantum rules (`RègPQ…`, `RecoPQ…`) are in the body of the guide.
- **[PA-079]** ANSSI-PA-079 v1.0 (2021), "Guide de sélection d'algorithmes cryptographiques" (guide to the selection of cryptographic algorithms). The page of ANSSI still presents it as in force, beside v3.00 of PG-083.

## Decision

### Position of the guides per mechanism

| Mechanism | [PG-083] v3.00 | [PA-079] | Verdict |
|---|---|---|---|
| **ECDSA P-256** | compliant: P-256 is in the "compliant mechanisms" of § 2.2.1.2 (`RègleCourbeElliptiqueGFp`), and ECDSA FIPS 186-5 on P-256 in those of § 2.2.3 (`RecoSignature`) | recommended: R18 (§ 5.3, NIST P-256) and R21 (§ 6.2, EC-DSA) | ✅ retained (tunnel certificates, grants) |
| **ML-KEM-768** | compliant **if it is hybridised** with a classical mechanism (§ 2.2.2, `RecoConfidentialitéAsym`); "it is however preferable" to use ML-KEM-768 rather than ML-KEM-512; alone, it is not compliant (`RègleSécuAsym`). The parameters meet `RèglePQRéseauEuclidien` (§ 2.2.1.3) | R19 (§ 5.4): do not use a post-quantum scheme alone, combine it with a proven primitive | ✅ retained as a hybrid |
| **Hybridisation of a KEM** | "most desirable method": a classical KEM and a post-quantum KEM, combined by a key derivation function (§ 2.2, "compliant hybridisation modes"; `RègleSécuAsym` and `RèglePQSécuAsym`) | R19 | ✅ it is the construction of `SecP256r1MLKEM768` in TLS 1.3 |
| **X25519 (Curve25519)** | absent from the "compliant mechanisms" of § 2.2.1.2, which cite only FRP256v1, P-256/384/521 and brainpool; it nevertheless respects `RègleCourbeElliptiqueGFp` (prime subgroup of 253 bits) | recommended: R18 (§ 5.3, note 5.3.b) | ⚠️ defensible, but no longer cited by v3.00: **set aside** |
| **Ed25519 (EdDSA)** | absent: only RSA-SSA-PSS, ECDSA, ECKCDSA, SLH-DSA, and ML-DSA as a hybrid are cited (§ 2.2.3) | absent from the table of R21 (§ 6.2), which cites EC-DSA, EC-KCDSA, EC-GDSA, EC-SDSA and EC-FDSA | ❌ **set aside** |
| **AES-256-GCM** | AES-GCM compliant (§ 2.1.2.1); if a post-quantum security is aimed at, keys of at least 192 bits recommended (§ 2.1.1, `RecoPQTailleCléSym`) | R12 (§ 4.5, GCM) | ✅ retained; AES-128 set aside |
| **SHA-384 and SHA-256** | if a post-quantum security is aimed at, digests of at least 384 bits recommended (§ 2.1.4, `RecoPQHachage`); 256 bits "presumed sufficient" | R3 (§ 3.3, SHA-2 of at least 256 bits) | ✅ SHA-384 for TLS; SHA-256 for the P-256 signatures |
| **Forward secrecy** | `RecoConfidentialitéPersistante` and `RecoPQConfidentialitéPersistante` (§ 2.2.4) | — | ✅ hybrid ephemeral key exchange, without a pre-shared key |
| **Calendar** | `RecoSécuLongTerme` (§ 2): aim at a post-quantum security for any use beyond 1 January 2030 or in case of risk of a retroactive attack; for long-lived products, post-quantum authentication mechanisms "from now on" (box "Information") | annex A.3: hybrid solutions to protect information beyond 2030 | ⚠️ see the accepted risk |

### Frozen choices

**Grants** (ADR-0004):
- ECDSA P-256 / SHA-256, algorithm value 2; any other value is refused, including 1 (Ed25519, first draft);
- raw signature `r ‖ s` of 64 bytes, low-S form imposed, strict verification (`r` and `s` in `[1, n − 1]`, `s ≤ (n − 1)/2`, public key on the curve);
- kid = first 8 bytes of the SHA-256 of the uncompressed SEC1 public key.

The box "Attention" of § 2.2.3 recalls that ECDSA is not strongly unforgeable (a signature is malleable). The anti-replay relies on the jti, not on the bytes of the signature, and the low-S form is imposed in addition.

**mTLS tunnel** (ADR-0008):
- TLS 1.3 alone;
- suite `TLS_AES_256_GCM_SHA384` alone;
- key exchange group `SecP256r1MLKEM768` alone: a handshake that does not negotiate it fails, with a dedicated `TUN` code;
- ECDSA P-256 / SHA-256 certificates for the CA of the core and for the agents. P-256 keeps open a non-exportable agent key in a TPM 2.0 (which does not handle Ed25519) and the CA in an HSM.

**Listener of the portal** (`core.web`, ADR-0020; amendment of 2026-11-26):
- TLS 1.3 alone, suite `TLS_AES_256_GCM_SHA384` alone, ECDSA P-256 / SHA-256 certificate of the core, no client certificate, ALPN `http/1.1`, neither session ticket nor early data;
- groups `SecP256r1MLKEM768` then `X25519MLKEM768`, the latter admitted as a deviation (below, "Deviations") because no browser offers the former today;
- the classical exchange `secp256r1` is accepted only with `core.web.tls_classic_fallback = true` (browser without a hybrid): weakening logged at each start, **refused in production mode** (`CFG-P019`);
- the listener of `ostena login` and the tunnel keep `SecP256r1MLKEM768` alone: the deviation holds only for the browsers.

**Syslog collectors of the audit export** (RFC 5425, ADR-0012; amendment of 2026-11-27): the frozen profile of the tunnel, without a deviation: TLS 1.3 alone, `TLS_AES_256_GCM_SHA384` alone, `SecP256r1MLKEM768` alone, ECDSA P-256 / SHA-256 certificates and signatures, neither session resumption nor early data (`ostena_crypto::tls::syslog`). The collector is authenticated by the bundle of authorities of the destination alone (chain, name, `serverAuth`); the core presents its certificate if the destination configures one. A collector that does not offer this profile is refused (`SYS-E001`): it is for the collector to adapt, for lack of a decided deviation.

**RFC 3161 timestamp tokens** (ADR-0012, PR 11b): SHA-256 digests, ECDSA P-256 / SHA-256 signature, chain of the authority checked by `rustls-webpki`; an RSA authority is refused.

**Randomness and derivation**:
- randomness of the operating system through `aws-lc-rs`;
- HKDF-SHA-256 (already in `ostena-crypto`);
- HMAC-SHA-256 under a key of 256 bits drawn by the tool, for the keyed fingerprints of the audited values that must not be found by dictionary, such as the command of a session (ADR-0016). HMAC with SHA-2 is a symmetric integrity mechanism compliant with [PG-083]; the exact reference of the paragraph remains to be noted with the next review of the guide.

**Sealing of the offline root key** (`ostena-crypto::sealed`, ceremony of ADR-0008):
- **AES-256-GCM** (compliant, § 2.1.2.1), under a key derived by PBKDF2-HMAC-SHA256 with 600,000 iterations and a random salt of 128 bits;
- the header (version, iterations, salt, nonce) is authenticated as associated data.

**The sealing secret is not chosen by a person.** It is drawn by the tool: 256 bits.
- A chosen password would be a low-entropy secret, attackable offline once the file is stolen, which `RègleSecretFaibleEntropie` (§ 2.2.4) forbids.
- With 256 bits of entropy, it respects `RègleTailleCléSym` and `RecoPQTailleCléSym` (§ 2.1.1: at least 192 bits when a post-quantum security is aimed at, which is the case for a root valid 10 years, beyond 2030 according to `RecoSécuLongTerme`). It is aligned with the AES-256 key. The derivation only adds a margin.

**This secret is never displayed as it is.** It is split into three shares according to Shamir's scheme over GF(256), any two reconstructing it (`vsss-rs`, ADR-0008).
- A single share gives **no information** on the secret: it is the unconditional security of the threshold scheme, which relies on no computational problem and is therefore not weakened by a quantum computation.
- Each share carries a CRC-16, which serves only to detect copying mistakes. A forged share only produces a secret that does not open the sealed object (authenticated AES-GCM).

### Accepted risk: classical authentication

The heads of the audit chain of the core have a double signature since milestone M5 ([ADR-0044](0044-signatures-durables-hybrides.md)), if their key is hybrid. The grants have one too, with `core.grant_hybrid_key`, except those that go through the password field of a native client ([ADR-0004](0004-format-des-grants.md), format v3). The certificates of the tunnel and those grants remain signed in ECDSA P-256, without a post-quantum component. It is a deviation from the recommendation `RecoSécuLongTerme` and from the box of § 2.2 on the post-quantum authentication of long-lived products. **It is not a deviation from a rule.**

- **Limited extent**: an authentication cannot be attacked retroactively ("store now, decrypt later"), unlike confidentiality. That of the tunnel is already protected by the hybrid ML-KEM-768 key exchange. A grant lives 60 s.
- **Migration path**: hybridisation by concatenation, explicitly compliant with § 2.2.3: sign with ML-DSA (FIPS 204), then sign with ECDSA the pair (message, ML-DSA signature). The hybrid signature is valid only if both are.
- **Current blockers**:
  - ~~`aws-lc-rs` exposes ML-DSA only behind an unstable feature~~: lifted on 2026-12-23, ML-DSA is stable since 1.18 (the repository uses 1.19.0);
  - rustls does not handle hybrid certificates;
  - the guides do not cite a hybrid certificate profile yet.
- **To be re-examined** at each version of `aws-lc-rs` and of rustls, and at the latest before any operation beyond 2030.

### Open design question: post-quantum grants and native RDP

> **2026-12-24**: settled for all the doors except this one. The grant v2 remains that of the native RDP and VNC clients; the core, which compares it with its register, and the vault, which admits only the v3, bound what a forged grant can obtain (ADR-0004).

A hybrid ECDSA + ML-DSA-65 grant would carry a signature of about 3.3 KiB. The password field of `TS_INFO_PACKET` ([MS-RDPBCGR] 2.2.1.11.1.1), which transports the grant today for native RDP access, is limited to **512 bytes** terminator included: the grant already takes 450 bytes of it.

The post-quantum migration of the grants will therefore ask for **another channel for native RDP access**. A few paths, to be studied:
- a short grant serving as a reference (jti) to a complete grant fetched by the gateway from the core;
- authentication by the RD Gateway (MS-TSGU);
- an out-of-band pre-authentication.

The choice will have to preserve the single use and the absence of a secret in the token.

### Vault (decided on 2026-11-11)

CLAUDE.md provided for the vault "X25519 + ML-KEM-768, Ed25519 + ML-DSA-65". As X25519 and Ed25519 raise the same question as for the tunnel and the grants, the vault is aligned with the explicit lists of [PG-083]:

- **Key exchange and envelope of the secrets**: P-256 + ML-KEM-768, combined by a key derivation function (§ 2.2, "compliant hybridisation modes"; § 2.2.2).
- **Signatures** (heads of the audit chain, updates, future hybrid grants): ECDSA P-256 + ML-DSA-65, hybridised by concatenation: ML-DSA signs the message, then ECDSA signs the pair (message, ML-DSA signature). The signature is valid only if both are (§ 2.2.3).

The tooling blocker noted for the hybrid authentication (ML-DSA behind an unstable feature of `aws-lc-rs`) is lifted: `aws_lc_rs::signature` exposes ML-DSA-65 without the feature `unstable`, which stays disabled. Hybrid **certificates** remain out of reach (rustls does not handle them, no profile is cited by the guides): the TLS of the vault keeps ECDSA P-256 certificates, and the hybrid signature holds only for the objects signed by `ostena-crypto`.

#### Construction (2026-12-23, `ostena-crypto::hybrid`)

**Envelope** (suite `0x0001`). The KEM follows the UG framework of the IRTF CFRG draft `draft-irtf-cfrg-hybrid-kems-12` (§ 5.3, universal combiner of § 5.1.3): post-quantum KEM and classical group, with all the public elements in the derivation.

```text
ss_PQ, ct_PQ = ML-KEM-768.Encaps(ek_PQ)
ss_T         = x-coordinate of ECDH P-256(ephemeral key, ek_T) ; ct_T = ephemeral point
key ‖ nonce  = HKDF-SHA-256(empty salt,
                 ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label,
                 constant info, 32 + 12 bytes)
ciphertext   = AES-256-GCM(key, nonce, associated data of the caller, secret)
```

- The label contains the domain `ostena/hybrid-envelope/v1`, the version and the suite identifier. All the fields have a fixed length: the concatenation is unambiguous.
- The key and the nonce serve only once: they derive from a new ephemeral key and a new encapsulation.
- The secret is limited to 64 KiB. Its length is not masked. The envelope **does not authenticate the sender**: whoever knows the public key can make one; the origin is proven by a signature or by the channel.
- The long-lived keys of the recipient do not give forward secrecy: whoever steals the private key opens the past envelopes that they have kept.

**Signature** (suite `0x0101`), by concatenation as decided above:

```text
M'     = "ostena/hybrid-signature/v1" ‖ header ‖ SHA-256(hybrid public key)
         ‖ length of the context ‖ context ‖ message
sig_PQ = ML-DSA-65(M')
sig_T  = ECDSA P-256 / SHA-256(M' ‖ sig_PQ), low-S form
```

- Both halves are always verified, and the error does not say which one failed.
- The context (255 bytes at most) separates the uses. The fingerprint of the hybrid key prevents a key from being recomposed from the halves of two others. A half alone does not pass for a signature of its algorithm over the bare message.
- `aws-lc-rs` does not expose the context string of FIPS 204: the domain separation is in the signed message.

**Encodings.** Each key, envelope and signature starts with `OSTH`, a version, a type and the suite identifier (16 bits), followed by fields of fixed length. An unknown version, type, suite or length is refused, like an ML-KEM key not reduced modulo q or a point off the curve. Nothing is negotiated. A private signature key keeps the ML-DSA seed (32 bytes); a private envelope key keeps the expanded form of ML-KEM (2400 bytes), for `aws-lc-rs` does not expose its seed.

| Object | Bytes |
|---|---|
| Public key, private key of the envelope | 1257, 2440 |
| Envelope | 1177 + the secret |
| Public key, private key of the signature | 2025, 72 |
| Signature | 3381 |

**Verifications.** Frozen vectors are read back at each test, including an envelope and a signature produced by an independent implementation (standard library of Go 1.27), which also verified a signature of `ostena-crypto`.

**Limits, to be taken up at the external audit before v1.0:**
- the framework followed is a **draft**, not an RFC; the final version may change;
- the draft asks for a derivation function indifferentiable from a random oracle and leaves its choice to the instantiation. HKDF-SHA-256 is that of this ADR; the argument taken up (disjoint domains, inputs of fixed length) has not been proven for this instantiation;
- the label is specific to the project, outside the registry of the draft: the suite is not interoperable;
- the SHA-256 digest and HKDF-SHA-256 stay under the 384 bits of `RecoPQHachage` (256 bits "presumed sufficient").

### Local identities: passwords and TOTP (amendment of 2026-11-25)

- **Status**: Accepted (decision of the project lead, 2026-11-25).
- **Scope**: `ostena login` (ADR-0010, step 1), milestone M1, PR 7. FIDO2/WebAuthn will come after M1; it does not replace this amendment, it is added to it.

**Passwords** (`ostena-crypto::password`):
- PBKDF2-HMAC-SHA256, **600,000 iterations**, random salt of 16 bytes, hash of 32 bytes, by aws-lc-rs;
- versioned and canonical format, which carries its parameters: `$ostena-pbkdf2-sha256$v=1$i=600000$<salt>$<hash>` (base64 without padding). An older hash can still be verified, and it is computed again at the next successful sign-in;
- iterations accepted from 600,000 to 10,000,000: the upper bound prevents a value forced in the database from blocking the core;
- verification in constant time; an unknown user costs a complete derivation, so as not to reveal the existing accounts;
- password of 1 to 1024 bytes, taken as typed, without Unicode normalisation (it would require Unicode tables, refused by `deny.toml`).

A password is a low-entropy secret, attackable offline if the hash leaks: it is the case that `RègleSecretFaibleEntropie` (§ 2.2.4) targets. It is therefore **never the only factor**: the sign-in also requires the TOTP, the failures lock the account, the attempts are limited per source address, and the slow derivation makes each attempt costly. The hashes stay in the database of the core, reachable only through the local socket (ADR-0011).

**TOTP** (`ostena-crypto::totp`, RFC 6238):
- 6 digits, step of 30 s, tolerance of one step on each side;
- **HMAC-SHA-1 by default**, HMAC-SHA-256 as an option (`core.login.totp_algorithm`); deviation recorded below ("Deviations");
- secret of 160 bits in SHA-1 (RFC 4226 § 4), of 256 bits in SHA-256, drawn by the randomness of the system;
- **anti-replay**: a step lower than or equal to the last step accepted for this secret is refused, and the last step is recorded in the same transaction as the sign-in;
- **secret encrypted at rest** in AES-256-GCM (`ostena-crypto::aead`), the associated data binding the ciphertext to its user. The key is specific to this use, distinct from the other keys of the core, which the core checks at start;
- no backup codes at milestone M1: an administrator resets the TOTP.

**Known limit: no rotation of `totp_key`.** The key that encrypts the TOTP secrets cannot be replaced at milestone M1: another key makes all the secrets unreadable (each sign-in is then refused, `login.credential_invalid`), and all the users must be enrolled again. The encrypted format starts with a version byte (`ostena-crypto::aead`, value 1): it is meant to carry the generation of the key, so that the core can open with the old key, seal with the new one and encrypt each secret again at the next successful sign-in. This rotation will come after M1.

**Known limit of milestone M1: the administrator knows both factors.** They set the initial password (`ostena core user set-password`) and see the TOTP secret at the enrolment (`totp-enroll`, URI and key displayed once). The user can change neither at milestone M1: the administrator can therefore sign in in their place; the audit chain then writes `login.succeeded` in the name of the user, and this **impersonation cannot be traced** as such. What M1 guarantees: `set-password` and `totp-enroll` are audited with the administrator as the actor (`user.password_set`, `user.totp_reset`, `user.totp_enrolled`, type of actor `admin`, PostgreSQL account of the command: `peer:<account>`). The moment when the administrator knew the factors is therefore dated and attributed. With `sudo -u ostena`, this account is that of the service: the person behind the command is the one that the `sudo` log on the host names. The enrolment is preferably done in the presence of the user. After M1: **temporary password**, to be changed at the first sign-in, and **enrolment of the TOTP by the user themselves**, so that the administrator no longer knows any valid factor.

### Deviations

#### TOTP: HMAC-SHA-1 by default (decided on 2026-11-25)

**The deviation.** SHA-1 is not among the compliant hash functions: [PG-083] asks for at least 256 bits (§ 2.1.4) and [PA-079] for SHA-2 of at least 256 bits (R3). The TOTP uses HMAC-SHA-1 by default.

**Why.** The widespread authenticator applications reliably read only SHA-1, 6 digits and 30 s. Many ignore the parameter `algorithm` of the `otpauth://` URI and then compute wrong codes in SHA-1, without reporting it. Imposing SHA-256 would make the second factor unusable for some of the administrators.

**Why the risk is low.**
- The known attacks against SHA-1 are **collisions**. The security of HMAC relies on the compression function as a pseudo-random function, not on collision resistance; no practical attack against HMAC-SHA-1 is known.
- The code is not a signature: it is valid 30 s, is usable only once (anti-replay), with the password, and under the limitation of the attempts and the locking. Guessing a code of 6 digits remains the best attack, whatever the function.
- The secret is drawn at random (160 bits), never derived from a password.

**Confinement.** HMAC-SHA-1 is exposed by `ostena-crypto` only in the module `totp`, through the constant `HMAC_SHA1_FOR_LEGACY_USE_ONLY` of aws-lc-rs. No other use of SHA-1 is allowed, apart from the value `Sec-WebSocket-Accept` (amendment of 2026-11-26, below). The choice of SHA-256 holds for the new enrolments; an administrator can impose it (`totp_algorithm = "sha256"`). As long as SHA-1 remains the value, each start of the core reports it as an accepted weakening (`CFG-P015`, warning `config.waiver` and audit record), without refusing it in production.

**Exit conditions.** Passage to SHA-256 by default when the authenticator applications used by the clients support it, or replacement of the TOTP by FIDO2/WebAuthn (after M1).

#### Portal: `X25519MLKEM768` for the browsers (decided on 2026-11-26)

**The deviation.** The only group of this document is `SecP256r1MLKEM768`. The widespread browsers offer only `X25519MLKEM768` as a post-quantum hybrid, and X25519 is no longer cited among the compliant mechanisms of [PG-083] v3.00 (table above). On the listener `core.web` only, `X25519MLKEM768` is admitted after `SecP256r1MLKEM768`.

**Why the risk is low.**
- The exchange remains hybrid: the session key derives from both secrets, and it stays at least as strong as ML-KEM-768 alone, which [PG-083] judges compliant as a hybrid (§ 2.2.2).
- X25519 respects `RègleCourbeElliptiqueGFp` (prime subgroup of 253 bits) and remains recommended by [PA-079] (R18).
- The realistic alternative is not `SecP256r1MLKEM768`, but a classical exchange without protection against the retroactive attack, which `RecoSécuLongTerme` asks to avoid.

**Order of the groups.** rustls retains the first group of the client's list that the server accepts: the server cannot impose its preference. The order `SecP256r1MLKEM768` then `X25519MLKEM768` therefore serves only as an intention; the guarantee is that, without the fallback option, **any accepted exchange is hybrid**. The core logs the active groups at start (`web.tls_groups`).

**Classical fallback.** `secp256r1` alone is accepted only with `core.web.tls_classic_fallback = true`, logged, refused in production (`CFG-P019`).

**Exit conditions.** Removal of `X25519MLKEM768` when the browsers used by the clients offer `SecP256r1MLKEM768`.

#### WebSocket: SHA-1 of `Sec-WebSocket-Accept` (decided on 2026-11-26)

**The deviation.** RFC 6455 (§ 4.2.2) imposes `Sec-WebSocket-Accept = base64(SHA-1(key ‖ GUID))` in the response to the handshake. SHA-1 is not a compliant hash function ([PG-083] § 2.1.4, [PA-079] R3).

**Why it is not a security use.** The key of the client and the GUID are public, and the value too: it only proves that the server understood a WebSocket request, against badly configured caches and intermediaries. Neither the authentication (cookie, grant) nor the integrity (TLS) depends on it.

**Confinement.**
- SHA-1 is exposed by `ostena-crypto` in the module `websocket` alone, through the constant `SHA1_FOR_LEGACY_USE_ONLY` of aws-lc-rs, on the model of the TOTP. The module returns only the value of `Sec-WebSocket-Accept`; it offers no generic SHA-1 hashing.
- The crate `sha1` stays refused by `deny.toml`.
- The module is delivered by PR 8b: `ostena_crypto::websocket::accept_key` returns the value for the key received, and nothing else; its test checks the example of RFC 6455 (§ 1.3). The crate `ostena-ws` only checks the form of the key (16 bytes in base64) and depends on nothing. The RD Gateway (`ostena-tsgu`, WebSocket transport) will reuse this module.

#### SSH: the cryptography of russh in `ostena-ssh` (decided on 2026-11-13)

**The deviation.** The native SSH access (ADR-0010) relies on the library russh, which brings its own cryptography instead of going through `ostena-crypto`. For the frozen list:

| Mechanism | Implementation | In line with the choice of `ostena-crypto`? |
|---|---|---|
| ECDH P-256 key exchange | `p256` / `elliptic-curve` (RustCrypto) | no: same algorithm, other implementation |
| ECDSA P-256 signatures (host and user keys, certificates) | `ecdsa` / `p256` (RustCrypto), through `ssh-key` | no: same algorithm, other implementation |
| AES-256-GCM encryption | `aws-lc-rs` | yes |
| Randomness (ephemeral keys, signatures) | `rand` (generator per thread, reseeded by the system) | no: `ostena-crypto::rand` reads the system directly |

The algorithms remain those of the frozen list; only the implementation differs.

**Why.** Interoperate with OpenSSH on the client side and on the target side, with a maintained library, within the calendar of milestone M1. The alternative, our own SSH implementation limited to the frozen list and entirely on `ostena-crypto`, is estimated at 4 to 5 weeks; it is noted as a work site after M1 ([note](../notes/ssh-implementation-propre.md)).

**Confinement.**
- russh is a dependency only of `ostena-ssh`. The cryptographic crates that it pulls (`p256`, `p384`, `p521`, `ecdsa`, `elliptic-curve`, `ed25519-dalek`, `curve25519-dalek`, `aes`, `aes-gcm`, `sha1`, `sha2`, `sha3`, `hmac`, `ml-kem`, `pbkdf2`, `scrypt`, `argon2`, `rand`…) are forbidden everywhere else by `deny.toml`, which admits only their direct parents in the chain of russh. Another crate can neither declare them nor import them; `cargo deny`, launched by `cargo xtask ci`, checks it.
- **Frozen list, not negotiable**: exchange `ecdh-sha2-nistp256` alone, encryption `aes256-gcm@openssh.com` alone (hence no separate MAC), keys and certificates `ecdsa-sha2-nistp256` alone. X25519 (`curve25519-sha256`, `mlkem768x25519-sha256`) is disabled: outside the compliant mechanisms of [PG-083].
- **Strict KEX mandatory** (CVE-2023-48795). russh cannot require it: it activates it only if both sides announce it, without exposing the result. A **pre-check** specific to `ostena-ssh`, without a dependency on russh, reads in clear the identification and the first `KEXINIT` of the peer, refuses without a strict KEX marker or without an algorithm in common with the frozen list, then replays the bytes to russh. The configuration of russh is frozen too, in defence in depth.
- **Versions pinned exactly**: `russh = "=0.65.1"` and `ssh-key = "=0.7.0-rc.11"`, a preliminary version imposed by russh.
- **SSH certificates outside russh**: the signature of the OpenSSH certificates by the CAs of the core and the second verification of a user certificate by the agent (authority, strict low-S signature, policy) go through `ostena-crypto` (aws-lc), in a codec specific to `ostena-ssh` (`ostena_ssh::cert`, ADR-0010); russh does only the first verification, of dates and signature.

**CSPN impact.** The evaluator must examine two implementations of P-256: aws-lc for the tunnel and the grants, RustCrypto for SSH. They must also examine a dependency in a preliminary version, and a randomness that does not go through the façade. The scope of the security target must say so. The residual risk lies in the implementation quality of RustCrypto for ECDH and ECDSA (constant time, handling of the points), not in the algorithm.

**Exit conditions.** Return to the rule "all the cryptography goes through `ostena-crypto`":
- by our own SSH implementation (option B, after M1);
- or if russh passes ECDH and ECDSA through `aws-lc-rs`, which would be to propose upstream.

**Build.** russh is a default feature of `ostena-ssh` (`russh`). It is cut for the fuzz crate, because **russh does not compile with the nightly pinned for the fuzzing** (`nightly-2026-11-01`):

```text
error[E0391]: cycle detected when computing when `ssh_key::public::key_data::KeyData` needs async drop
  --> ssh-key-0.7.0-rc.11/src/public/key_data.rs:20:1
```

The error comes from the nightly compiler (*async drop* experiment), not from the code. **To be tested again at each upgrade of the nightly**: if it disappears, the fuzz crate can take the feature back. The pre-check, the only parser of network data of `ostena-ssh` for now, does not depend on russh and stays fuzzed. `cargo xtask ci` (`check-release`) fails if the release binary links `ostena-ssh` without the feature `russh`.

**Footprint under Windows (diagnosis of 2026-11-14).** Linking the SSH server to the binary adds 0.84 MiB to the working set of the idle agent (+12%), although this code does not run. The page-by-page breakdown (`QueryWorkingSet`) gives: private heap +16 KiB, private image pages +92 KiB, shared image pages +752 KiB. Three new DLLs are loaded at start:

| DLL | Pages | Role |
|---|---|---|
| `combase.dll` | 340 KiB | COM runtime |
| `msvcp_win.dll` | 188 KiB | system C++ library |
| `oleaut32.dll` | 132 KiB | OLE automation |

They come from the static import of `oleaut32` for two functions (`SysStringLen`, `SysFreeString`: BSTR strings of the crate `windows-strings`, pulled by `pageant`, the SSH agent of PuTTY that russh links under Windows). Neither `user32`, nor `gdi32`, nor `win32u` are loaded. The COM runtime nevertheless enters a service with a restricted SID that has no use for it: it is attack surface as much as memory.

**Decision**:
- **Delayed loading** of `oleaut32` (`/DELAYLOAD:oleaut32.dll`, `delayimp.lib`) at the linking of the SSH server in the agent (PR 6): these functions serve only to talk to Pageant, which the agent never does. Measured: the three DLLs are no longer loaded, and the difference falls to +0.05 MiB (6.87 → 6.92 MiB).
- **Check in `cargo xtask ci`** at PR 6: no graphical interface or COM DLL (`user32`, `gdi32`, `win32u`, `combase`, `ole32`, `oleaut32`) neither in the static imports of the binary, nor in the DLLs loaded by the idle agent.
- **Upstream fix to propose after M1**: make `pageant` optional in russh ([note](../notes/russh-correctifs-amont.md)).
- **New measurement mandatory in PR 6**, with the real SSH server in the agent.

**Blocking commitments for PR 6** (decision of the project lead, 2026-11-14):
1. `/DELAYLOAD` of `oleaut32` in place, and new measurement: **no additional DLL loaded at rest** with respect to the agent without SSH (neither `oleaut32`, nor `combase`, nor `msvcp_win`);
2. the check of `cargo xtask ci` above is active and passes (static imports **and** DLLs loaded at rest);
3. if either fails, **PR 6 does not merge** without an explicit decision of the project lead.
- **Double footprint threshold**: a footprint regression is blocking only if it exceeds **+10% and more than 1 MiB** in absolute value, so as not to trigger on a base of a few MiB (ADR-0007).

**Implementation at PR 6 (2026-11-25)**:
- **Delayed loading**: `crates/ostena-cli/build.rs` passes `/DELAYLOAD:oleaut32.dll` and `delayimp.lib` to the linker for the binary `ostena`, under Windows with MSVC and only with the feature `ssh`.
- **Static imports**: `cargo xtask check-release` reads the import directory and the delayed import directory of the PE binary (bounded parser, without a dependency, `xtask/src/pe.rs`) and fails if one of the six forbidden DLLs is imported statically, or an API set that resolves to one of them (by prefix: `api-ms-win-core-com-`, `api-ms-win-core-marshal-`, `api-ms-win-core-winrt-`, `ext-ms-win-com-`, `ext-ms-win-ole32-`, `ext-ms-win-ntuser-`, `ext-ms-win-rtcore-ntuser-`, `api-ms-win-rtcore-ntuser-`, `ext-ms-win-gdi-`, `ext-ms-win-rtcore-gdi-`, `api-ms-win-gdi-`). No API set specific to `oleaut32` is identified. A forbidden DLL in a delayed import is admitted: it is loaded only at the call. The same check refuses a release binary built without the feature `ssh`.
- **Modules loaded at rest**: `cargo xtask footprint` notes, for each state, the libraries loaded by the agent without SSH and with SSH (`/proc/<pid>/maps` under Linux, modules of the process under Windows). It fails if the agent with SSH loads a module that the reference loads in no state, or one of the six forbidden DLLs. A list that cannot be that of the agent makes it fail too: impossible reading, under Windows a list without `ntdll.dll` and `kernel32.dll`, under Linux a table without the executable (the static musl binary loads no shared library: an empty list is normal there). The comparison covers all the states of the reference because, without a link to the core, the SSH listener is the only socket of the agent: Winsock then loads its provider `mswsock.dll`, which the reference loads as soon as it connects (noted by the Windows CI on 2026-11-25).
- **Footprint threshold**: the same tool fails if the agent with SSH exceeds the reference by more than the accepted ceiling (decision of 2026-11-25 below).

**New measurement under Linux** (development container, resident memory at rest, `cargo xtask footprint`; the reference is the agent built without the feature `ssh`, the other measures the agent with `[agent.ssh]` listening). Static musl binary, the Linux release artefact, which the CI now measures (`--target x86_64-unknown-linux-musl`):

| State | Without SSH | With SSH | Difference | Linked only |
|---|---|---|---|---|
| without a link | 4.67 MiB | 6.58 MiB | +1.91 MiB (+40.9%) | +0.70 MiB |
| not connected | 7.09 MiB | 8.93 MiB | +1.83 MiB (+25.8%) | +1.44 MiB |
| connected | 7.80 MiB | 9.44 MiB | +1.63 MiB (+20.9%) | +1.13 MiB |

"Linked only": the binary with SSH, launched without `[agent.ssh]` (diagnostic measurement). Two runs give the same values within 0.02 MiB. The glibc binary gives differences of the same order (+1.58 to +1.85 MiB, on 7.27 to 10.73 MiB), noisier (±0.3 MiB).

**Analysis**:
- **PSS and private memory equal the resident memory** for the static binary: a single process maps its pages, nothing is shared. Changing the metric does not change the verdict.
- **The difference is made of pages of code**: resident `.text` +1.4 MiB, `.rodata` and `.eh_frame` +0.16 to +0.29 MiB, headers and `.rela.dyn` +44 KiB, writable segment (relro, GOT, `.data`) +64 KiB of which +48 KiB modified, heap and stacks +0 to +170 KiB. The binary goes from 9.7 to 12.2 MB (`.text` +1.9 MB, `.data` +194 KiB, `.data.rel.ro` +32 KiB) and from 11,911 to 13,728 `R_X86_64_RELATIVE` relocations.
- **Most of it comes from the linking**, not from the server: without `[agent.ssh]`, the binary with SSH already costs +0.7 to +1.44 MiB. The code of the common path is the same (the unified features add nothing heavy), but with full LTO and a single codegen unit, it scatters over more pages, which the kernel maps by blocks. The running server adds +0.4 to +0.5 MiB once the keys are created; the measurement "without a link" includes their creation at the first start (+1.2 MiB).

**Paths tried** (without changing the behaviour):
- **Non-PIE** (`relocation-model=static`): refused. It removes the ASLR of the binary in production, for a gain bounded to the relocated segment (+48 KiB modified of difference).
- **Release profile**: already `lto = "fat"`, `codegen-units = 1`, `strip = true`. `panic = "abort"` would reduce `.eh_frame` and `.gcc_except_table`, but changes the behaviour (a panic of one task stops the agent): not tried.
- **`opt-level = "s"`** (measurement only): 3.61 / 5.09 / 5.32 MiB without SSH, 5.43 / 6.27 / 6.65 MiB with, that is an agent with SSH smaller than the current agent without SSH. But the difference stays above the threshold (+1.18 to +1.83 MiB, +23 to +51%), and the effect on the latency is not measured.
- **Lazy initialisation**: it could remove only the part of the running server (≤ 0.5 MiB keys created); the part of the linking alone already exceeds 1 MiB in two states.

**Measurements under Windows** (GitHub CI, windows-2022, working set at rest): 6.02 → 6.94 MiB without a link (+0.93 MiB, +15.4%), 8.18 → 8.56 MiB not connected (+0.38 MiB), 8.86 → 9.25 MiB connected (+0.39 MiB). The double threshold is not exceeded there. Static imports: `kernel32`, `api-ms-win-core-synch-l1-2-0`, `bcryptprimitives`, `ntdll`, `advapi32`, `ws2_32`, `psapi`, `iphlpapi`; `oleaut32.dll` in a delayed import only; no graphical interface or COM DLL loaded at rest. Commitments 1 and 2 are kept.

**Under Linux, the double threshold is exceeded in the three states** (+10% and +1 MiB at once), without a sufficient reduction possible without changing the behaviour or the profile.

**Decision of 2026-11-25 (project lead)**: the footprint deviation due to the linking of the SSH server is **accepted**, for the following reasons: it is made of pages of code, without an additional library or DLL loaded; the anonymous memory takes only 0 to +170 KiB; the agent with SSH stays at 9.44 MiB connected under Linux and 9.25 MiB under Windows, far from the indicative objective of 20 MiB. Commitment 3 is lifted by this explicit decision. As a consequence:
- `cargo xtask footprint` now bounds the cost of the SSH server with a **dated ceiling**, instead of the double threshold: **2.25 MiB under Linux** (maximum measurement +1.91 MiB, plus about 0.3 MiB of noise) and **1.25 MiB under Windows** (maximum measurement +0.93 MiB, plus the noise). Beyond, the CI fails. The check of the modules and of the forbidden DLLs is unchanged.
- The double threshold (+10% and +1 MiB) remains the rule for any other footprint regression (CLAUDE.md, ADR-0007); it is not automated with respect to `dev`.
- A separate PR measures the compilation of the agent for size (`opt-level = "s"`), which would bring the agent with SSH under the current agent without SSH; it is retained only if the SSH latency benchmark does not regress by more than 10% at p99 and stays under the objective of 3 ms.

**Revision of 2026-11-25 (project lead), Linux ceiling raised to 2.75 MiB.** With the SSH authorisation of the core (PR 5b, ADR-0014), the CI measures +2.31 MiB without a link, +2.04 MiB not connected and +2.17 MiB connected, against +1.95, +1.62 and +1.49 MiB before. The code of the agent has not changed. The anonymous memory takes only +20 KiB. The increase is made of pages backed by the binary: as the binary is single, the core grows in it (about 4,000 lines, including the SSH authority that calls `ostena-ssh`), which changes the layout of the code and the pages read around each page fault. These pages are shared and reclaimable by the kernel. The ceiling becomes 2.75 MiB under Linux (maximum measurement +2.31 MiB, plus about 0.4 MiB of noise); it remains 1.25 MiB under Windows. The PR that measures the compilation for size stays open to reduce this cost.

**Revision of 2026-12-08 (maintainer, rule of the project lead of 2026-11-30), Linux ceiling raised to 3 MiB.** With the export of the data of a person (GDPR work package, R6), the CI measures +2.84 MiB without a link (2,973,696 bytes, above the 2.75 MiB), +2.38 MiB not connected and +2.32 MiB connected. The agent does not run this code: the anonymous memory stays under +250 KiB, the increase is made of pages backed by the single binary, whose core grows with each work package (same cause as the revision of 2026-11-25). The project lead admits a few more MiB of RAM when the cause cannot be corrected in the PR, with a ceiling raised as tightly as possible: 3 MiB (maximum measurement plus about 0.15 MiB of noise). The separation of the core and the agent into two binaries, or compilation features specific to the core, would remove this drift; to be studied with the benchmarks of wave 3.

**Finding of 2026-12-23, Linux ceiling unchanged.** On `dev` (`a02ff5c`), the CI measures +3.06 then +3.05 MiB without a link, above the ceiling; on the next commit (`da71901`), which contains all this code and one more function, +2.43 MiB, and +2.35 MiB on `4a942ef`. The anonymous memory is the same in the four cases (about +250 KiB). The measurement is stable for a given binary and changes by ±0.4 MiB from one binary to another with the layout of the code: the kernel also loads the pages next to each page read, and they count in the resident memory. An excess of a few tens of KiB, at equal anonymous memory, is therefore not a regression of the agent. The ceiling is not raised for all that; measuring the anonymous memory apart, or separating the binaries of the core and the agent, remains to be studied.

**Revision of 2026-12-23 (maintainer, rule of the project lead of 2026-11-30), anonymous memory bounded apart, total Linux ceiling at 3.5 MiB.** On `dev` (`cb5ea78`), the CI measures +3.12 MiB without a link, against +2.29 MiB on the previous merge. Between the two, only the multiple approvals of the core came in, without a line of the code of the agent. The anonymous part of the cost is the same: +256 KiB against +252. It is the last point of the finding above, handled here:

- the **anonymous memory** (heap and stacks, what the agent allocates itself) has its own ceiling, **512 KiB**. It does not depend on the layout of the code, and a real regression of the agent shows in it: the previous ceiling, drowned in ±0.4 MiB of noise, would have let it pass;
- the ceiling of the **resident** memory becomes 3.5 MiB (maximum measurement +3.12 MiB, plus 0.4 MiB of noise). It now bounds only the pages of the binary, shared and reclaimable by the kernel.

The agent with SSH stays at 12.8 MiB connected, for an indicative objective of 20 MiB. Separating the binaries of the core and the agent remains the only way to remove this drift; to be studied with the benchmarks of PR 25 of the M4 plan.

**Revision of 2026-12-27 (maintainer, rule of the project lead of 2026-11-30), resident Linux ceiling raised to 4 MiB.** On `dev` (`84ace598`), the CI measures +3.60 MiB connected, against +3.26 MiB on the previous merge. Between the two, only the core changed (error message of the web proxy). The cost in anonymous memory is 164 KiB connected, against 204: the ceiling of 512 KiB, which watches the agent itself, does not change. Over the last twenty measurements, the resident cost connected goes from +2.11 to +3.60 MiB for an agent that stayed between 15.0 and 16.3 MiB, under the indicative objective of 20 MiB. The resident ceiling becomes the highest measurement plus 0.4 MiB of noise. Separating the binaries of the core and the agent remains to be studied.

**Revision of 2026-11-30 (project lead), Windows ceiling raised to 1,509 KiB.** With the connection of RDP to the Windows agent (PR 13c, ADR-0019 §12), the CI measures for the agent with SSH alone, without a link, from +1,253,376 to +1,404,928 bytes (+1.20 to +1.34 MiB) under Windows Server 2022 and 2025, against +0.83 to +0.96 MiB before; not connected and connected, the cost stays from +0.28 to +0.48 MiB. Without a link, the agent with SSH loads `mswsock.dll`, which the reference does not load in this state. Neither the compilation of `rdp-secret` and of the account secrets in the agent with RDP only (checked by a probe of the CI), nor the first run of a binary (`apphelp.dll`, neutralised by `xtask footprint`) explain the difference. The project lead accepts a few more MiB of memory if the cause is not found, and does not retain the size of the binary as a criterion. The Windows ceiling becomes the highest measurement plus 10%: **1,509 KiB** (1,545,216 bytes). The Linux ceiling does not change. **Open point**: the loading of `mswsock.dll` without a link by the agent with SSH, and the memory difference that goes with it.

**Profile optimised for size (measured on 2026-11-25, PR 6bis).** The binary `ostena` is single: a global `opt-level` also touches the core. Three variants were compared with the current profile (`opt-level = 3`, full LTO, one codegen unit). Refusal criteria set in advance: p99 latency that regresses by more than 10% or exceeds 3 ms, or relay throughput that regresses by more than 10%.

Method: shared development container (4 CPUs, noise of other compilations). `cargo bench -p ostena-ssh --bench relay` gives the round trip of 64 bytes and the session establishment through the agent. The throughput is measured by a local probe added to the same benchmark, not versioned (32 MiB echoed back by the target, 128 KiB in flight, 3 measurements per run). The variants are run alternately, 6 times each; the median and the range are given. Footprint: `cargo xtask footprint --target x86_64-unknown-linux-musl`.

| Measurement (through the agent, `dev` 7b7d7d2) | `opt-level = 3` (current) | `"s"` + hot path at 3 (retained) | Difference |
|---|---|---|---|
| Round trip of 64 bytes, p50 | 70 µs [31–100] | 32 µs [27–98] | within the noise |
| Round trip of 64 bytes, p99 | 168 µs [125–215] | 128 µs [78–215] | −24% (noise) |
| Session establishment, p50 | 3.84 ms [3.48–4.45] | 3.97 ms [3.57–4.07] | +3.6% |
| Session establishment, p99 | 5.19 ms [4.14–8.75] | 5.03 ms [4.16–7.11] | −3% |
| Relay throughput (18 measurements) | 260 MiB/s [148–316] | 249 MiB/s [216–297] | −4% |
| Added latency of the tunnel, p99 (3 runs) | 0.12 ms [0–0.29] | 0.15 ms [0.12–0.20] | within the noise |
| Agent with SSH, without a link | 6.78 MiB | 6.26 MiB | −0.52 MiB |
| Agent with SSH, not connected | 9.29 MiB | 8.55 MiB | −0.74 MiB |
| Agent with SSH, connected | 10.07 MiB | 8.70 to 8.76 MiB | −1.31 to −1.37 MiB |
| Cost of SSH (with − without) | +2.02 / +1.61 / +1.86 MiB | +1.88 / +1.68 / +1.24 to +1.30 MiB | unchanged, under the ceiling |
| musl binary | 13,246,608 bytes | 11,223,184 bytes | −15% |

Variants refused:
- **global `opt-level = "s"`** (measured on `dev` a1b0e62, 3 runs): the agent with SSH falls to 5.50 / 6.40 / 6.67 MiB and the binary to 8.0 MB, but the relay throughput loses 18% (224 against 273 MiB/s), the session establishment takes +49% at p50 (2.75 against 1.85 ms added) and the round trip p99 +28% (204 against 160 µs). The encryption, the key exchanges and the signatures compiled for size cost too much. Refused.
- **`"s"` + extended hot path** (22 more crates at 3: `ssh-key`, `der`, `ostena-scope`, `tracing`, etc.): the session establishment comes back to the current level, but the median round trip p99 exceeds the criterion (190 µs, +13%) and the footprint gain decreases (9.07 MiB connected). Refused.
- **`opt-level = "z"`**: not tried. The global "s" already fails on the throughput; "z" would reduce only the cold code, already in "s" in the variant retained.

**Decision**: the release profile compiles for size (`opt-level = "s"`), except the crates of the data path and of the session establishment, kept at `opt-level = 3` by per-package overrides in `Cargo.toml`: runtime (`tokio`, `mio`, `bytes`, `futures-util`), SSH relay (`russh`, `russh-cryptovec`, `ssh-cipher`, `ssh-encoding`, `ostena-ssh`, `ostena-tunnel`, `ostena-crypto`, and `ostena-recorder`, which encodes the transcript of each output before its relaying, ADR-0016), symmetric encryption, MAC and hashing, key exchange and signatures (NIST curves, X25519, Ed25519, ML-KEM, SHA-3), TLS and QUIC of the tunnel (`aws-lc-rs`, `aws-lc-sys` including the C code, `rustls`, `quinn*`). The profile `bench` inherits it: the benchmarks measure the binary delivered. No criterion is crossed; the agent with SSH gains 0.5 to 1.4 MiB of resident memory at rest and the binary 2 MB. The own cost of SSH (with − without) does not fall: both binaries shrink together. The ceilings of `xtask` stay unchanged. A crate added to the hot path (RDP driver, new encryption) joins this list, with a measurement of the benchmarks.

**Re-examination** of the deviation and of the pins at the first of three events: release of a stable `ssh-key` 0.7, RustSec advisory on russh or its dependencies, **end of milestone M1 at the latest** (end of February 2027).

#### PostgreSQL: the cryptography of `sqlx-postgres` in `ostena-core` (decided on 2026-11-14)

**Finding.** The PostgreSQL driver of sqlx itself implements the SCRAM-SHA-256 and MD5 authentication, with `sha2`, `hmac`, `hkdf`, `md-5` and `rand` (RustCrypto). These dependencies are unconditional, and no pure Rust driver escapes them (`tokio-postgres` does the same).

**Decision: exception accepted, confined and neutralised.**
- **Confinement**: `deny.toml` admits these crates only under `sqlx-postgres` (and `sqlx-core` for the `sha2` of the checksums of the migrations). sqlx is admitted only under `ostena-core`.
- **Neutralisation**: in production, the core joins PostgreSQL only through the Unix socket with `peer` authentication. No password can be configured: if the server asks for SCRAM or MD5, the connection fails. The core also checks `system_user` at start and refuses any other method (`CORE-E003`, ADR-0011). This code is therefore never run in production.
- **No TLS to the database**: that of sqlx adds the public roots to the configured CA (ADR-0011).

**Re-examination**: with the remote database in pinned TLS (after M1), which will bring SCRAM back in production.

#### RDP: the cryptography of IronRDP and of `sspi` in `ostena-rdp`, and the TLS profile of the targets (decided on 2026-11-26)

- **Status**: Accepted (decision of the project lead, 2026-11-26), on the proposal of ADR-0019.
- **Scope**: the RDP driver of the agent (`ostena-rdp`, milestone M2, PR 7 and following), and only it.

**The deviation.** Like russh for SSH, IronRDP and `sspi` bring their own cryptography, and Windows imposes a part of it outside the frozen list:

| Usage | Mechanisms | Implementation |
|---|---|---|
| Kerberos | AES256-CTS-HMAC-SHA1-96 then AES128, PBKDF2-HMAC-SHA1 | `picky-krb` (RustCrypto) |
| NTLM, only when it is admitted (below) | MD4, MD5, HMAC-MD5, RC4 | `sspi` (RustCrypto, own RC4) |
| CredSSP version 6 | SHA-256 (hash of the nonce), GSS encryption of Kerberos or NTLM | `sspi` |
| RDS licences ([MS-RDPELE]) | raw RSA (without padding, not in constant time), RC4, MD5, SHA-1 | `ironrdp-pdu` |
| Present but never called by Ostena | DES and 3DES (Kerberos), RC2, AES-KW, Ed25519, X25519, P-384, P-521, RSA of `picky` | `picky`, `picky-krb` |
| TLS to the target | profile below | `ostena-crypto` (aws-lc-rs) |

**TLS profile to the Windows targets** (`ostena_crypto::tls::target`). The profile of the tunnel (TLS 1.3, `SecP256r1MLKEM768` alone) is inapplicable: Windows does not offer ML-KEM and, for Windows Server 2016 and 2019, not TLS 1.3 for RDP. Frozen profile, not negotiable by a target nor by a grant:

- TLS 1.3 when the target offers it, otherwise **TLS 1.2 with *extended master secret* required**; neither session resumption, nor 0-RTT;
- suites: `TLS13_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`;
- groups: P-256 and P-384 (classical exchange, without ML-KEM: the target can do no better);
- certificate keys and handshake signatures: **RSA of 2,048 to 8,192 bits** (PKCS#1 v1.5 with SHA-256, 384 or 512 in TLS 1.2, PSS) or ECDSA P-256 / SHA-256;
- validation: pinned SHA-256 fingerprint (`pinned`, default) or chain to the authority of the client (`pki`), before any sending of credentials (ADR-0019, section 3).

The feature `tls12` of rustls is enabled **in `ostena-crypto` only**, for this profile and for the TLS 1.2 option of the LDAPS directories (amendment below). All the other configurations (tunnel, API of the core) explicitly set TLS 1.3; a test checks that a client of the tunnel refuses a TLS 1.2 server.

**NTLM rule.** NTLM does not authenticate the target by its name: a relay that obtains a valid response would receive a delegated password. NTLM is therefore admitted **only in Restricted Admin** (no secret transmitted to the target), and only if `rdp.ntlm_fallback = true`, logged at each session (`rdp.ntlm_used`). With the delegation of the password (`rdp.password_delegation = true`), the NTLM fallback is **refused in production** (`CFG-P003`); the agent also refuses it at run time, by checking each outgoing token (ADR-0019).

**Confinement.**
- IronRDP (`ironrdp-*`), `sspi`, `picky*` and the cryptographic crates that they pull are dependencies only of `ostena-rdp`. `deny.toml` wraps them like those of russh: each crate is admitted only under its direct parents in this chain, so that no other crate of Ostena can declare them nor import them.
- **`des`**, forbidden everywhere else, is admitted only under `picky-krb` (Kerberos encryption types that `sspi` never asks for: the list offered is AES256 then AES128, and a KDC that offers nothing else is refused, `RDP-E006`). The new crates `md4`, `rc2`, `rsa`, `aes-kw`, `x25519-dalek`, `crypto-mac` are wrapped in the same way.
- **Extent**: these mechanisms protect only the agent-target segment, inside the validated TLS, and only because Windows imposes them. The secret of the licences protects only a licence.
- **Versions pinned exactly** (`=`), see ADR-0019 section 1; `picky` in a preliminary version, imposed exactly by `ironrdp-connector` and `sspi`.

**CSPN impact.** The evaluator must examine a second deviation, wider than that of SSH, and imposed by the protocol: RSA and RC4 of the licences, Kerberos with SHA-1, and a TLS 1.2 to the targets. The scope of the security target must say so. None of these primitives is reachable outside the RDP driver.

**Exit conditions.** None for Kerberos and the licences, imposed by Windows. For TLS: move to the profile of the tunnel when the targets offer TLS 1.3 and a hybrid group with ML-KEM.

**Re-examination** at each upgrade of IronRDP or of `sspi`, at the release of a stable `picky` 7, and at any RustSec advisory on these crates.

**Amendment of 2026-12-02: `ironrdp-graphics` in the WebAssembly module of the portal.** The tile fallback (ADR-0019 section 5) decodes ClearCodec, Planar and the alpha in the browser with `ironrdp-graphics`, which depends on `ironrdp-pdu`, hence, in the dependency graph, on `hmac`, `md-5`, `sha1`, `pkcs1` and `x509-cert`. The project lead admits it (decision of 2026-12-02) on one condition: **no cryptographic code (MD5, SHA-1, HMAC, RSA and PKCS #1, X.509) appears in the `.wasm` delivered**. The module calls none of these functions; the linker removes them. `cargo xtask portal` checks it at each build, in CI as offline: it fails if the module contains a constant of SHA-1, MD5, SHA-256 or HMAC (immediate `i32.const` or data word) or a PKCS, X9.62 or X.509 extension object identifier. The check is validated by a positive control: a module of 7 KiB that calls `sha1`, `md-5` and a `const-oid` OID gives 9 constants and the OID there. In `deny.toml`, `ostena-web-client` becomes an admitted parent of `ironrdp-graphics`, and of it alone: no other crate of IronRDP is admitted in the module. Outside this module, the deviation stays confined to `ostena-rdp`.

#### Native RDP: direct door, listeners of the agent and `.rdp` files (amendment of 2026-12-07)

- **Status**: Accepted (decision of the project maintainer, 2026-12-07), on the proposal of ADR-0028 ("Accepted deviations").
- **Scope**: the native RDP server and the RD Gateway of the **Windows agent** (`ostena-rdp`, `ostena-tsgu`, `ostena-crypto::tls::native`), and the signature of the `.rdp` files by the core. The Debian agent and the portal do not change.

The administration machines talk with their usual clients (`mstsc`, Windows App, Remmina, `xfreerdp`): it is to them that these three deviations adapt, as the RDP deviation of 2026-11-26 adapts to the Windows targets.

**1. NTLM on the client side, direct door.** The client connects as `account#target`, with as its password the single-use grant copied from the portal. CredSSP plays SPNEGO restricted to NTLM ([MS-NLMP]) against the grant that the core pushed to the agent when it was issued; MD4, HMAC-MD5 and RC4 therefore enter the path **on the client side**, in addition to the agent-target segment.

| Usage | Mechanisms | Implementation |
|---|---|---|
| NTLMv2 on the server side, direct door | MD4 (NT hash of the grant), HMAC-MD5, RC4 (sealing of `pubKeyAuth` and of `TSCredentials`) | `sspi` (`CredSspServer`), in `ostena-rdp::server::nla` |

- **What NTLM proves**: the knowledge of the grant, nothing more. The authorisation then comes from the complete verification of the grant received in `TSCredentials` (ECDSA P-256 / SHA-256 signature, audience, duration, jti, binding to the account and to the portal session), before the authorisation result of `HYBRID_EX`.
- **Why the risk of the NTLM rule does not apply**: the secret proven is a grant of 60 s, for single use, bound to an account and to a session; `pubKeyAuth` binds the TLS public key of the listener (certificate issued by the CA of the core, verified by the user's machine) to the exchange. A relay obtains at best a grant already burnt: the pending grant is removed as soon as `TSCredentials` presents it, whatever the verification says.
- **Confinement**: `ostena-rdp`, linked to the Windows agent only; no password of the bastion is verified by NTLM (the core keeps no NT hash). The pending grants live in the memory of the agent only, bounded in number and in duration.
- **Setting**: the presence of `[agent.rdp_native]` opens the direct door; admitted in production, logged at each start (`CFG-P031`) and at each authentication (`rdp.native_ntlm`). An operations team that refuses the deviation enables only the RD Gateway (PR 9), which avoids it.

**2. TLS profile of the native listeners** (`ostena_crypto::tls::native`), frozen, not negotiable by a client nor by a grant:

- TLS 1.3, `TLS13_AES_256_GCM_SHA384`;
- groups `SecP256r1MLKEM768` and `X25519MLKEM768` when the user's machine offers them, **otherwise P-256 and P-384** (deviation: classical exchange as a fallback); rustls follows the preference order of the client, which places its hybrid group first when it has one;
- **TLS 1.2 only with `tls12_clients = true`** (deviation, `CFG-P030`, admitted in production and logged at each start): *extended master secret* required, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` alone;
- neither session resumption, nor ticket, nor 0-RTT, nor client certificate;
- ECDSA P-256 certificate issued by the CA of the core for the declared names of the agent.

It is the profile of the RDP targets seen from the server side, plus the hybrid groups, minus RSA.

**3. Signature of the `.rdp` files.** ECDSA P-256 / SHA-256 by default, in the frozen list. If the laboratory shows that a supported client refuses an ECDSA signature, the core signs in **RSA-3072, PKCS#1 v1.5 with SHA-256**, private key on the core, by aws-lc-rs (constant time; not the crate `rsa`), under `[core.rdp_files] signature = "rsa"` (`CFG-P033`, admitted in production and logged at each start). An unsigned file remains refused in production (`CFG-P032`). The signature module arrives with the `.rdp` files.

**CSPN impact.** The security target must describe the direct door as a deviation on the client side: NTLM there is only a proof of knowledge of a short token, the authorisation remains that of the grant. The classical fallback and TLS 1.2 expose only the segment from the user's machine to the agent, in the administration zone.

**Exit conditions.** Remove the direct door when the supported clients present the grant through the RD Gateway (PAA cookie) or through Kerberos (ADR to come); remove the classical fallback and TLS 1.2 when the users' machines offer TLS 1.3 with a hybrid group; remove RSA as soon as the clients accept ECDSA.
#### VNC: legacy authentications to the targets (amendment of 2026-12-07, proposed)

- **Status**: Accepted by the project maintainer on 2026-12-07 (recommendation below retained).
- **Scope**: the VNC driver of the agent (`ostena-rfb`, ADR-0029), agent-target segment only.

**The deviation.** Many VNC targets offer only authentications outside the frozen list:

| Usage | Mechanisms | Implementation |
|---|---|---|
| VNC authentication (RFC 6143, § 7.2.2) | DES-ECB over a challenge of 16 bytes, key drawn from the password | `des` (RustCrypto) |
| Apple Remote Desktop (type 30) | anonymous Diffie-Hellman in the group of the target (1,024 to 4,096 bits), MD5 of the shared secret, AES-128-ECB | `crypto-bigint`, `md-5` (RustCrypto), AES by aws-lc-rs |
| VeNCrypt X.509 | TLS 1.3, profile of the RDP targets without TLS 1.2 (AES-256-GCM, P-256 and P-384, RSA 2,048 to 8,192 or ECDSA P-256), pinning or PKI | `ostena-crypto` (aws-lc-rs) |

**Recommendation retained while waiting for the decision.** The two legacy authentications are admitted, confined and logged:

- declared **target by target** in the inventory (option logged at each session, `vnc.legacy_security`), never negotiated by the target nor by a grant;
- **VeNCrypt preferred**: a target declared in VeNCrypt accepts only VeNCrypt X.509, without a fallback; the anonymous TLS subtypes are always refused;
- they protect only the agent-target segment; the link from the user's machine to the bastion stays in TLS 1.3;
- **confinement**: the primitives live only in `ostena_crypto::legacy_vnc`, which exposes only the response to the VNC challenge and the ARD response (no generic DES, MD5, AES-ECB nor modular exponentiation). In `deny.toml`, `des` and `md-5` gain `ostena-crypto` as their only new admitted parent, and `crypto-bigint` is wrapped in the same way;
- **choice of the libraries**: the feature `legacy-des` of aws-lc-rs is not retained (it changes the bindings of the whole build and refuses the weak keys of DES, which short passwords give); aws-lc-rs exposes neither MD5 nor big integers. The three RustCrypto crates were already in the dependency graph.

**Alternatives** left to the maintainer: refuse these types in production (code `CFG-P0xx` to be taken), or limit them to declared administration networks.

**CSPN impact.** A third deviation imposed by the targets, after SSH and RDP. DES and MD5 bring no security against an attacker on the agent-target segment: the security target must say so, and recommend VeNCrypt X.509.

#### LDAPS directories: TLS profile of the identity sources (amendment of 2026-11-26)

- **Status**: Accepted, decision of the project lead on 2026-11-26, on the proposal of ADR-0021.
- **Scope**: the connections of the core to the LDAPS directories of `[core.identity]` (`ostena_crypto::tls::directory`), and only them.

**The deviation.** The profile of the tunnel (`SecP256r1MLKEM768` alone) is inapplicable: the directories of the client (Active Directory, OpenLDAP, FreeIPA) do not offer ML-KEM, and their certificates are issued by the PKI of the client, most often in RSA. Frozen profile, not negotiable by the directory:

- **TLS 1.3 only**, `TLS13_AES_256_GCM_SHA384` only, neither session resumption nor 0-RTT;
- groups: `SecP256r1MLKEM768` offered first, **then P-256 and P-384** (classical exchange);
- certificate and signatures: **RSA of 2,048 to 8,192 bits** (PKCS#1 v1.5, PSS) or ECDSA P-256 / SHA-256, the same list as for the RDP targets;
- validation: chain to the authorities file of the source alone, server name required, no system authority.

**TLS 1.2 as an option, per source.** Active Directory on Windows Server 2016 and 2019 offers only TLS 1.2 for LDAPS. By default, such a directory is refused (`IDN-E002`). A source can admit it with `tls_min_version = "1.2"` (disabled by default):

- the client then offers TLS 1.3 then TLS 1.2; a directory that speaks TLS 1.3 always obtains it;
- in TLS 1.2, only `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, *extended master secret* required, same groups and same signatures: these are the suites of the TLS 1.2 profile of the RDP targets; neither AES-128, nor ChaCha20, nor RSA exchange, nor CBC;
- the option is **admitted in production** (accepted deviation), but logged: `CFG-P021` at start (`config.waiver`, also written in the audit), and a warning `identity.tls12` at each connection that negotiates TLS 1.2.

The feature `tls12` of rustls, already enabled for the RDP targets, therefore also serves this profile, and it alone apart from the RDP driver.

**Extent of the risk.** The channel carries the password of the service account and those of the users at sign-in (simple bind). A classical exchange recorded today could be decrypted by a future quantum computer: these passwords would then be exposed, if they have not changed in the meantime.

**Exit conditions.** Move to the profile of the tunnel when the directories offer a hybrid group with ML-KEM; the client already offers it first. Remove the TLS 1.2 option when the domain controllers earlier than Windows Server 2022 have disappeared from the estates followed.

#### Alerts outside the portal: classical TLS, destination by destination (amendment of 2026-12-30, accepted)

- **Status**: deviation **accepted**, decision of the project lead of 2026-12-31 ([ADR-0066](0066-alertes-hors-du-portail.md), section 6). Off by default.
- **Scope**: the connections of the core to the alert destinations (`ostena_crypto::tls::alerts`), and only them.

**The deviation.** By default, a destination follows the profile of the tunnel. Microsoft 365, Teams and most mail services offer neither `SecP256r1MLKEM768` nor an ECDSA P-256 certificate. The option `classic_tls`, chosen for one destination, admits the profile of the directories without TLS 1.2: TLS 1.3 only, `TLS13_AES_256_GCM_SHA384`, groups P-256 and P-384 after the hybrid one, RSA signatures of 2048 to 8192 bits. It adds ECDSA P-384 with SHA-384, that of the public intermediate authorities.

**Safeguards.** Chain, name and dates always verified; a message carries no secret, and no name by default; advice `ADV-E006` said beforehand and kept in the audit.

**Conditions for leaving it.** Withdrawal when the mail services offer a hybrid group with ML-KEM; the client already offers it first.

#### Kerberos of the portal: RFC 8009, and AES-SHA1 types of Active Directory (2026-11-30)

- **Status**: deviation **accepted** for the AES-SHA1 types, decision of the project lead of 2026-11-30 (13:29 UTC): admit `aes256-cts-hmac-sha1-96` and `aes128-cts-hmac-sha1-96`, refuse RC4.

**Context.** The core accepts the Kerberos tickets of the browsers (SPNEGO, ADR-0021). It decrypts the ticket with the long-term key of the service principal (keytab), then the authenticator with the session key, and encrypts the response `AP-REP`. The Windows domain controllers do not issue RFC 8009 types: without the SHA-1 types, the single sign-on of the portal is impossible with Active Directory, the most common case at the clients targeted.

**Decision.** Three encryption types, in the module `ostena-crypto::kerberos`, preferred in this order, the same as that of the RDP agent (ADR-0019 and "RDP deviation" above) preceded by RFC 8009:

1. `aes256-cts-hmac-sha384-192` (RFC 8009, number 20), without a deviation:
   - AES-256 in CBC with ciphertext stealing (CS3, that of RFC 3962), built on the CBC and ECB modes without padding of aws-lc-rs, which does not offer this mode;
   - integrity by HMAC-SHA-384 truncated to 192 bits over the null IV and the ciphertext (encrypt then authenticate), verified in constant time before any decryption;
   - keys derived by the KDF in counter mode of SP 800-108 on HMAC-SHA-384;
   - vectors of annex A of RFC 8009 replayed in tests, and interoperability checked against MIT Kerberos 1.20 (ticket accepted, `AP-REP` accepted by the GSS-API library of the client, altered `AP-REP` refused).
2. `aes256-cts-hmac-sha1-96` then `aes128-cts-hmac-sha1-96` (RFC 3962, numbers 18 and 17), **as a deviation**:
   - same AES-CTS encryption (AES-128 for type 17);
   - integrity by HMAC-SHA-1 truncated to 96 bits over the plaintext (decrypt then verify, in constant time);
   - keys derived by the function `DK` of RFC 3961 (n-fold of the constant, then successive AES encryptions under the base key);
   - vectors replayed in tests: n-fold (RFC 3961, annex A.1), derivation (RFC 3962, annex B: keys drawn from the PBKDF2 outputs by `DK(·, "kerberos")`), ciphertext stealing (RFC 3962, annex B); interoperability checked against MIT Kerberos 1.20.1 (tickets of types 18 and 17, session key 18, `AP-REP` accepted by the GSS-API client).

**Types refused.** RC4 (23, 24), DES and 3DES (1, 3, 16) are never admitted: `KerberosKey::new` refuses them, a ticket or a session key of these types is refused (`KRB-E004`), their keytab keys are ignored. No option opens them.

**The deviation.** HMAC-SHA-1 is not a compliant integrity function ([PG-083] § 2.1.4, [PA-079] R3); the derivation of RFC 3961 is not a KDF of the frozen list.

**Why it is acceptable.**

- As for the TOTP, the security of HMAC-SHA-1 relies on the compression function as a pseudo-random function, not on collision resistance; no practical attack against HMAC-SHA-1 is known. The encryption remains AES-256 (or AES-128) with a key of 256 (128) bits.
- The ticket opens only a first factor: the second factor remains required (ADR-0021).
- It is the profile that the RDP agent already plays to the same domain controllers (RDP deviation of 2026-11-26); here without `sspi` nor `picky-krb`: the cryptography stays in `ostena-crypto`, on aws-lc-rs.

**Confinement and traceability.**

- HMAC-SHA-1 is reached through the constant `HMAC_SHA1_FOR_LEGACY_USE_ONLY` of aws-lc-rs in the module `kerberos` alone, for the types 17 and 18 alone, as in the module `totp`; no generic SHA-1 is exposed.
- Per realm, `require_sha2 = true` (`[[core.identity.kerberos]]`) refuses the SHA-1 types: RFC 8009 alone for the ticket and the session key. Without this option, the core writes `CFG-P027` (`config.waiver`, log and audit) at each start, without refusing it in production.
- Each sign-in by ticket carries its type in the audit: field `enctype` of `login.succeeded` (`ticket/session` when the session key is of another type).

**CSPN impact.** The evaluator examines a third use of SHA-1 in `ostena-crypto`, bounded to the integrity of the Kerberos messages; the scope of the target must say whether the realms evaluated require SHA-2 (`require_sha2`).

**Exit conditions.** Enable `require_sha2` when the domain controllers issue RFC 8009 types; remove the SHA-1 types when no estate followed depends on them any more.

#### Assertions of the identity providers and of the authenticators (accepted amendment of 2026-11-30)

- **Status**: Accepted (decision of the project lead, 2026-11-30, on the proposal of ADR-0021, PR 15): the RSA deviation is accepted as described below, RS256 and PS256 for OIDC, RS256 for SAML and RS256 for WebAuthn; ES256 remains preferred and the only one admitted by default; EdDSA is refused. It extends the deviation of the LDAPS directories (RSA admitted on the directory side) to the signatures that the core **verifies** without ever producing them.
- **Scope**: `ostena_crypto::assertion`, and only the verification of the OIDC tokens (identity token, logout token), of the signed SAML 2.0 messages and of the WebAuthn assertions. The connections of the core to the endpoints of a provider (token, JWKS) take up the TLS profile of the directories (`ostena_crypto::tls::directory`): TLS 1.3, classical exchange admitted, RSA certificates, authorities of the source alone; TLS 1.2 as an option per provider, on the same conditions as for a directory (`CFG-P021`).

**The deviation.** The identity providers of the client most often sign in RSA (Entra ID issues its tokens only in RS256; AD FS and most of the SAML IdPs sign in RSA-SHA256), and FIDO2 authenticators (Windows Hello on TPM) offer only RS256. Neither the IdP nor the authenticator is ours; refusing RSA would make the SSO unusable at these clients. Frozen profile:

| Algorithm | Usage | Admission |
|---|---|---|
| **ES256** (ECDSA P-256 / SHA-256) | JWS (`r ‖ s`), XML signature 1.1 (`ecdsa-sha256`), WebAuthn (DER) | by default, the only one admitted without an option |
| **RS256** (RSASSA-PKCS1-v1_5 / SHA-256) | JWS, XML signature (`rsa-sha256`), WebAuthn (COSE −257) | per provider (`algorithms = ["ES256", "RS256"]`) or by the WebAuthn option `core.web.webauthn_rs256`; modulus of 2,048 to 8,192 bits, odd exponent from 3 to 2³³ |
| **PS256** (RSASSA-PSS / SHA-256, MGF1 SHA-256, salt of 32 bytes) | JWS | like RS256 |

- **Never**: SHA-1 (neither `rsa-sha1`, nor a `sha1` digest in an XML signature), RSA of less than 2,048 bits, `none`, HMAC (`HS256`: a secret shared with the IdP does not serve to sign), P-384, P-521.
- **The algorithm comes from the configuration** of the provider, never from the token alone: an `RS256` header on a provider that admits only ES256 is refused before any verification, and a key is tried only for an algorithm of its family (no RSA/ECDSA confusion).
- **Logging**: `CFG-P025` at each start for each provider that admits RSA and for `core.web.webauthn_rs256` (`config.waiver`, also written in the audit); the field `signature_algorithm` of the sign-in event says which algorithm signed each token, that of `webauthn.credential_registered` the algorithm of each authenticator.
- **Malleability**: unlike the grants (ADR-0004), an ECDSA signature with a high `s` is accepted, for the IdPs do not normalise `s`; no decision relies on the uniqueness of a signature (the assertions carry their identifiers, checked against replay).
- **Admitted in production**: it is a deviation imposed by the existing environment, like TLS 1.2 to the directories; the option lowers only the verification of the assertions of the provider that admits it.

**EdDSA refused.** Recent FIDO2 authenticators offer Ed25519 (COSE −8). Ed25519 was removed from `ostena-crypto` (absent from [PG-083] and from [PA-079], see the table above): admitting it would open a new category of deviation, which the project lead refused on 2026-11-30. The core asks for ES256 then, if the option admits it, RS256 at the registration of an authenticator; an authenticator that offers only Ed25519 is refused (`WAN-E003`). The security keys of the market all offer ES256.

**Extent of the risk.** RSA-2048 has no post-quantum security, no more than ECDSA P-256: an attacker with a quantum computer could forge an assertion of the IdP and open a session in the name of a user. The second factor of the core (TOTP or WebAuthn, required unless the source attests a strong authentication) and the short lifetime of the tokens (ten minutes at most) bound this risk today.

**Exit conditions.** Remove RS256 and PS256 from a provider as soon as it signs in ES256 (Keycloak, Okta and AD FS 2019+ already allow it); review the whole when the IdPs offer ML-DSA as a hybrid.

#### RSA signatures produced by Ostena: Entra ID and federation (accepted amendment of 2026-12-25)

- **Status**: Accepted, decisions of the project lead of 2026-12-25. Until now Ostena verified RSA signatures without ever producing any, except that of the `.rdp` files as a fallback.

| Usage | Mechanism | Bounds |
|---|---|---|
| Opening a Windows machine joined to Entra ID ([MS-RDPBCGR], section 5.4.5.4) | RSA-2048, PKCS#1 v1.5, SHA-256 (`RS256`) | imposed by Microsoft. A key created by the agent at each connection, never written, erased afterwards; it proves the possession of a short token and protects nothing else. Disabled by default, enabled target by target; the agent must then join Microsoft online |
| Assertion of Ostena to an application (OIDC, SAML) | RSA-3072, PKCS#1 v1.5, SHA-256 | ECDSA P-256 by default. RSA admitted application by application, key created only at the first use, logged at each start and written in the audit. Never SHA-1 |
| Servers of the applications that come to fetch a token | separate listener, TLS 1.3 only: `SecP256r1MLKEM768` first, P-256 and P-384 as a fallback | disabled by default; serves only the discovery, the keys, the tokens and `/userinfo`. The listener of the portal does not change |

**Why it is acceptable.** RS256 is the default algorithm of OpenID Connect and the only one that many applications know; Entra ID admits no other. An assertion lives from two to five minutes, a token of Entra ID hardly more: forging them later is useless. On the other hand, a classical exchange recorded today could be decrypted one day: it would contain expired tokens and the identity of the people signed in.

**Exit conditions.** Remove RSA from an application as soon as it verifies `ES256`; remove the classical fallback when the server libraries offer a hybrid group.

#### RADIUS second factor: RADIUS/1.1 over `RadSec` (2026-11-30, without a deviation)

**Context.** The core entrusts the second factor of the users of some directories to RADIUS servers (ADR-0021). Classical RADIUS (RFC 2865) relies on MD5: response authenticator, obfuscation of `User-Password`, `Message-Authenticator` in HMAC-MD5; the BlastRADIUS attack (2024) forges the MD5 authenticator of the responses.

**Decision.** RADIUS/1.1 (RFC 9765) over TLS (`RadSec`, RFC 6614), and it alone: the TLS configuration is `ostena-crypto::tls::radius`, the **frozen profile of the tunnel** (TLS 1.3, `TLS_AES_256_GCM_SHA384`, `SecP256r1MLKEM768`, ECDSA P-256 / SHA-256, without resumption nor 0-RTT), mutual TLS mandatory, trust limited to the bundle of the source, ALPN `radius/1.1` alone. RADIUS/1.1 removes any use of MD5: no shared secret, no attribute obfuscated nor signed. **It is not a deviation.**

**Option not implemented: classical RADIUS or `RadSec` without RADIUS/1.1.** Many servers in place speak only RADIUS over UDP (MD5) or `RadSec` with MD5 in the tunnel. Admitting them would bring MD5 into `ostena-crypto`: a new deviation, to be decided by the project lead. The option would be: per source, `transport = "udp"` refused in production (like the deviations `CFG-P…`), `Message-Authenticator` required in each response (against BlastRADIUS), shared secret of at least 32 bytes as a *credential*. Likewise, a server without a hybrid group (`SecP256r1MLKEM768`) or with an RSA certificate is not reachable: applying to it the profile of the directories (ADR-0021, accepted for the LDAPS sources alone) would extend an existing deviation to a new use, also to be decided.

#### Open question: post-quantum hybrid SSH key exchange

russh 0.65.1 offers only an X25519 + ML-KEM-768 hybrid (`mlkem768x25519-sha256`), outside the list. A P-256 + ML-KEM-768 variant is described by a draft of the IETF (`mlkem768nistp256-sha256`). Its support by russh and by OpenSSH remains to be checked. In the meantime, the SSH exchange stays classical (ECDH P-256), like the authentication of the tunnel (see the accepted risk above).

### Licence of the embedded fonts (amendment of 2026-11-26)

Inter and JetBrains Mono, chosen by the graphic charter of the portal (ADR-0020), are under SIL OFL-1.1, absent from the list of licences of CLAUDE.md, which targets the code dependencies. **OFL-1.1 is admitted for the fonts embedded in the portal alone.** Their licence is delivered in the package and declared in the SBOM. No crate nor any npm package under OFL-1.1 is admitted by this exception.

On 2026-12-28, the maintainer extends this admission to the same fonts on the public site ([ADR-0065](0065-site-vitrine-et-documentation.md), section 5).

## Consequences

- **`ostena-crypto`** no longer exposes Ed25519. The algorithms are neither negotiable nor configurable: `grant.signature_algorithm` accepts only `ecdsa-p256-sha256` in production (`CFG-P004`).
- **Assertions of the identity providers**: `ostena-crypto::assertion` verifies ES256, and RS256 or PS256 for the providers and authenticators that admit them alone (accepted amendment of 2026-11-30); nothing signs there.
- **Local identities**: `ostena-crypto` exposes PBKDF2-HMAC-SHA256 for the passwords, the TOTP (HMAC-SHA-1 by default, deviation above) and AES-256-GCM for the secrets at rest.
- **Portal and native listeners**: `X25519MLKEM768` is admitted only on the listener `core.web` and on the native listeners of the Windows agent (amendment of 2026-12-07), and SHA-1 exists in `ostena-crypto` only for the TOTP and `Sec-WebSocket-Accept`.
- **Interoperability**: both ends of the tunnel are ours. Accepting only one group and one suite costs nothing in interoperability, and removes any downgrade.
- **Watch on the guides**: any new version of [PG-083] or of [PA-079] requires this table to be reviewed. The identifiers of rules cited make it possible to check quickly what has changed.
