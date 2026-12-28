<!-- source: ae9f675b74d5 -->
# ADR-0019: RDP driver and passthrough to the browser

- **Status**: Accepted. The cryptographic deviation specific to RDP and the TLS profile of the Windows targets are decided (amendment of ADR-0009 of 2026-11-26, PR 7). The footprint deviation is settled: RDP is linked only to the Windows agent (decision of 2026-11-30, section 12), and the storage of the secrets of the resource accounts on the agent is decided (decision of 2026-11-30): see "Points to settle". Implementation: sections 9 (PR 7), 10 (PR 13a and 13b), 11 (PR 17a, clipboard) and 12 (PR 13c, connection).
- **Date**: 2026-11-26
- **Revised**: 2026-11-30 — decisions on the footprint (RDP in the Windows agent only) and the secrets of the accounts; connection to the agent (section 12); recording of the portal sessions in the agent (PR 13d, ADR-0023 section 9)
- **Revised**: 2026-12-22 — keyboard layout of the user's machine announced to the target (section 14)
- **Revised**: 2026-12-23 — redirection followed to a declared member of an RDS farm (section 15, ADR-0042)

## Context

Milestone M2 opens RDP access through the browser: from the portal, the administrator opens a session on a Windows Server 2016 or more recent, member of a domain or not. The gateway agent (Windows Server 2016+ and Debian 12+) opens the RDP session to the target and plays the authentication there. The browser receives the image through `ostena-frame` (ADR-0006), across the core and the tunnel (ADR-0008, ADR-0020).

Requirements:

- **first image in less than 5 s** (p95), from the click in the portal to the first image painted;
- **added latency of at most 10 ms** (p99) in the browser, excluding propagation on the network;
- **MKV recording of the H.264 stream as is**, without transcoding, sealed by the audit chain;
- **the grant carries the authorisation, never the secret** (ADR-0004);
- refusal in production of what weakens security (ADR-0003): certificate of the target neither pinned nor validated by a PKI (`CFG-P002`), NTLM fallback while a password is delegated (`CFG-P003`);
- protocol crates without a database nor an API, *fuzzable* on their own; `#![forbid(unsafe_code)]`; frugal agent;
- neither an external RDP client nor an external RDP gateway (excluded by CLAUDE.md): only Rust libraries linked in the binary.

The references are the public specifications: [MS-RDPBCGR] (connection sequence, basic PDUs), [MS-CSSP] (CredSSP), [MS-RDPEGFX] (graphics pipeline), [MS-RDPELE] (licences), [MS-RDPEFS] (file redirection), [MS-RDPECLIP] (clipboard), [MS-RDPEDISP] (size of the display).

## Decision

### 1. Libraries: IronRDP and sspi-rs, pinned exactly

`ostena-rdp` relies on **IronRDP** (codecs of the PDUs, state machine of the connection sequence, static and dynamic channels) and **sspi-rs** (CredSSP, SPNEGO, Kerberos, NTLM). Both are in pure Rust, under `MIT OR Apache-2.0`. The alternative, an RDP stack entirely written by us, represents several tens of thousands of lines (`ironrdp-pdu` alone counts 34,000): out of reach of the milestone, and less proven.

**Pinned versions** (`=`), all of the generation published on 2026-10-27:

| Crate | Version | Role | Where |
|---|---|---|---|
| `ironrdp-pdu` | `=0.11.0` (`std`) | X.224, MCS/GCC, licence, capability, fast-path, auto-detection codecs | agent |
| `ironrdp-core` | `=0.3.1` | bounded reading and writing | agent |
| `ironrdp-connector` | `=0.12.0` | connection sequence on the client side | agent |
| `ironrdp-svc`, `ironrdp-dvc` | `=0.10.0` | static channels, DRDYNVC | agent |
| `ironrdp-egfx` | `=0.5.0`, without a feature | PDUs of the graphics pipeline (module `pdu` only) | agent, browser |
| `ironrdp-graphics` | `=0.11.0` | ZGFX on the agent side; Planar, ClearCodec, RemoteFX on the browser side | agent, browser |
| `ironrdp-displaycontrol` | `=0.10.0` | change of size ([MS-RDPEDISP]) | agent |
| `ironrdp-cliprdr`, `ironrdp-rdpdr` | `=0.9.0` | clipboard, drive redirection (PR 17) | agent |
| `sspi` | `=0.23.0`, `default-features = false` | CredSSP, SPNEGO, Kerberos, NTLM | agent |
| `picky` | `=7.0.0-rc.26` (transitive) | X.509, keys; preliminary version imposed exactly by `ironrdp-connector` and `sspi` | agent |
| `ironrdp-acceptor` | `=0.12.0` | sequence on the server side, **tests only** | dev |

- `sspi` 0.23.1 is **incompatible** with `ironrdp-connector` 0.12.0: one requires `picky =7.0.0-rc.27`, the other `=7.0.0-rc.26` (measured). We stay with 0.23.0.
- `ironrdp-server` is **not** retained for the tests: its last version (0.13.0) depends on the previous generation (`ironrdp-pdu` 0.9) and would double the whole tree. The test server is built on `ironrdp-acceptor` of the same generation (section 7).
- Not retained: `ironrdp-session` (its `ActiveStage` decodes the image in a buffer of 8 MiB per session in 1080p, which the passthrough avoids), `ironrdp-async`, `ironrdp-tokio`, `ironrdp-tls` (TLS goes through `ostena-crypto`), and the feature `openh264` of `ironrdp-egfx` (decoding in the agent).
- IronRDP publishes often, breaking the API (two major versions in one week in October 2026). A version upgrade is a separate PR, with the fuzz targets and the end-to-end tests replayed.

**Dependency tree** (measured on 2026-11-26 on a trial project outside the workspace, target `x86_64-unknown-linux-musl`, normal tree, with the pin `idna_adapter = "=1.0.0"` of the workspace):

- **199 crates**, of which about **65 absent** from the current `Cargo.lock`; the others are already there (RustCrypto of the same generation as russh: `p256` 0.14, `sha2` 0.11, `hmac` 0.13, `aes` 0.9, `digest` 0.11…). Windows adds the crates `windows*` 0.62 pulled by `sspi` (registry, DNS, certificate store).
- **Licences**: all in the list of `deny.toml` (MIT, Apache-2.0, BSD-3-Clause for `subtle` and the `*-dalek`, ISC for `libloading` and `untrusted`, Zlib). Only `unicode-ident` carries Unicode-3.0, already admitted. **Without the pin of `idna_adapter`, `url` (pulled by `sspi` and `ironrdp-connector`) would bring 18 crates `icu_*` under Unicode-3.0**: the existing pin keeps them out.
- **New duplicates** to declare in `deny.toml` (`skip`, with a reason): `hmac` 0.12, `md-5` 0.10, `pkcs1` 0.7 with `der` 0.7, `spki` 0.7, `const-oid` 0.9, `pkcs8` 0.10 (all through `ironrdp-pdu`); `getrandom` 0.3 (`sspi`, `ironrdp-rdpdr`); `rand` 0.9, `rand_core` 0.9, `rand_chacha` 0.9 (`ironrdp-connector`); `crypto-mac` 0.11 (`sspi`); `synstructure` 0.13 (compilation only).
- **`cargo deny`** with the current `deny.toml`, on the trial project: `check licenses` passes; `check bans` reports these duplicates and the cryptographic crates forbidden outside their current wrappers (`aes`, `aes-gcm`, `cbc`, `ctr`, `des`, `hmac`, `md-5`, `p256`, `p384`, `p521`, `pbkdf2`, `rand`, `sha1`, `sha2`, `sha3`, `ed25519-dalek`, `curve25519-dalek`), which is what the deviation at the end of this ADR expects. New crates are to be forbidden outside the chain of `ostena-rdp`: `md4`, `rc2`, `rsa`, `aes-kw`, `x25519-dalek`, `crypto-mac`, `picky*`, `sspi`, `ironrdp-*`.
- **Native code**: `libz-sys` (zlib in C, compiled by `cc`), through `winscard`, and `libloading` (loader of PKCS#11 libraries), through `cryptoki`. Both come from the feature `scard` of `sspi`, **imposed** by `ironrdp-connector` for the emulated smart card. The trial binary imports `dlopen`. Ostena never uses the smart card; an upstream fix making `scard` optional is proposed (section "Upstream fixes"). Until then, these paths are linked but unreachable: `ostena-rdp` never builds a smart card identity, and a test checks it.

**`unsafe` code** (noted in the published sources): none in the IronRDP crates retained; 32 lines in `sspi` (Windows DNS, extraction of Windows certificates for PKU2U, smart card, UTF-16 strings), 4 in `picky`, 2 in `picky-asn1`, 119 in `cryptoki` (PKCS#11 FFI). `ostena-rdp` stays in `#![forbid(unsafe_code)]`. None of the `unsafe` paths of `sspi` is taken by Ostena: the DNS discovery of the KDC is cut (the KDC is always configured), PKU2U and the smart card are never requested.

**Footprint** (measured on the same trial project, x86_64 glibc, release profile of Ostena: `opt-level = "s"`, full LTO, one codegen unit, symbols removed): a client that links the connection sequence, CredSSP Kerberos and NTLM, DRDYNVC, the EGFX PDUs, the clipboard, RDPDR and the display size weighs **3.14 MB**, against **0.30 MB** for the same input/output skeleton without RDP: **+2.84 MB** of binary, of which +2.57 MB of code (`.text`) and +0.27 MB of data. In the `ostena` binary, a part is already present (RustCrypto, `tracing`, `serde`, `time`, `url`): the expected difference is **+2 to +2.8 MB**, to be measured again in PR 7 with the method of ADR-0009. As for SSH, these are above all pages of code, loaded on demand: the resident memory of an idle agent should move little, but the difference will probably exceed the threshold of 1 MiB of the definition of "done", and will ask for the same explicit decision as for SSH. The crates of the data path (`ostena-rdp`, `ironrdp-pdu`, `ironrdp-core`, `ironrdp-dvc`, `ironrdp-egfx`, `ironrdp-graphics`) join the list `opt-level = 3` of the release profile (ADR-0009). Compilation of these dependencies: 2 min 39 s with two jobs.

**Memory per session** (estimate, passthrough): ZGFX history 2.5 MiB (size set by [MS-RDPEGFX]), TLS and read buffers about 100 KiB, DRDYNVC and `ostena-frame` reassembly bounded to 4 MiB at worst, allocated on demand. **No image buffer in the agent**: 8 MiB saved per 1080p session compared with a decoding in the agent.

**What Ostena writes itself**:

- the **TLS to the target** and the validation of its certificate, in `ostena-crypto` (section 3);
- the **driving of CredSSP** on `sspi::credssp::CredSspClient` (and not `ironrdp_connector::credssp::CredsspSequence`, which lets SPNEGO fall back to NTLM and cannot ask for Restricted Admin), with the **KDC transport** (TCP, scope control);
- a **sequence guard** that checks, and rewrites if needed, the two outgoing PDUs that the connector does not let one configure: the X.224 request (Restricted Admin flag) and the GCC block `TS_UD_CS_CORE` (`earlyCapabilityFlags`);
- the **loop of the active session** (fast-path and slow-path demultiplexing, continuous auto-detection, heartbeats, error information, deactivation-reactivation), without decoding images;
- the **EGFX client in passthrough**, on the module `pdu` of `ironrdp-egfx` (and not `GraphicsPipelineClient`, which decodes);
- the **target profile**, kept by the core; the **licence cache**, kept by the agent (amendment of 2026-12-24, [ADR-0042](0042-fermes-rds.md), section 8);
- in the browser, the WebCodecs decoding and the rendering (PR 13).

**Upstream fixes** to propose, without blocking the milestone: make `scard` optional in `ironrdp-connector`; expose the flags of the X.224 request and the `earlyCapabilityFlags` in `Config`; replace two `unwrap()` on data received from the KDC in `sspi` (`kerberos/client/extractors.rs`: empty `etype` list, panic on a forged response; see section 7). If they are accepted, the sequence guard is reduced to a check.

**Exit condition.** If the feature `scard` does not become optional, or if the API of the connector prevents the sequence guard, `ostena-rdp` replaces `ironrdp-connector` with its own sequence on `ironrdp-pdu` (about 2,000 lines estimated), keeping the same tests.

### 2. Authentication: CredSSP with Kerberos played by the agent

**No connection without NLA.** The agent offers only `PROTOCOL_HYBRID` and `PROTOCOL_HYBRID_EX` ([MS-RDPBCGR] 2.2.1.1.1): never the standard RDP security, never TLS alone (graphical sign-in screen before any authentication). A target that does not offer NLA is refused (`RDP-E003`).

**The account of the resource, never the secret in the grant.** The grant names the account (format v2, ADR-0004), as for SSH. The core sends in `session_params` the account, the name of the target for the SPN, the pinned fingerprint or the PKI reference, and the target profile (section 4). The secret of the account is held by the agent, never by the core nor the browser:

- **milestone M2, before the vault**: one file per account, referenced by `[agent.rdp] accounts_dir`, permissions of the service alone (same check as `CFG-P008`), loaded in a `Secret<…>` at use and erased after the authentication. No typing of the password in the portal;
- **then**: the vault releases the secret to the agent for a session (ADR-0009, vault section).

**Kerberos is the rule.** The agent obtains a TGT for the account, then a service ticket for `TERMSRV/<DNS name of the target>`, and plays them in SPNEGO with `package_list = "kerberos,!ntlm"`: `sspi` then does not offer NTLM.

- **KDC configured, never discovered**: `[agent.rdp.kerberos]` associates each realm with its KDCs (`name:88`). The DNS discovery of `sspi` is never called (`kdc_url` always supplied). The addresses of the KDCs go through the scope control (ADR-0005), like those of the targets.
- **Transport**: `sspi` hands back control at each network request (generator `NetworkRequest`); `ostena-rdp` carries it in **TCP** to the pinned address, with a delay of 5 s and a response bounded to 64 KiB. UDP and the HTTP KDC proxy are refused at milestone M2.
- **Kerberos encryption**: AES256-CTS-HMAC-SHA1-96, then AES128; `sspi` asks for neither RC4-HMAC nor DES. A KDC that offers only another type is refused (`RDP-E006`).
- **TGT cache** in the memory of the agent, per account, up to 10 h or the end of life of the ticket: it avoids two round trips to the KDC per session (section 4). It is emptied at the stop, at the rotation of the secret and at any authentication failure.
- **SPN**: `TERMSRV/` followed by the DNS name of the target as written in the inventory, distinct from the connection address (pinned). A target declared by its IP address alone has no Kerberos.
- **CredSSP version 6 required** ([MS-CSSP], nonce of the client, fix of CVE-2018-0886). A target that announces less is refused (`RDP-E007`).

**Delegation of the password or Restricted Admin.** Two modes, chosen per target in the inventory; the settings `[rdp]` of the agent (ADR-0003) bound what is admitted:

| Mode | What arrives on the target | Settings ([rdp]) | NTLM fallback |
|---|---|---|---|
| Delegation | CredSSP `WithCredentials`: `TSPasswordCreds` encrypted for the target, which opens a session with its own network credentials | `password_delegation = true` | **refused in production** (`CFG-P003`, REG-SEC-02) |
| Restricted Admin | X.224 request with `RESTRICTED_ADMIN_MODE_REQUIRED` ([MS-RDPBCGR] 2.2.1.1.1), CredSSP `CredentialLess`: no secret transmitted, the session has no network credentials | `password_delegation = false` | admitted if `ntlm_fallback = true`, logged |

- **Restricted Admin is the recommended mode** when it is possible: the account must be an administrator of the target, and the target must allow it (`DisableRestrictedAdmin = 0`). The agent checks that the X.224 response announces `RESTRICTED_ADMIN_MODE_SUPPORTED`; otherwise it cuts before CredSSP (`RDP-E008`), **without falling back to delegation**.
- **Why NTLM is refused with delegation**: NTLM does not authenticate the target by its name. A relay that obtains a valid NTLM response would receive the delegated password. In Restricted Admin, no password leaves: a local account on a target outside a domain (case of the CI, section 7) remains possible in production.
- **NTLM fallback, when it is admitted**: SPNEGO with `package_list = "kerberos,ntlm"`, event `rdp.ntlm_used` (log and audit) at each session.
- **Remote Credential Guard** (`REDIRECTED_AUTHENTICATION_MODE_REQUIRED`) is not offered: it supposes that the target sends its Kerberos requests back to the client machine, which the agent cannot serve.

### 3. Validation of the target before any secret

The TLS to the target is built by **`ostena-crypto::tls`** (rustls with aws-lc-rs), never by IronRDP. The certificate is validated **before** CredSSP, hence before any sending of credentials. Three values, already provided for by the configuration (`[rdp] certificate_validation`, ADR-0003):

- **`pinned`** (default): the inventory carries the **SHA-256 fingerprint of the DER certificate** of the target, transmitted in `session_params`. A different certificate is refused (`RDP-E001`), with the fingerprint presented in the event `rdp.certificate_mismatch` to allow pinning again after verification (`ostena target rdp-pin`, PR 7). The signature of the handshake is still verified by rustls: the pinning replaces the chain, not the proof of possession of the key.
- **`pki`**: chain to `pki_ca_bundle` (the authority of the client, never the public roots nor those of the system, already refused by `deny.toml`), DNS name of the target in the SAN, usage `serverAuth` or the usage "Remote Desktop Authentication" (OID 1.3.6.1.4.1.311.54.1.2), dates. No revocation check at milestone M2 (known limit).
- **`none`**: refused in production (`CFG-P002`, REG-SEC-01), accepted in `development` mode with the event `rdp.certificate_unchecked`.

No trust on first contact in production. The self-signed certificates that Windows renews by itself change key: in production, the PKI is preferable to pinning beyond a few targets.

**Defence in depth**: with Kerberos, CredSSP binds the TLS public key of the target to the session (`pubKeyAuth`, [MS-CSSP]) and only the real target decrypts the service ticket. An intermediary that would pass the TLS validation would therefore still fail at CredSSP. This is no reason to lighten the TLS validation, which also protects the NTLM mode and everything that precedes CredSSP.

**Public key for CredSSP**: `sspi` expects the `subjectPublicKey` of the certificate. It is extracted from the certificate validated by `ostena-crypto`, which returns it with the result of the verification: `ostena-rdp` does not read the certificate again.

### 4. Connection sequence

The sequence follows [MS-RDPBCGR] 1.3.1.1 with `ironrdp-connector`, framed by the sequence guard:

1. **TCP** to the address pinned by the scope control (ADR-0005).
2. **X.224**: request with `PROTOCOL_HYBRID_EX | PROTOCOL_HYBRID` and, in Restricted Admin, the flag; empty `mstshash` cookie (the name of the account does not pass in clear).
3. **TLS** (section 3), then **CredSSP** (section 2); *Early User Authorization Result* message read in `HYBRID_EX`: a refusal cuts before the session (`RDP-E009`).
4. **MCS Connect Initial with GCC**, joining of the channels, **licences**, **capability exchange**, **finalisation**.

**`earlyCapabilityFlags` honoured** ([MS-RDPBCGR] 2.2.1.3.2). The agent announces only what it handles. The guard decodes the outgoing `TS_UD_CS_CORE` block and compares it with a closed table "flag → module that handles it"; a flag outside the table is removed before the sending and the test REG-RDP-03 fails if it appears. Table of milestone M2:

| Flag | Handled by |
|---|---|
| `RNS_UD_CS_SUPPORT_ERRINFO_PDU` | session loop: error code translated into an end reason |
| `RNS_UD_CS_VALID_CONNECTION_TYPE` | announced connection type (`LAN`), consistent with the auto-detection |
| `RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT` | Auto-Detect responder (below) |
| `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` | EGFX client in passthrough (section 5), announced only if the channel is registered |
| `RNS_UD_CS_STRONG_ASYMMETRIC_KEYS` | RSA licence key of any size accepted (`ironrdp-pdu`) |
| `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` | joining of the channels skipped if the target accepts it |
| `RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU` | layout of the screens transmitted to the browser |

Not announced: `WANT_32BPP_SESSION` (irrelevant in EGFX), `SUPPORT_STATUS_INFO_PDU`, `SUPPORT_HEARTBEAT_PDU` as long as the heartbeat is not handled, the relative mouse, and any channel that the grant does not allow.

**Auto-Detect responder** ([MS-RDPBCGR] 1.3.9, 2.2.14): the agent answers the requests to measure round trip and bandwidth, at the connection (in the connector) and continuously (session loop), without waiting for the browser. The target therefore measures the agent-target link, which is the one it encodes for. An unknown request is ignored and counted, never fatal (REG-RDP-04).

**Memorised target profile** (REG-PERF-01). After each successful session, the agent sends back to the core, in its report, a **profile** of the target: RDP version, security protocol retained, early capability flags of the server, static channels accepted and their MCS identifiers, support of the join skipping, EGFX capabilities confirmed, fingerprint of the certificate seen. The core keeps it in the inventory and sends it back in `session_params`. At the next session, the agent:

- asks only for the channels that the grant allows **and** that the target accepted;
- sends all the joins in a single batch when the target cannot skip them;
- presents the licence kept (below), and the TGT cache is already warm;
- compares the profile received with the profile observed: a difference (update of the target) is logged (`rdp.profile_changed`) and replaces the old one, without a failure.

The profile is only an optimisation: an absent or false profile slows the connection down, it never authorises it. The number of round trips of the sequence is counted and logged per phase (`rdp.connect_phases`).

**RDS licences** (REG-RDP-06, [MS-RDPELE]). The agent presents itself with a **stable client name and hardware identifier**, derived from the identifier of the agent and from the target (HMAC under a key of the agent, so as not to reveal the identifier of the agent), so that a per-device licence is not consumed at each session. The licence issued by the target is kept by the core (inventory, per agent-target pair) through the `LicenseCache` of the connector, and presented at the next session. Cases handled: immediate valid licence (`STATUS_VALID_CLIENT`, administration mode with two sessions), new licence, upgrade, platform challenge; a licence error (`ERR_INVALID_CLIENT`, no licence server) is translated into the code `RDP-E010` with the reason, without a retry loop.

**Budget of the first image** (LAN, target 2022, objective p95 < 5 s), measured per phase in PR 7 then end to end in PR 13:

| Phase | Budget |
|---|---|
| portal → grant → WebSocket → stream of the tunnel | 300 ms |
| TCP, X.224, TLS 1.2 (four round trips) | 50 ms |
| Kerberos AS and TGS (0 with the TGT cache) | 100 ms |
| CredSSP (three to four round trips) | 100 ms |
| MCS, licences, capabilities, finalisation (profile and licence known) | 150 ms |
| Windows sign-in (user profile) | 1 to 3 s, outside our control |
| first EGFX frame, decoding, painting | 200 ms |

The Windows sign-in dominates. The rest must hold under 1 s.

### 5. EGFX passthrough to the browser

**Principle**: the agent does not decode the image. It receives the EGFX PDUs ([MS-RDPEGFX]) on the dynamic channel `Microsoft::Windows::RDS::Graphics`, decompresses them (ZGFX), **validates** them (strict decoder, bounds) and relays them **as they are** to the browser in `ostena-frame`. The browser decodes them.

**Capabilities announced according to the browser.** The browser announces what it can decode **before** the opening of the RDP session (capability message of `ostena-frame` v2, below): `VideoDecoder.isConfigSupported()` of WebCodecs for the H.264 profiles needed at the requested size, with `optimizeForLatency`. The agent deduces from it the `RDPGFX_CAPSET` that it announces ([MS-RDPEGFX] 2.2.3):

- **AVC420**: CAPVERSION 10.x without `AVC_DISABLED`, reduced cache (`SMALL_CACHE`). It is the default mode;
- **AVC444** (and AVC444v2): only if the browser declares it and the inventory allows it for the target. It requires two H.264 decoders and a recombination of the chrominance planes by a WebGL *shader*, that is 2 to 4 ms more per image (to be measured in PR 13); it is reserved for the uses where the sharpness of the text comes first;
- **tile fallback**: if the browser does not decode H.264, the agent announces the versions without AVC (`AVC_DISABLED`, or 8.1 without AVC420). The target then sends Planar, ClearCodec, progressive RemoteFX, fills and copies, decoded in the browser by `ironrdp-graphics` compiled to WebAssembly (`ostena-web-client`). The agent stays in passthrough in both modes.

The capabilities do not change during a session; a browser that reconnects with other capabilities opens a new RDP session.

**What the agent handles itself**: the announcement and the confirmation of the capabilities, the refusal of the cache import offer (no persistent cache), and the validation. **What it relays**: all the rest, in both directions. The `RDPGFX_FRAME_ACKNOWLEDGE_PDU` ([MS-RDPEGFX] 2.2.2.13) come **from the browser**, after decoding: the target sets its pace on what the browser really absorbs, and no queue swells in the agent or the core. If the browser no longer answers, the target stops by itself; the agent never acknowledges in its place. The field `totalFramesDecoded` counts the **frames** decoded since the opening of the channel, this one included, and not the images: the first frame, which only resets the display and places the surface, counts too. A Windows Server 2022 target that reads 0 decoded frames in the acknowledgement of the first frame ends the session (`ERRINFO_GRAPHICSSUBSYSTEMFAILED`, 0x112F); the count is kept by `portal/src/rdp/frames.ts`, tested by `node --test`.

**Validation by the agent**, before any relaying (protects the browser and the recorder): complete and well-formed PDU, known surface identifiers, at most 16 surfaces, surfaces of 8192 × 8192 at most, rectangles included in their surface, PDU of 4 MiB at most after decompression, AVC420/AVC444 streams conforming to [MS-RDPEGFX] 2.2.4.4 to 2.2.4.6 (metablocks, lengths). A refused PDU cuts the session (`RDP-E020`).

**Extension of `ostena-frame` (version 2, PR 13).** The header does not change (ADR-0006). The v2 adds:

- a message of **decoding capabilities** of the browser (H.264 profiles, AVC444, WebAssembly), before the session;
- a type **graphics PDU** (gateway → browser, fragmentable, reassembly bounded to 4 MiB) that carries an EGFX PDU decompressed and validated;
- a type **graphics acknowledgement** (browser → gateway) that carries the `FRAME_ACKNOWLEDGE` or the `QOE_FRAME_ACKNOWLEDGE` of the browser;
- the scheduler keeps its strict priority: control > inputs > audit > bulk data.

**Priority of the inputs.** The inputs of the browser (keyboard, mouse, touch) travel on the **interactive** stream of the tunnel (priority 30) and are written to the target in fast-path as soon as received, by a write task that never passes behind a display write. The pending mouse movements are merged (ADR-0006). The browser translates `KeyboardEvent.code` into *scancodes*; the resynchronisation of the locks (`TS_SYNC_EVENT`) follows the focus. The change of size goes through [MS-RDPEDISP].

**Budget of added latency** (p99, excluding network propagation, reference LAN):

| Step | Budget |
|---|---|
| agent: TLS, demultiplexing, ZGFX, validation, frame | 0.5 ms |
| QUIC tunnel and relay of the core, TLS WebSocket | 1.5 ms |
| browser: reassembly, WebCodecs (hardware decoding), painting | 8 ms |

**Measurement** (benchmark of PR 13): the agent dates the arrival of the `EndFrame` PDU of each frame, the browser dates its painting (`requestVideoFrameCallback` or end of the WebGL drawing); the added latency is the difference, minus half of the agent-browser round trip measured by Ping and Pong. The benchmark is displayed in CI without a blocking threshold at milestone M2 ("functional"), like the other benchmarks.

### 6. Recording: written by the core, from the relayed stream

> **Replaced by ADR-0023** (2026-11-30): the recording is written by the agent, on `GraphicsObserver`, and transported like an SSH transcript; the format below is specified there (exact private track, H.264 track cut out of its PDUs, seal `transcript.sealed` with `format`).

The browser receives the image **across the core** (ADR-0020). The core therefore records **what it relays**: each graphics PDU is handed to the recorder before being written on the WebSocket. The video stream is not doubled on the tunnel (a separate `Recording` stream, as for SSH, would double the uplink of the agent by 1 to 10 Mbit/s per session), and what is recorded is, by construction, what the user saw.

- **Failure closed**, like ADR-0016: a PDU is never relayed to the browser without having been handed to the queue of the recorder; an impossible recording cuts the session.
- **Format** (detailed by ADR-0023, PR 14): MKV written by the core deterministically (`ostena-recorder`, EBML writer without a dependency). One H.264 video track per surface, **the AVC stream as is** (for AVC444, the main stream, readable by the usual players); a private track for what is not standard H.264 (AVC444 auxiliary stream, tile PDUs, fills, copies, caches, changes of size), for an exact replay by the player of the portal, which reuses the decoder of the browser. A session in tile fallback is therefore recorded too, in the private track. No keystrokes at milestone M2, as for SSH.
- **Sealing**: like ADR-0016. File synchronised then made read only, SHA-256, size, number of frames, end reason, written in the recording row and in the audit record `recording.sealed` of one same transaction; offline verification by `ostena audit verify --recordings` (REG-RDP-07).
- **Native RDP access** (outside the milestone): as the stream no longer goes through the core, the agent will send the same stream of PDUs on a `Recording` stream (ADR-0016), and the core will write the same format.

### 7. Tests without a laboratory

**IronRDP test server, in Linux CI.** `crates/ostena-rdp/tests/support/` builds a small server on `ironrdp-acceptor` 0.12.0 (development dependency): X.224, TLS (test certificate issued by `ostena-crypto::pki`), CredSSP on the server side by `sspi` (NTLM; Kerberos if the `sspi` server allows it, to be checked in PR 7), MCS, licences, capabilities, then scripted EGFX PDUs. The test H.264 streams are **generated by our tests**: a minimal encoder in I_PCM macroblocks (SPS, PPS, IDR slice, raw data), without a library, decodable by WebCodecs and by the players. No traffic capture of a third-party product. This server can misbehave on command: other certificate, CredSSP version 5, NLA absent, Restricted Admin not supported, unexpected `earlyCapabilityFlags`, auto-detection, licence errors, EGFX PDUs out of bounds.

**Real Windows target, on the Windows runners of GitHub** (Windows Server 2022 and 2025; 2016 and 2019 on the demonstration laboratory). The job enables Remote Desktop (`fDenyTSConnections = 0`, NLA required), allows Restricted Admin (`DisableRestrictedAdmin = 0`), creates a local administrator account with a password drawn in the job, reads the SHA-256 fingerprint of the RDP certificate of the machine, and connects the agent on the loopback. Outside a domain, hence without Kerberos:

- **`production` mode**: Restricted Admin with NTLM and a pinned certificate, which production admits (no delegated password); also checks REG-SEC-01 (wrong fingerprint refused) and REG-SEC-02 (delegation with NTLM refused at the validation of the configuration);
- **`development` mode** (the "test mode"): delegation of the password with NTLM, refused in production, to exercise `WithCredentials`;
- measurements: duration per phase of the sequence, first EGFX frame (software H.264 imposed by the local policy), up to the first image in the browser with PR 13.

End-to-end Kerberos is validated on the laboratory (Active Directory domain), and in CI by the test server if `sspi` can play the role of a Kerberos server; otherwise, by an open source KDC packaged by the distribution on the Linux runner, against which only the Kerberos client is tested (TGT, service ticket, refusal of the encryption types outside the list).

**Fuzz targets on the client side** (in `fuzz/`, corpora replayed on the stable toolchain, campaign of 72 cumulated hours per target with PR 19):

| Target | Parser | PR |
|---|---|---|
| `rdp_x224` | X.224 confirm, negotiation response, failure | 7 |
| `rdp_mcs_gcc` | MCS Connect Response, GCC blocks of the server, joins | 7 |
| `rdp_tsrequest` | DER `TSRequest`, SPNEGO tokens, KDC responses (AS-REP, TGS-REP, KRB-ERROR) | 7 |
| `rdp_license` | licence PDUs: request, platform challenge, new licence or upgrade | 7 |
| `rdp_session` | fast-path and slow-path demultiplexing, auto-detection, error information | 7 |
| `rdp_drdynvc` | DRDYNVC PDUs, fragmentation and reassembly | 13 |
| `rdp_egfx` | ZGFX then EGFX PDUs and validation of the agent | 13 |
| `rdp_cliprdr` | CLIPRDR PDUs | 17 |
| `rdp_rdpdr` | RDPDR PDUs and input/output requests | 17 |

The targets also check that no input causes a panic: the `unwrap()` spotted in `sspi` on responses of the KDC are its first case. While waiting for the upstream fix, a panic in a dependency is contained to the task of the session (the release profile keeps stack unwinding): the session is cut (`RDP-E099`), the agent continues. The compilation of IronRDP and of `sspi` with the pinned nightly of the fuzzing is to be checked in PR 7 (russh does not compile with it, ADR-0009).

**Named non-regression tests**:

| Name | Behaviour checked | PR |
|---|---|---|
| `REG-SEC-01` | certificate of the target different from the fingerprint, or outside the PKI: refusal before any credential; `none` refused in production | 7 |
| `REG-SEC-02` | delegation of the password without Kerberos: no NTLM fallback, refusal; configuration refused in production | 7 |
| `REG-RDP-03` | no cut after 60 s: only the `earlyCapabilityFlags` of the table are announced, each with its module (skipping of the channel joins announced only if it is honoured); session of 2 h without a cut | 7 |
| `REG-RDP-04` | download from the redirected drive never frozen: Auto-Detect requests of connection and continuous ones served without blocking; 1 GB at a rate in line with the link | 7, 17 |
| `REG-RDP-06` | licence obtained then presented again at the next session, stable client name and identifier, errors translated | 7 |
| `REG-PERF-01` | target profile memorised: fewer round trips at the second connection, profile difference detected | 7 |
| `REG-RDP-01` | massive transfer through the disk channel with a Windows gateway: copy of 5 GB without an error (handling of the security buffers of CredSSP and of the encryption over long streams) | 17 |
| `REG-RDP-02` | one-pixel lines in 16 bpp RLE: replay of a capture in the tile fallback, pixel-by-pixel comparison with the reference | 13 |
| `REG-RDP-05` | subfolder accessible despite errors: the RDPDR error responses carry all their fields (including `Length`); browsing in a tree with provoked errors (permissions, locked files); channels and devices not allowed refused and logged | 17 |
| `REG-RDP-07` | recording never black in EGFX passthrough: AVC420 and AVC444 sessions recorded, images not empty and conforming, MKV readable, sealed, any modification detected offline | 14 |

### 8. Division of the implementation

- **PR 7 `m2/rdp-driver`**: crate `ostena-rdp` (without a database nor an API); dependencies and `deny.toml` (duplicates, wrappers of the cryptographic crates, section "Deviation" below); target TLS profile and verifiers `pinned` and `pki` in `ostena-crypto`; driven CredSSP (Kerberos, KDC transport, NTLM according to the rule, Restricted Admin, version 6); sequence guard; licences and target profile carried by `session_params` and the report; session loop without an image; implementation of the trait `Driver` (ADR-0018); codes `RDP-E0xx` and events; test server and Windows job; fuzzing X.224, MCS/GCC, TSRequest, licences, session; `REG-SEC-01`, `REG-SEC-02`, `REG-RDP-03`, `REG-RDP-04`, `REG-RDP-06`, `REG-PERF-01`.
- **PR 13 `m2/rdp-egfx`**: DRDYNVC and EGFX client in passthrough, `ostena-frame` v2, WebCodecs decoding of AVC420 then AVC444, tile fallback in WebAssembly, end-to-end acknowledgements, priority inputs, change of size; EGFX and DRDYNVC fuzzing; browser latency benchmark and measurement of the first image; `REG-RDP-02`.
- **PR 14 `m2/rdp-recording`** (ADR-0023): MKV writer of the core, sealing, offline verification, player of the portal; `REG-RDP-07`.
- **PR 17 `m2/rdp-channels`**: CLIPRDR and RDPDR (drives only) subject to the rights of the grant; CLIPRDR and RDPDR fuzzing; `REG-RDP-01`, `REG-RDP-05` (and `REG-RDP-04` for the throughput of the redirected drive). Split into 17a (clipboard, section 11) and 17b (RDPDR).

### Cryptographic deviation to add to ADR-0009 (proposed)

Like russh for SSH, IronRDP and `sspi` bring their own cryptography, and the protocol imposes a part of it outside the frozen list:

| Usage | Mechanisms | Implementation |
|---|---|---|
| Kerberos | AES256/128-CTS-HMAC-SHA1-96, PBKDF2-HMAC-SHA1 | `picky-krb` (RustCrypto) |
| NTLM, when it is admitted | MD4, MD5, HMAC-MD5, RC4 | `sspi` (RustCrypto, own RC4) |
| CredSSP v6 | SHA-256 (hash of the nonce), GSS encryption of Kerberos or NTLM | `sspi` |
| Licences [MS-RDPELE] | raw RSA (without padding, `num-bigint`, not in constant time), RC4, MD5, SHA-1 | `ironrdp-pdu` |
| Present but not used | DES3 (Kerberos), RC2, AES-KW, Ed25519, X25519, P-384, P-521, RSA of `picky` | `picky`, `picky-krb` |
| TLS to the target | see below | `ostena-crypto` (aws-lc-rs) |

- **Confinement**: these crates are dependencies only of `ostena-rdp` (and, for the PDUs and the image decoders without cryptography, of `ostena-web-client`). `deny.toml` wraps them like those of russh; `des`, forbidden everywhere today, is admitted only through `picky` and `picky-krb`.
- **Extent**: these mechanisms protect only the agent-target segment, inside the validated TLS (section 3), and only because Windows imposes them. The secret of the licences protects only a licence.
- **TLS to the target**: the frozen profile of the tunnel (TLS 1.3, `SecP256r1MLKEM768` alone) is inapplicable to the Windows targets, which do not offer ML-KEM and, for 2016 and 2019, not TLS 1.3 for RDP. Proposed profile: TLS 1.3 when the target offers it, otherwise TLS 1.2 with *extended master secret*; ECDHE suites with AES-256-GCM only; groups P-256 and P-384; RSA certificates of at least 2048 bits or ECDSA P-256. This requires the feature `tls12` of rustls, in `ostena-crypto` only, for this single profile.

### 9. Implementation (PR 7): codes, events and deviations

**Codes and events** (`ostena_rdp::RdpError`, stable):

| Code | Case | Event |
|---|---|---|
| `RDP-E001` | certificate refused (fingerprint, outside the PKI), before any credential | `rdp.certificate_mismatch` |
| `RDP-E002` | target unreachable or connection closed | `rdp.target_unreachable` |
| `RDP-E003` | no NLA offered | `rdp.target_refused` |
| `RDP-E004` | TLS negotiation impossible | `rdp.target_refused` |
| `RDP-E005` | CredSSP refused | `rdp.target_auth_failed` |
| `RDP-E006` | Kerberos impossible (KDC absent, unreachable, refusal) | `rdp.target_auth_failed` |
| `RDP-E007` | CredSSP earlier than version 6 | `rdp.target_refused` |
| `RDP-E008` | Restricted Admin required, not announced | `rdp.target_refused` |
| `RDP-E009` | refusal after CredSSP (*Early User Authorization*) | `rdp.target_auth_failed` |
| `RDP-E010` | RDS licence refused | `rdp.license_failed` |
| `RDP-E011` | NTLM where it is not admitted | `rdp.target_auth_failed` |
| `RDP-E012` | invalid sequence | `rdp.target_refused` |
| `RDP-E013` | redirection requested without a declared farm, or session already open (ADR-0042) | `rdp.target_refused` |
| `RDP-E014` | end of session with an error code of the target | `rdp.session_error` |
| `RDP-E015` | establishment delay exceeded | `rdp.target_unreachable` |
| `RDP-E016` | secret of the account unreadable on the agent | `rdp.target_auth_failed` |
| `RDP-E017` | invalid `session_params` | `rdp.params_refused` |
| `RDP-E018` | session of the same account held by another connection (ADR-0026) | `rdp.session_in_use` |
| `RDP-E019` | Windows sessions of the account impossible to close (ADR-0026) | `rdp.session_cleanup_failed` |
| `RDP-E021` | session management channel refused: DNS name absent or that does not resolve to the pinned address (ADR-0026) | `rdp.session_channel_refused` |
| `RDP-E022` | Kerberos impossible on the management channel, NTLM refused (ADR-0026) | `rdp.session_channel_ntlm_refused` |
| `RDP-E023` | the target does not require SMB signing, in production (ADR-0026) | `rdp.smb_signing_refused` |
| `RDP-E026` | recording of the session impossible to start (session refused before any contact with the target) or lost during the session (session cut) (ADR-0023, section 9) | `rdp.recording_unavailable` |
| `RDP-E036` | redirection to a host that is not a member of the farm (ADR-0042) | `rdp.redirection_refused` |
| `RDP-E037` | address of the designated host refused: outside the scope, or other than the one designated (ADR-0042) | `rdp.redirection_refused` |
| `RDP-E038` | redirections in a loop or too numerous (ADR-0042) | `rdp.redirection_refused` |
| `RDP-E039` | RD Gateway of the client unreachable, or that refuses (ADR-0049) | `rdp.upstream_gateway_failed` |
| `RDP-E040` | published application not opened by the target (ADR-0048) | `rdp.remote_app_failed` |
| `RDP-E041` | sign-in to Entra ID: page closed or delay exceeded, refusal of Microsoft, other person, Microsoft unreachable, `[agent.rdp.entra]` absent (ADR-0049) | `rdp.entra_failed` |
| `RDP-E099` | panic of a dependency, session cut | `rdp.internal_error` |

Success events: `rdp.connect_phases` (duration and round trips per phase: `tcp`, `x224`, `tls`, `credssp`, `mcs`, `licensing`, `activation`), `rdp.ntlm_used`, `rdp.profile_changed`, and since ADR-0026 `rdp.session_logged_off`, `rdp.session_cleanup_skipped`, `rdp.session_channel_ntlm` and `rdp.smb_signing_not_required` (warnings of development), `rdp.session_closed` (debug, reason of a closing seen by the transport).

**End of session (ADR-0026)**: the Windows session is closed by the agent (WTS API), never left disconnected; the sessions of the account left on the target are closed before a new session, or the session is refused.

**Deviations and clarifications with respect to sections 2 to 7**, noted during the implementation:

- **Password outside the connector**: the connector receives the name of the account and an empty password; only CredSSP (driven by the agent) carries the secret. The *Client Info PDU* therefore never contains a password.
- **Licence phase**: the first licence PDU can arrive while the connector is still waiting for the connection auto-detection; the phase is therefore determined by the PDU (`SEC_LICENSE_PKT`), for the measurement as well as for the translation of the error into `RDP-E010`.
- **`pki` mode**: the verifier requires the usage `serverAuth`. A certificate that would carry only the usage "Remote Desktop Authentication" (1.3.6.1.4.1.311.54.1.2) is refused: the certificates issued by an enterprise authority for RDP carry both in practice. To be reviewed if a client presents one without `serverAuth`.
- **`certificate_validation = "none"`** is not offered by the driver: development mode also uses a pinned fingerprint (read on the target by the Windows job).
- **TGT cache**: not done, as `sspi` 0.23.0 offers no API to inject or retrieve a ticket (upstream fix proposed, `docs/notes/ironrdp-sspi-correctifs-amont.md`). Cost: two round trips to the KDC per Kerberos session.
- **A single address tried**: the authentication parameters (and the secret) are consumed by the attempt; the agent does not replay CredSSP on a second address of the same target.
- **Test server**: CredSSP on the server side in SPNEGO with NTLM only. End-to-end Kerberos remains to be validated on the laboratory; in CI, the refusal of any NTLM fallback when only Kerberos is admitted (REG-SEC-02) is checked against this server. The "new licence" path is not exercised (the test server, like a Windows target without the RDS role, answers `STATUS_VALID_CLIENT`); the keeping and the presentation of the licence are covered by unit tests of the cache.
- **Deactivation-reactivation**: handled by the session loop (activation sequence of the connector replayed), without an end-to-end test at this stage.
- **Fuzz targets**: `rdp_tsrequest` does not cover the responses of the KDC yet. `sspi` 0.23.0 panics on an empty list of encryption types (reported upstream) and the fuzzer would find it at once; they will enter the target with the fix. The seeds are the PDUs that the test server sends in clear over six scenarios (end of session, auto-detection, error information, licence refused, access refused, Restricted Admin), which an ignored test can generate again. `ostena_rdp::fuzz` carries the entry points: the fuzz crate reaches IronRDP and `sspi` only through `ostena-rdp`, as the wrappers of `deny.toml` require. IronRDP and `sspi` compile with the pinned nightly of the fuzzing (checked).
- **Windows job (`rdp-windows`)**: script `tests/rdp/windows-target.ps1`, then `tests/windows_target.rs`, one session at a time. REG-SEC-01 (wrong fingerprint refused at the TLS) and REG-SEC-02 (delegation with NTLM refused in production, before any connection) are checked there at the level of the driver; the refusal at the validation of the configuration will come with the RDP configuration section of the agent. The test fails if the session is not established in less than 5 s; the phases measured go to the summary of the job.

**Measurements of PR 7** (2026-11-26):

- **Establishment against a real Windows target** (job `rdp-windows`, GitHub runners, loopback, local account, NTLM, without a domain), from the `connect` of the driver to the end of the activation:

  | Target | Restricted Admin (production) | Delegation (development) |
  |---|---:|---:|
  | Windows Server 2025 | 112 ms | 326 ms |
  | Windows Server 2022 | 124 ms | 466 ms |

  The activation, where Windows opens the session, dominates: 80 to 240 ms. In Restricted Admin, the rest of the sequence takes less than 10 ms. The delegation goes first in the job: it is the first connection after the start of the service, and it pays 125 to 150 ms of waiting for the X.224 confirm. The sequence counts 13 to 14 round trips: TCP 1, X.224 1, TLS 2, CredSSP 4, MCS 3 to 4, activation 2. On the loopback, they cost almost nothing; with 10 ms of latency to the target, they would add about 140 ms. After the correction of the detection of the licence PDUs, which made a phantom `licensing` phase appear, a second run gives totals of the same order: 120 and 278 ms on 2025, 130 and 459 ms on 2022. The licence PDU of Windows arrives while the connector is waiting for the auto-detection: its waiting is counted in the phase `mcs`, and `licensing` stays at 0 ms.
- **Memory per session on the agent side**: about **40 KiB** of resident memory per session. Measurement under Linux, in release, with 20 sessions held without an image; the test server runs in another process (test `footprint`, on demand). It is a low order of magnitude: the allocator reuses the memory freed by the first session, and the EGFX buffers of PR 13 will come on top.
- **Footprint of the binary**: **+2,533,280 bytes (+2.42 MiB)** on the release `ostena` binary for Linux (12,352,752 → 14,886,032 bytes), that is +20.5%. Measurement made by temporarily linking to `ostena-cli` the connection sequence and the session loop (`establish` and `SessionLoop::run`), with the current release profile (`opt-level = "s"` for `ostena-rdp` and IronRDP). The figure is within the estimate of the section "Footprint" (2 to 2.8 MB). The driver is not linked to the binary yet: `xtask footprint` therefore does not move with this PR, and the explicit decision on the footprint remains to be taken at the connection to the agent.
- **First image**: irrelevant as long as PR 13 has not brought EGFX.

**Advisory `RUSTSEC-2023-0071` (Marvin attack) ignored, decision of the project lead of 2026-11-26.** The advisory targets `rsa` 0.10.0-rc.18, pulled without an option by `picky`, `sspi` and `winscard` at the pinned versions; no fixed version exists. The attack is a timing side channel on the RSA operations **with a private key** (decryption, signature): it needs an oracle at the victim. The agent does none: the RDS licences are encrypted with the public key of the target, the signatures are only verified with public keys, Kerberos (AES) and NTLM do not use RSA, PKINIT, PKU2U and the smart card are never built, and the TLS to the target goes through rustls and aws-lc-rs. The exception appears in `deny.toml` with this reason, the reference to this section and a date of re-examination: **2027-03-31**, or earlier at any upgrade of IronRDP or of `sspi`. Checks: `ostena-rdp` does not depend on `rsa` (wrappers of `deny.toml`), and the test `no_rsa_private_key_in_ostena_rdp` fails if the code of the crate names a type or a path that builds or uses a private key (smart card identity, PKINIT, PKU2U, private key of `picky` or of `rsa`).

### 10. Implementation (PR 13a): EGFX passthrough on the agent side

**Modules** (`ostena-rdp`): `zgfx` (bounded decompression), `channels` (static channels), `drdynvc` (dynamic channels on the client side), `egfx` (capabilities and validation), `pipeline` (routing of the channels), `input` (inputs in fast-path), `browser` (`ostena-frame` bridge). The connector announces `SUPPORT_DYN_VC_GFX_PROTOCOL` and joins `drdynvc` only for a browser session (`TargetParams::graphics`): the table of the guard keeps this flag out of the default list (`allowed_early_capabilities_for`).

**Deviations and choices**:

- **ZGFX and DRDYNVC written in the crate**, on the PDU codecs of `ironrdp-dvc` and `ironrdp-egfx` (module `pdu` alone, without `openh264`). The decompressor of IronRDP admits 64 MiB per segment and 256 MiB per message, and its DRDYNVC reassembly believes the total length announced: ours bound the output to 4 MiB per message, checked before each copy, and a dynamic message to 4 MiB. The ZGFX history of 2.5 MB per session is imposed by [MS-RDPEGFX] 3.1.9.1: it is the first memory item of a browser session.
- **AVC420 alone: 8.1 instead of 10.x.** The 10.x capabilities have no means of admitting AVC420 while refusing AVC444. A browser without AVC444 (or a target where the inventory does not admit it) is therefore offered 8.1 (`AVC420_ENABLED`, `SMALL_CACHE`) then 8.0; 10.7 to 10.0 are announced only if AVC444 is admitted on both sides, or with `AVC_DISABLED` for the tile fallback.
- **Neither compression nor *soft-sync*** on the dynamic channels: the DRDYNVC capabilities are answered in version 2 at most; a dynamic channel not served receives `NO_LISTENER` (only the graphics channel is served, the routing will welcome those of PR 17).
- **HelloAck**: its capabilities stay reserved, the browser knows what it decodes; a version 1 or a browser that decodes nothing is refused (`RDP-E020`).
- **Extension point of the recording** (PR 14): `GraphicsObserver` sees the surfaces, each typed H.264 sample (codec, rectangle, main and auxiliary stream) and each validated PDU, and can refuse (`pdu()` returns `false`: failure closed).

**Codes**: `RDP-E020` (`rdp.graphics_refused`) for a refused graphics PDU or an invalid use of the graphics channel, `RDP-E024` (`rdp.channel_refused`) for an invalid static or dynamic channel (chunks out of sequence, compression, message too long).

**Fuzzing**: `rdp_egfx` (ZGFX, validation, acknowledgements) and `rdp_drdynvc` (static chunks, dynamic channels, routing), with their seeds replayed in stable CI.

**Measurement** (benchmark `cargo bench -p ostena-rdp --bench graphics`, in memory, without a network nor browser decoding): from the complete MCS frame of the target to the last byte read on the browser side, added p99 of 11 µs for a P frame of 2 macroblocks (879 bytes) and of 115 µs for a row of 80 macroblocks (31 KB), for an agent budget of 0.5 ms.

**PR 13b: browser and bitmap fallback.**

- **Bitmap updates**: a target without a graphics pipeline (EGFX disabled, or before its opening) paints with fast-path bitmaps. For a browser session, the agent reassembles them, validates them (no global compression, rectangles in the desktop, 15 to 32 bits per pixel, 4 MiB at most) and relays them as they are (`GraphicsKind::Bitmap`).
- **Browser decoders written in `ostena-web-client`**, without an RDP library: `ironrdp-graphics` depends on `ironrdp-pdu`, which embeds `hmac`, `md5`, `sha1`, `pkcs1` and `x509-cert` (RDS licences). Compiling them in the WebAssembly module of the portal would extend to the browser the cryptographic exception that ADR-0009 confines to `ostena-rdp`: it is a choice of the project lead, not of this PR. The interleaved RLE (15, 16, 24 and 32 bits) and the raw bitmaps are therefore decoded by our own code, bounded, with its fuzz target `web_rdp_bitmap`. *Revised by PR 13c (2026-12-02), below: the project lead admits `ironrdp-graphics` in the module for the EGFX tile codecs, without cryptographic code in the `.wasm`.*
- **`REG-RDP-02`**: one-pixel lines (horizontal, vertical, diagonal, frames, on the first and the last row) in 16 bpp RLE, encoded by an encoder that follows the pseudocode of [MS-RDPBCGR] 3.1.9 (orders that overflow the first row included), replayed in the screen of the browser and compared pixel by pixel with the reference.
- **Portal**: `portal/src/rdp/viewer.ts` decodes AVC420 through WebCodecs (`optimizeForLatency`), draws the fills and the bitmaps, acknowledges each frame once drawn and measures the latency from the end of the frame to the drawing. It is not reachable yet: the launch of an RDP session from the portal awaits the connection to the core (PR 16).
- **Remaining to be done (PR 13c)**: EGFX tile codecs (Planar, ClearCodec, progressive RemoteFX, caches) and hence the announcement `TILES`; AVC444; change of size ([MS-RDPEDISP]); latency benchmark measured in a browser; Playwright E2E from the portal.

**PR 13c `m2/egfx-tiles`: EGFX tile fallback (2026-12-02).**

- **Finding of the laboratory**: Windows Server 2022 in Server Core announces "AVC available: 0" (event 162 of RdpCoreTS), even with Media Foundation installed and the AVC policies set. It then paints only with ClearCodec, the fills, the copies and the surface cache. This case exists at clients' sites: the portal must draw it.
- **Decision of the project lead (2026-12-02)**: `ironrdp-graphics` is admitted in the WebAssembly module of the portal, on condition that no cryptographic code (MD5, SHA-1, HMAC, RSA and PKCS #1, X.509) appears in the `.wasm` delivered (ADR-0009, amendment of 2026-12-02). `cargo xtask portal` checks it at each build: constants of SHA-1, MD5, SHA-256 and HMAC, PKCS, X9.62 and X.509 extension OIDs; a module that contains any makes the build fail.
- **Surfaces in `ostena-web-client`** (`rdp::egfx`, exposed to the portal by `EgfxScreen`): one RGBA image per surface and the slots of the cache. Handled: `CreateSurface`, `DeleteSurface`, `MapSurfaceToOutput`, `ResetGraphics`, `SolidFill`, `SurfaceToSurface`, `SurfaceToCache`, `CacheToSurface` and `EvictCacheEntry`, as well as `WireToSurface1` in ClearCodec, Planar, uncompressed and alpha. The module tells the portal which rectangles of the output have changed.
- **Bounds**, like the agent and before any allocation: 16 surfaces of 8,192 pixels a side at most, 127 MiB of images in all (four 4K outputs); cache slots 1 to 4,096 (the small cache announced), 16 MiB in all; each rectangle and each point in its surface; each PDU of the exact length of its header. A refusal closes the session. These bounds are covered by unit tests, a property test on sequences of commands (bytes counted equal to the bytes held, each changed rectangle readable again) and the fuzz target `web_rdp_egfx`.
- **Order with H.264**: AVC420 is still decoded by WebCodecs. During the decoding of an image, the PDUs that follow it wait. The image drawn is written again in its surface (`blit`), so that a copy or a cache entry then reads it. Only the part that the target declares changed (rectangles of the metablock) is converted, by `VideoFrame.copyTo` in RGBA, then drawn and written again: drawing the whole image and reading it back cost about 4 ms per frame without a graphics processor ([benchmarks](../bancs.md), 2026-12-23). A browser that does not convert to RGBA keeps the old path, on the same part. The fills now go through the surfaces.
- **Announcement**: the portal announces `TILES` always, and `AVC420` when WebCodecs accepts it. A browser without WebCodecs therefore obtains the tile fallback (10.x with `AVC_DISABLED`, then 8.0) instead of a refusal.
- **Remaining to be done**: progressive RemoteFX (`WireToSurface2`) and RemoteFX (`CAVIDEO`), counted and ignored (`EgfxScreen.skipped`); neither is sent by the target of the demonstration. Also remaining: AVC444, the change of size, and the measurement of the latency of the fallback in a browser.

**Amendment of 2026-12-22: progressive RemoteFX drawn.**

- **Finding** (M3 demonstration, `docs/demo-m3.md`): the Windows Server 2022 of the laboratory also sends progressive RemoteFX, a few images per session (6 `WireToSurface2` out of 184 bitmaps in the capture of one opening). The portal ignored them: tiles of 64 × 64 stayed black, then were copied by the surface cache; text was missing on the screen, and at the replay, without any error. The contrary statement of PR 13c was false.
- **Decision**: `rdp::egfx` decodes `WireToSurface2` (`CAPROGRESSIVE`) with `ProgressiveDecoder` of `ironrdp-graphics`, already in the module. The tiles are kept per surface for their refinements, and released with it; a deleted context does not erase them ([MS-RDPEGFX] 3.3.1.2). Bound: 8,160 tiles in all (four 4K outputs, about 37 KiB per tile painted), checked before the decoding.
- **Remaining to be done**: RemoteFX (`CAVIDEO`), still counted and ignored.

**Not connected yet**: the core has neither an inventory nor an RDP access decision, and the agent does not link `ostena-rdp` yet (footprint decision of section 1 to be taken at the connection). The bridge is therefore tested end to end against the test target (`tests/browser.rs`), not from the portal yet.

### 11. Implementation (PR 17a): clipboard of the browser

**Model**: the clipboard follows the functions of the right, like the SSH transfers (ADR-0010) and the PDP. The two functions already exist in the grant: `clipboard-to-target` (bit 0) and `clipboard-from-target` (bit 1). No new value of the model, hence no migration.

- **Refusal by default**: without a clipboard function, the static channel `cliprdr` is **not declared** to the target (`ConnectParams::clipboard`); it can therefore neither open it nor write to it. With a single function, the channel is declared but the other direction is never served, whatever either end sends.
- **Direction**: to the target, the agent announces the text of the browser to the target (`Format List`) and gives it only on its request (`Format Data Request`); from the target, the agent accepts the announcement of the target and asks only for `CF_UNICODETEXT`.
- **Formats**: **text only**, `CF_UNICODETEXT` (UTF-16LE ended by NUL, converted to strict UTF-8). No format option in M2: images, HTML, RTF and files (`FileGroupDescriptorW`, `File Contents Request`, which receives a failure response) never pass. Widening the formats will require a new value of the model and a decision.
- **Size**: `[rdp] clipboard_max_size`, in bytes of UTF-8 text, 64 KiB by default, 1 to 256 KiB (beyond, `CFG-V009`). The upper bound fits in a reassembled static channel message (1 MiB, in UTF-16). A text that is too long is refused whole, never truncated.
- **Log**: each transfer emits `rdp.clipboard_transfer` (target, direction `to_target` or `from_target`, size in UTF-8 bytes, SHA-256 fingerprint of the UTF-8 text, through `ostena-crypto`); each refusal emits `rdp.clipboard_refused` (`RDP-E025`, with the reason: direction not granted, size, invalid text). **The content is never logged**: it lives only in `SecretString`s, erased after use; the reassembly buffers are zeroed. The counters (transfers per direction, bytes, refusals) join those of the end of the session.
- **Robustness**: a malformed CLIPRDR PDU, a repeated `Monitor Ready` or an unexpected response closes the session (`RDP-E024`), like the other channels; the locks (`Lock`/`Unlock`) and the temporary directory are ignored.

**Browser**: `ostena-frame` v2 type `0x32` (UTF-8 text, fragmentable, refused in v1 by `FRM-E003`) and functions of the session in the HelloAck v2 (ADR-0006, revision of PR 17; replaces "HelloAck: capabilities reserved" of section 10). The WebAssembly module accepts a text of the target only if bit 1 is announced, and sends one only if bit 0 is; the portal (`portal/src/rdp/clipboard.ts`) calls `navigator.clipboard.readText` or `writeText` only in these cases, on a gesture of the user for the reading. The agent checks everything again: a refused text receives an Error frame (`0x0100`, detail `0x32`) and the session continues.

**No RDPDR from the browser in M2.** It would be neither simple nor safe:

- a redirected drive is a **file server**: the target sends it input/output requests (opening, reading at an offset, enumeration, locks, volume information) and expects a response to each. The browser would have to answer them across the core and the tunnel, with one round trip per request: the explorer of the target becomes slow from a few tens of milliseconds;
- the browser API that would come close (*File System Access*) does not exist in all the supported browsers and gives the page access to a whole local folder, which widens the surface for a small gain;
- the traceability expected (file, size, fingerprint, direction) is better achieved by an explicit transfer of files, to be designed with the types `0x40` and `0x41` of `ostena-frame`, than by a remote file system.

The transfer of files from the browser therefore remains for a following milestone, through a dedicated transfer stream and not through RDPDR.

**Division**: PR 17 is split. **17a** (this one): clipboard, end to end against the test target (`tests/browser.rs`: both directions, each direction alone, channel not declared without a function, bound in both directions), fuzz target `rdp_cliprdr` with its seeds replayed in stable CI. **17b**: RDPDR (drives only, other devices refused and logged), under the file transfer functions of the right, complete error responses (`REG-RDP-05`), fuzz target `rdp_rdpdr`.

**Fix of the routing**: `StaticChannelSet` of IronRDP indexes the channels by type; declaring two channels of the same type (DRDYNVC and `cliprdr`, both opaque for the agent) replaced the first. The channels are now attached by `attach_dynamic_static_channel` and walked by `iter_by_key`, on the agent side as on the side of the test target.

**Connection**: the Windows agent serves the clipboard, and the portal opens it, since PR 13c (section 12).

### 12. Implementation (PR 13c): connection to the agent

**Footprint: decisions of the project lead.**

- **2026-11-26**: +2.42 MiB accepted on the binary of the agent, on the measurement of PR 7.
- **Measurement at the connection** (2026-11-30, Linux, release, `ostena` binaries with SSH alone then with SSH and RDP): 15,542,912 → 18,453,304 bytes, that is **+2,910,392 bytes (+2.78 MiB)**, 14.9% beyond. PR 7 linked only the connection sequence and the session loop; added to it are the graphics passthrough of PR 13a and 13b (ZGFX, DRDYNVC, EGFX, bitmaps, browser bridge, PDUs of `ironrdp-dvc` and of `ironrdp-egfx`) and the connection. Resident memory at rest: from +4.39 to +5.02 MiB for SSH and RDP together, above the ceiling of SSH alone (2.75 MiB).
- **2026-11-30, 14:14 UTC: RDP is linked only to the Windows agent.** About +2.8 MiB of binary and about +5 MiB of resident memory at rest are accepted for the Windows agent. The Debian agent does not link `ostena-rdp`: its binary does not move, nor does its ceiling (SSH alone).
- **Implementation**: `ostena-rdp` is a dependency `[target.'cfg(windows)'.dependencies]` of `ostena-cli`, behind the feature `rdp` active by default (disabled only for the references of `xtask footprint`). `xtask check-release` requires the driver in the Windows binary and refuses a Linux binary that links it (marker: the event `agent.rdp_started`). `xtask footprint` measures three agents under Windows (without SSH nor RDP, SSH alone, SSH and RDP) and bounds the cost of RDP at rest with respect to the agent with SSH alone (`RDP_ACCEPTED_BYTES`, measurement of the CI plus 10%).
- **DPAPI out of the agent with SSH alone**: `ostena agent rdp-secret set` is compiled only with RDP under Windows; otherwise, `crypt32.dll` was imported and loaded at start by the agent with SSH alone.
- **Delayed loading**: the first Windows measurement (CI, Windows Server 2022) showed six DLLs loaded at rest by the agent with RDP only (`secur32`, `sspicli`, `crypt32`, `ncrypt`, `ntasn1`, `wtsapi32`), statically imported by SSPI, the certificate and key stores, DPAPI and the management of the Windows sessions; they are used only at the opening or the closing of a session. Like `oleaut32` for SSH (ADR-0009), `crates/ostena-cli/build.rs` loads them at first use (`/DELAYLOAD` of `secur32`, `crypt32`, `ncrypt` and `wtsapi32`), and `xtask footprint` refuses any DLL loaded at rest by the agent with RDP only.
- **Windows measurement** (CI of 2026-11-30, MSVC release, Windows Server 2022 and 2025):
  - binary: 11,196,928 bytes with SSH alone, 14,578,688 with SSH and RDP, that is **+3,381,760 bytes (+3.23 MiB)**, 15% beyond the "about +2.8 MiB" accepted (Linux measurement). Before the merge of the clipboard (PR 17a), the first Windows measurement already gave +3,310,592 bytes (+3.16 MiB). **Difference accepted by the project lead on 2026-11-30 at 19:29 UTC**: +3.23 MiB of binary for the Windows agent with RDP;
  - resident memory at rest, cost of RDP with respect to the agent with SSH alone, DLLs of the driver loaded with a delay: from 0 to 512,000 bytes (+0.49 MiB) according to the state (without a link, not connected, connected) and the runner, far from the +5 MiB accepted; without a link, `dnsapi.dll` and `nsi.dll` are loaded, which the references already load in the other states;
  - ceiling of `xtask footprint` (`RDP_ACCEPTED_BYTES`, Windows only): **1 MiB** since 2026-12-01 (550 KiB before, that is the highest measurement of 512,000 bytes plus 10%): the measurement varies by more than 0.3 MiB from one run to another (602,112 bytes without a link on Windows Server 2025, on 2026-12-01), and 1 MiB is the absolute threshold of the footprint rule of the project, far under the accepted cost of +5 MiB; the Linux ceiling does not move (no RDP under Linux).
- **First run of a binary**: Windows loads the application compatibility layer (`apphelp.dll`) in the first process of an executable that it has never launched, then never again. According to the binaries already launched earlier in the job, the reference or the measured agent carried it. `xtask footprint` now launches each binary once (`--version`) before the measurements, so that none pays for it.
- **Cost of SSH without a link (Windows)**: with this connection, the agent with SSH alone measures from +1.20 to +1.34 MiB without a link (against +0.83 to +0.96 MiB on `dev`), above the ceiling of 1.25 MiB of ADR-0009, and loads `mswsock.dll`, which the reference does not load in this state. Neither the conditional compilation of `rdp-secret` and of the account secrets (probe of the CI), nor the first run explain the difference. The Windows ceiling of SSH is raised to the highest measurement plus 10%, on the decision of the project lead of 2026-11-30 (ADR-0009, revision of 2026-11-30); the cause remains an open point.
- The core, Linux, does not depend on `ostena-rdp`: it needs only the types of `session_params.rdp` (connection of the core: PR 13c, part b).

**Decision on the secrets of the resource accounts (project lead, 2026-11-30).** While waiting for the vault: one file per account on the agent, readable by the service alone, encrypted at rest.

- Module `ostena_platform::account_secrets`; folder `agent.rdp.accounts_dir`, a file `<account>.cred` whose name is derived from the account (lower case, any byte outside `[a-z0-9._@-]` written `%XX`, never an initial dot). Writing in a temporary file of the same folder then renaming; secret of 1,024 bytes at most.
- **Windows**: DPAPI with machine scope (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`), entropy = name of the file, so that a renamed file does not serve another account. The `unsafe` blocks have their `SAFETY` comment and the test `dpapi_round_trip_is_bound_to_the_name` (ADR-0007).
- **Debian**: irrelevant in M2 (RDP is linked only to the Windows agent). The module keeps the implementation provided for by the decision, tested under Linux, for the day when the Debian agent serves RDP: `systemd-creds encrypt --with-key=tpm2` (like `CFG-P011` to `P013`), name of the credential `rdp_<file>` built in and checked by systemd, read in `$CREDENTIALS_DIRECTORY` (`LoadCredentialEncrypted=rdp:<accounts_dir>`); the key of the host is admitted only in development.
- The secret is read at the opening of each session in a `SecretString`, passed to CredSSP and erased at the end of the authentication; it is neither cached nor logged.
- `ostena agent rdp-secret set --account <account> [--stdin]` deposits or changes the secret: typed twice without echo, or one line of the standard input for a script; never on the command line. Event `agent.rdp_secret_written`.
- `agent.rdp.secret_storage = "plain"` (file in clear protected by its permissions) exists only for development: `CFG-P028` in production. The permissions of the folder and of the files are checked like those of the key of the agent (`CFG-P008`).

**Agent.**

- Section `[agent.rdp]` (`CFG-V022`): `accounts_dir`, `secret_storage`, `workstation`, `connect_timeout_secs`, Kerberos realms and their KDCs. The KDCs are pinned by the scope control at each session (`rdp.kdc_refused` otherwise), like the target.
- The driver is built at start (`agent.rdp_started`, `AGT-E017` on failure); the validation of the certificates comes from `[rdp]` (`pinned` or `pki`). An HMAC identity key specific to the agent (`rdp_identity_key`, in the state folder) derives the identity of the client presented to each target (name and hardware identifier, licences).
- **Debian agent**: it does not link the driver (and could not close the Windows sessions, ADR-0026). With `[agent.rdp]`, it refuses to start (`AGT-E016`, "RDP not supported on this agent"); `ostena agent rdp-secret set` refuses there likewise. An RDP session that would reach it all the same is refused by the tunnel before any access to the target (`GTW-E006`, protocol not served by this agent).
- Browser session: the parameters of ADR-0019 (`RdpSessionParams`) arrive from the core in `SessionParams.rdp` (JSON object bounded to 32 KiB, required for RDP and forbidden to the other protocols), parsed in strict mode by the agent (`RDP-E017` otherwise). The session counts in the quotas `agent.sessions`, with the same inactivity delay (each input of the browser refreshes it) and the maximum duration of the grant. At the end, the agent closes the Windows session (ADR-0026). Events `rdp.web_refused`, `rdp.web_ended` (bytes, inputs relayed, p99 of the latency added by the agent, cause of the end of the bridge: closing by the browser with its reason, stream of the browser ended, end of the session, error), `rdp.session_ended` (end of the session loop, whatever it is: `closed`, `stopped` or an error code, with the `error_info` of the target and the counters).
- Recording (PR 13d, ADR-0023 section 9): each session is recorded by the agent. The `Recording` stream is opened before the negotiation with the browser and before any contact with the target; without it, the session is refused, and its loss cuts it (`RDP-E026`, `rdp.recording_unavailable`).
- Clipboard (section 11): the policy comes from the functions of the verified grant (`clipboard-to-target`, `clipboard-from-target`) and from `[rdp] clipboard_max_size`; without any of these functions, the channel `cliprdr` is not declared to the target and the HelloAck announces nothing.
- AVC444 is not announced: the portal does not decode it.

**Core (part b).** The core, Linux, does not link the driver: it decides, signs and transmits the parameters of the target.

- **Inventory**: the migration `0016_rdp_targets`, reversible, adds to `resource` the RDP port, the DNS name of the target (Kerberos, TLS name, closing of the Windows sessions), the SHA-256 fingerprint of the pinned certificate and the mode (`delegation` or `restricted_admin`), all present or all absent with the port and the mode (constraint `resource_rdp_complete`). The service role gains no privilege: the RDP settings are given at the creation of the resource, by `ostena core resource add --rdp-port <port> [--rdp-name <DNS name>] [--rdp-certificate-sha256 <hex>] [--rdp-mode restricted_admin|delegation]` or by `POST /api/v1/admin/resources` (field `rdp`). A resource can be RDP only (`--host-key` is then no longer required), SSH only, or both. `resource.created` carries `rdp_port`, `rdp_mode`, `rdp_target_name` and `certificate_sha256`.
- **Decision**: an RDP access goes through the access rules (ADR-0022, `ostena core rule create --protocol rdp`); the rights of ADR-0014 remain SSH. A resource without RDP settings is refused (`INV-E006`). RDP is served only from the portal: `POST /api/v1/access` takes `protocol = "rdp"` and the size of the desktop (`desktop`, from 200 to 8,192 pixels a side, required for RDP and refused for SSH); `access.web_granted` and `access.web_refused` carry the protocol.
- **Grant and parameters**: the migration adds to `access_grant` the size of the desktop (`desktop_width`, `desktop_height`, only for an RDP grant of the channel `web`). At the opening, the core checks that the RDP grant is indeed from the portal, then sends `SessionParams` with the protocol `rdp`, the RDP port of the resource and the object `rdp` (account, name of the target, fingerprint of the certificate, mode, size of the desktop), which the Windows agent reads as `RdpSessionParams`; the secret never appears there. The form is `ostena_tunnel::control::RdpTargetParams`, and a test of the Windows agent checks that it reads like the parameters of the driver.
- **Catalogue**: an RDP resource opens in the browser (`browser` true); the RDP resource of the administration inventory exposes its settings (`rdp`, `null` otherwise).

**Portal (part c).**

- The catalogue shows « Bureau RDP » (RDP desktop) for an RDP access that the portal can open (`browser`). The desktop requested has the size of the page (in CSS pixels, from 200 to 8,192 a side, even width); the view (`RdpView.svelte`, module `rdp/desktop.ts` loaded on demand) draws it in a `canvas` of this size, through `rdp/viewer.ts` (AVC420 through WebCodecs, fills, bitmaps in WebAssembly).
- Inputs: keys by physical code (`KeyboardEvent.code` → PC scancode, `rdp/keymap.ts`, the layout is announced to the target, section 14), pointer and wheel through `ostena-web-client` (`key`, `pointer`). The desktop takes all the keys; Ctrl+Alt+Shift+F12 gives the focus back to the portal, like the terminal. The keys held down are released when the desktop loses the focus.
- Clipboard: `rdp/clipboard.ts`, in the announced directions only; Ctrl+V or Shift+Insert first send the clipboard of the user.
- `PORTAL-E006` when the desktop module does not load. The administration form of the resources stays SSH: the RDP settings are given by `ostena core resource add`.

**End-to-end tests.** The core is Linux, the agent that serves RDP is Windows: the two do not run on the same runner of the CI, and the core does not build under Windows. For M2:

- Linux (`portal-e2e`, Playwright, real core and Debian agent): button of the catalogue, request of the portal (protocol and desktop), RDP grant of the core, then refusal of the stream by the Debian agent (`GTW-E006`), announced by the view;
- core: `an_rdp_access_of_the_portal_carries_the_rdp_parameters` (RDP rule, grant, `SessionParams.rdp`); Windows agent: the parameters of the core read like those of the driver; driver and browser bridge: `tests/browser.rs` and `windows_target` against the Windows target (`rdp-windows`).

A complete journey portal → core → Windows agent → target requires two connected machines (Linux core, Windows agent and target): it is left to the laboratory (`lab/`) and to a following milestone.

### 13. Corrected copy of sspi (2026-12-01)

**Corrected copy of sspi admitted, decision of the project lead of 2026-12-01.**

Context: at the first real pass of CredSSP over Kerberos in the laboratory (Windows Server 2022 target, Active Directory domain), `sspi` 0.23.0 refuses the `mechListMIC` of SPNEGO signed by the target: it requires the sequence number of the AP-REP, the target signs with 0. The agent answers `RDP-E005` and no RDP session through Kerberos succeeds. The fallback to NTLM remains excluded (section 2).

Decision:

- `third_party/sspi` is a copy of `sspi` 0.23.0 (licence `MIT OR Apache-2.0`, licences kept), substituted by `[patch.crates-io]`; the pinned version (`=0.23.0`, section 1) does not change;
- a single code change: the number 0 is admitted in addition to the expected number for the `mechListMIC` of the acceptor; the checksum, computed with the session subkey, is still verified;
- regression tests in the copy (acceptor token with number 0 accepted, other number refused, wrong checksum refused, initiator token with number 0 refused), played by the job `linux`;
- `third_party/sspi/OSTENA-PATCH.md` describes the change, the upstream reference (report filed by the project lead) and the condition of removal: a published version of `sspi` that fixes the defect and stays compatible with `ironrdp-connector`.

**Second change (2026-12-25).** The channel binding option of the Kerberos client is written on four bytes, as [MS-KILE] section 3.2.5.8 asks. A maintenance choice, later than the decision above and necessary to the RD Gateway of the client (ADR-0049, section 2). The RDP sessions do not use this option.

Consequences: no new cryptographic deviation (no algorithm added, ADR-0009 unchanged); the security advisories targeting `sspi` 0.23.0 are to be followed by hand, as `cargo deny` does not match them with a local crate; the SBOM designates `sspi` by its local path.

### 14. Keyboard layout (2026-12-22)

The driver always announced layout 0: the target applied its own to the scancodes received, and an AZERTY keyboard typed "q" for "a" on a server in English, from the portal as with a native client.

- **Decision.** `keyboardLayout` of `TS_UD_CS_CORE` carries the layout of the user's machine. *Native client*: the one it announces to the agent, relayed if it designates a language, 0 otherwise. *Portal*: the agent admits only twelve layouts (`PORTAL_LAYOUTS`, `crates/ostena-rdp/src/keyboard.rs`); any other value becomes 0, never relayed. It travels in an `ostena-frame` frame of version 3 (ADR-0006), hence without a migration nor a change of the API.
- **Choice in the portal.** Read by `navigator.keyboard.getLayoutMap()` when the browser offers it (Chromium), deduced from its language otherwise, 0 in case of doubt. The user can set it in their account; the choice stays in the browser.
- **What is not written.** No keystroke is added to the logs nor to the audit; the layout does not appear there either.
- **Limits.** The type of keyboard and the IME of the native client are not relayed. IronRDP leaves at 0 the layout of the *Input* capability set, which cannot be set. VNC (keysyms) and SSH (text) are not concerned.
- **Proof.** `windows_target.rs::the_session_has_the_keyboard_layout_announced` opens a session in French on the Windows runner of the CI and reads the input language there (job `rdp-windows`).

### 15. RDS farms (2026-12-23)

A target can carry a declared farm. The redirection requested by the Connection Broker is then followed to a member of this farm, under scope control, and the sequence of section 4 is replayed in full to this host, with the validation of section 3 and the rules of section 2. Without a declared farm, nothing changes (`RDP-E013`). See **ADR-0042**.

## Consequences

- The agent opens RDP sessions authenticated by Kerberos without any secret crossing the grant, the core or the browser; Restricted Admin even avoids sending one to the target.
- The agent decodes no image: low CPU cost, no image buffer, latency of the agent bounded by the validation. The decoding and its variability are in the browser; a browser without hardware H.264 decoding pays more, or falls back to tiles.
- The core becomes the recorder of the RDP sessions through the browser and carries the load of writing the videos.
- About 65 more crates, two preliminary or frozen versions (`picky` rc, all of IronRDP in `=`), native code (`libz-sys`) and `dlopen` imported as long as the upstream fix `scard` is not accepted. The version upgrades of IronRDP will be frequent and breaking.
- The footprint of the Windows binary increases by about 2.8 MiB; the Linux binary does not move (section 12).
- The CSPN evaluator will have to examine a second cryptographic deviation, wider than that of SSH, imposed by the protocol.

### Known limits

- No revocation check of the certificates in `pki` mode at milestone M2.
- Kerberos requires the DNS name of the target and a clock of the agent within 5 minutes of that of the KDC; a target known by its address alone has only Restricted Admin with NTLM.
- The passwords of the resource accounts are on the disk of the agent, encrypted for the service (DPAPI or systemd credential bound to the TPM), until the vault. An administrator of the agent can decrypt them.
- AVC444 costs more in the browser; if it exceeds the latency budget, it remains an option.
- The tile fallback decodes heavier codecs in the browser (progressive RemoteFX): to be measured before guaranteeing its latency.
- Windows Server 2016 and 2019 are tested only on the laboratory.

### Points to settle (project lead)

1. **RDP cryptographic deviation** in ADR-0009 (table above), with the admission of `des` through `picky` and `picky-krb`.
2. **TLS profile to the targets** (TLS 1.2 admitted, ECDHE without ML-KEM, RSA 2048).
3. **Settled on 2026-11-30** (section 12): one file per account, readable by the service alone, encrypted at rest (DPAPI with machine scope under Windows, `systemd-creds` bound to the TPM under Debian). Question asked: **secrets of the resource accounts on the agent** before the vault (file protected by the permissions, like the SSH key of the agent), or waiting for the vault for the delegation, and Restricted Admin only with accounts whose secret is managed otherwise.
4. **Settled on 2026-11-30** (section 12): RDP linked to the Windows agent only, about +2.8 MiB of binary and +5 MiB resident accepted (+2.42 MiB accepted on 2026-11-26 on the measurement of PR 7, exceeded at the connection). Question asked: **footprint deviation** of the binary, once measured again in PR 7.
