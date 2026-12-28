<!-- source: 3c84cb85a917 -->
# ADR-0028: Native RDP and RD Gateway

- **Status**: Accepted. The three deviations of the section "Accepted deviations" (NTLM on the client side for the direct door, TLS profile of the native listeners, RSA signature of the `.rdp` files as a fallback) are accepted by the maintainer of the project on 2026-12-07; the amendment of ADR-0009 is written (PR 8a).
- **Date**: 2026-12-07
- **Complements**: ADR-0004 (grants), ADR-0010 (native SSH access), ADR-0019 (RDP driver), ADR-0023 (RDP recording), ADR-0024 (packages of the agent)
- **Implementation**: milestone M3, work package L10, PR 8 (`m3/rdp-native-server`) and PR 9 (`m3/rd-gateway`)
- **Revision**: 2026-12-07 — the listening certificate of the agent is shared with the native VNC listener (ADR-0029, PR 6b2): one key, one certificate whose names are the union of the `names` of `[agent.rdp_native]` and `[agent.vnc_native]`, issued by the same authority (`[core.rdp_native]`)
- **Revision**: 2026-12-08 — RD Gateway of the Windows agent (`[agent.rd_gateway]`, `CFG-V027`) and `.rdp` files of the gateway mode (`[core.rdp_files] mode = "gateway"`), PR 9b; see "Findings of the implementation of PR 9b"
- **Revision**: 2026-12-22 — the RD Gateway sends the information notice of the recorded people as a consent message; see "Information notice"
- **Revision**: 2026-12-23, maximum size per file on the redirected drives
- **Revision**: 2026-12-23, clipboard and drives granted by the access rules (ADR-0022, "Functions of the desktops")

## Context

At milestone M2, RDP is served only by the portal: the Windows agent opens the session to the target (ADR-0019) and relays the image to the browser. Work package L10 opens the access with the **administrator's usual client** (`mstsc`, Windows App, Remmina, `xfreerdp`), through three doors:

1. **direct**: `account#target` on port 3389 of the gateway;
2. single-use, signed **`.rdp` file**, downloaded from the portal;
3. **RD Gateway** ([MS-TSGU]), over HTTP and WebSocket.

Requirements:

- never a password of the target shown nor asked for; the user authenticates only to the bastion;
- the grant carries the authorisation, never the secret (ADR-0004); the session to the target is still opened by the existing driver, with Kerberos or CredSSP played by the agent (ADR-0019);
- less than 5 s (p95) from the double-click on the file to the first image; at most 5 ms (p99) of added latency in passthrough;
- 500 sessions on a gateway with 16 vCPUs, less than 8 MB and less than 2% of a core per session;
- fuzz targets: X.224, MCS, CredSSP on the server side, MS-TSGU;
- the agent listens on no port by default (*dial-back*, ADR-0024).

References: [MS-RDPBCGR], [MS-CSSP], [MS-TSGU], [MS-RDPEGFX], [MS-RDPEFS], [MS-RDPECLIP], [MS-NLMP], and the public documentation of the properties of the `.rdp` files and of `rdpsign`.

## Decision

### 1. Where the RDP server and the RD Gateway listen

**On the Windows agent, in the same process as the driver**, as the native SSH server listens on the agent (ADR-0010). The stream goes from the client to the agent, then from the agent to the target, without going through the core: the added latency is that of the agent alone.

- **Disabled by default.** `ostena agent setup` writes neither `[agent.rdp_native]` nor `[agent.rd_gateway]`: the agent installed by a package still listens on no port, and the test of ADR-0024 does not change. Enabling a door is an act of operation, like `[agent.ssh]`.
- **On the side of the administration zone only.** `listen` names explicit addresses, those of the interface turned towards the administration machines. An unspecified address (`0.0.0.0`, `::`), which would also expose the listener on the side of the targets, is refused in production (`CFG-P029`). The MSI opens no port of the Windows firewall: the operations team opens those that it enables.
- **Conflict with the Remote Desktop of the host.** The host of the gateway often has its own RDP service on 3389. The native listener takes a dedicated address, or another port (the client then writes `host:port`); an address already taken stops the start (`AGT-E018`).
- **The RD Gateway and the RDP server are in the same agent.** The inner RDP connection, carried by the channel of the gateway, is handed to the RDP server **in memory**: it never goes back through a socket and never reaches the listener on 3389.
- The core takes no RDP listener: it does not link `ostena-rdp` (ADR-0019, section 12) and a relay through the core would add a hop to the path of the image.

**Debian agent.** It carries neither the RDP server nor the RD Gateway at milestone M3. The gateway alone would make sense there only by relaying each channel to a Windows agent (through the core or from agent to agent): one more hop and one more TLS termination, and an authorisation to split between two agents. `ostena-tsgu` remains a protocol crate without a system, and nothing prevents taking up the question again later. With `[agent.rdp_native]` or `[agent.rd_gateway]`, the Debian agent refuses to start (`AGT-E016`, as for `[agent.rdp]`).

Alternatives rejected:

- **listener on the core**: the core is Linux and does not link the driver, the stream would cross the tunnel twice;
- **RD Gateway on Debian, relay to the Windows agent**: above;
- **listener open by default**: contradicts ADR-0024 and security by default.

### 2. Authentication to the bastion, door by door

The principle is the same for the three doors: **the grant of ADR-0004 serves as a single-use credential**. The user obtains it from the portal, where they authenticated (password and second factor, or SSO, ADR-0021); the grant is bound to this session of the portal and to the account of the resource (binding v2).

**Certificate of the gateway.** The native listeners present a TLS certificate **issued by the CA of the core** for the declared DNS names of the agent (`names`), ECDSA P-256 key created by the agent, requested and renewed through the tunnel like the SSH host certificate (ADR-0010), 30 days of validity. The administration machines trust the root of the core, deployed by group policy or Intune. The `.rdp` files require the authentication of the server (`authentication level:i:1`): no connection on an unverified certificate.

**Door 1, direct (`account#target` on 3389).**

- The client connects with the name `account#target` (last `#`, the NTLM domain if any is attached to the account: `CORP\admin#srv01`) and, as a password, the **single-use grant** copied from the portal (246 characters, ADR-0004; the input of the clients admits 256 characters, to be confirmed in the laboratory).
- **NLA required**: the server retains only `PROTOCOL_HYBRID_EX` and `PROTOCOL_HYBRID`. TLS, then CredSSP version 6 terminated at the gateway.
- **Verifying an NTLM response requires knowing the password in advance.** At the issue of a direct grant, the core pushes it to the agents of the audience group, which keep it **in memory** until its expiry, indexed by `(account, target)`. A single direct grant waiting per pair and per group: issuing another one removes the previous one (a single session per account at a time, ADR-0026). Nothing is written on the disk of the agent.
- CredSSP plays SPNEGO with NTLM ([MS-NLMP]) against this grant, then receives in `TSCredentials` the password of the client, that is, the grant: the agent then verifies it entirely (signature, audience, duration, jti consumed locally then by the core, binding to the account and to the session of the portal sent back in `session_params`). The NTLM response proves only the knowledge of the grant; it is the verification of the grant that authorises.
- **Why NTLM here is not the risk of ADR-0019**: the secret proved is a grant of 60 s, of single use, bound to an account and to a session; CredSSP binds the TLS public key of the gateway to the exchange (`pubKeyAuth`), and the client has already verified the certificate. A relay obtains at best a grant already burnt. MD4, HMAC-MD5 and RC4 nevertheless enter the path on the client side: it is a **cryptographic deviation** (point to settle 1).
- Refused: the password of the bastion in NLA (it would be necessary to keep an NT hash, hence MD4, of each user password on the core); an account in the name without a grant; Restricted Admin and Remote Credential Guard requested by the client (they do not send `TSCredentials`, `RDP-E031`).

**Door 3, RD Gateway (PAA cookie).** The RD Gateway terminates HTTP or WebSocket over TLS, then [MS-TSGU]: handshake, creation of the tunnel, authentication of the tunnel, creation of the channel.

- **Authentication through the PAA cookie** (*pluggable authentication and authorization*, [MS-TSGU]) carried by the creation of the tunnel: the cookie is the grant. The agent verifies it as above before any creation of a channel. No limit of 512 bytes: it is also the door that will welcome a post-quantum grant (ADR-0009, open question).
- **Basic over TLS**, as an option per agent (`basic = true`), for the clients that cannot present a cookie: the password is still the grant, verified directly, without NTLM. The support per client is to be validated in the laboratory.
- **Resource of the channel**: the name requested must be the name of the resource of the grant or a name of the agent; otherwise `TSG-E005`. The port requested is ignored: the inner connection goes to the RDP server of the agent, never elsewhere.
- **Inner connection**: TLS alone (`PROTOCOL_SSL`, `.rdp` file with `enablecredsspsupport:i:0`), admitted **only** on an authenticated gateway channel, never on the listener on 3389. The user is that of the tunnel; no prompt. A client that requires NLA on the inner connection is not supported at milestone M3 (matrix of the clients, section 8).
- Refused: HTTP NTLM authentication, the RPC over HTTP transport, the UDP transport of the gateway and the UDP side of RDP ([MS-RDPEMT]); `TSG-E002`.

**Door 2, `.rdp` file.** The file (section 3) goes through the RD Gateway of the agent with the grant as a PAA cookie: one double-click, no prompt. If the group has no RD Gateway, the file aims at the direct listener with `username:s:account#target`, and the portal shows the grant to paste (door 1).

**Kerberos: not at milestone M3.** Kerberos on the client side (SPNEGO in CredSSP, `Negotiate` on the RD Gateway) would serve the single sign-on of the machines of the domain. It requires a service account and a key for `TERMSRV/<agent>` and `HTTP/<agent>`, the mapping of the principal to an identity of Ostena (ADR-0021) and, above all, a session of the bastion with its second factor to which to bind the grant, which the agent would then have to request itself as for SSH. It is a separate ADR, after M3.

**Refused in production, without an option**: the standard RDP security (`PROTOCOL_RDP`, without TLS); TLS alone on the listener on 3389; CredSSP earlier than version 6; the server redirection; the automatic reconnection through a cookie (no `ARC` is issued: a reconnection asks for a new grant).

### 3. Signed single-use `.rdp` files

**Issue.** The portal offers "Open with the native client" for an RDP access. `POST /api/v1/access` with a channel `rdp-file`: the core decides (PDP), issues the grant (channel `rdp-file`, audience the group of the resource, binding to the session of the portal and to the account) and gives back the file, served as `application/x-rdp`, `Content-Disposition: attachment`, `Cache-Control: no-store`.

**Content** (public properties of the `.rdp` files):

- `full address` (name of the agent), `gatewayhostname`, usage of the gateway and method of authentication by token, `gatewayaccesstoken` (the grant); exact values checked in the laboratory;
- `enablecredsspsupport:i:0` (inner connection), `authentication level:i:1`, `prompt for credentials:i:0`;
- redirections reflecting the functions of the grant: `redirectclipboard` according to bits 0 and 1, `drivestoredirect` empty without bit 4; printers, ports, smart cards, devices, cameras, audio input: disabled. The file is only a convenience: the agent applies the rights whatever the client asks for (section 4);
- size of the screen: that of the user's machine, left to the client;
- no other secret. The grant is a bearer credential, valid 60 s and once.

**Lifetime**: that of the grant, 60 s by default, `[core.rdp_files] ttl_secs` from 30 to 300 (bound of the verifier, ADR-0004). The file left in the downloads folder is useless after use or expiry.

**Signature.** `signscope` lists all the properties, `gatewayaccesstoken` included; `signature` carries a CMS signature (detached *SignedData*) over these properties, by the key "publisher of RDP files" of the core, certified by the CA of the core, in `ostena-crypto`. The machines declare the trusted publisher by group policy. The exact format of the field `signature` (header, signed text) is not described by the open specifications of Microsoft, only the tool `rdpsign` (SHA-256 since Windows Server 2016): it is written from the public documentation and validated in the laboratory against `mstsc`, with our own files.

- **ECDSA P-256 / SHA-256 by default**, in the frozen list of ADR-0009.
- **If `mstsc` or Windows App refuses an ECDSA signature**, the only way out is RSA: RSA-3072, PKCS#1 v1.5 with SHA-256, private key on the core, signature through aws-lc-rs (constant time, not the crate `rsa`). It would be a deviation (point to settle 3), under `[core.rdp_files] signature = "rsa"`, logged at each start (`CFG-P033`).
- An unsigned file (`sign = false`) exists only in development: `CFG-P032` in production.

Alternatives rejected: an unsigned file (the recent clients warn, and the user cannot tell a booby-trapped file apart); the encrypted password of the file (`password 51:b:`, encrypted by DPAPI for the account of the user's machine, which the core cannot produce).

### 4. Relay, channels and recording

**Session to the target: the existing driver.** Once the user is authenticated, the agent opens the session through the common path (grant, `session_request`, `session_params`, scope control, ADR-0005) and the driver of ADR-0019: Kerberos or NTLM in Restricted Admin according to the target, secret of the account read on the agent, certificate of the target pinned or validated, licences, closing of the Windows session at the end (ADR-0026). Nothing of what exists changes.

- **Pre-opening**: the connection to the target (TCP, X.224, TLS, CredSSP) starts as soon as the grant is verified, while the client finishes its sequence; MCS waits for the screen size and the channels of the client.
- **Capabilities**: the client announces, the target confirms, the agent transmits keeping only what it handles (table of the `earlyCapabilityFlags`, ADR-0019 section 4). The sequence on the client side stays suspended before the *Demand Active* until that of the target.

**EGFX without re-encoding.** The EGFX capabilities of the client, filtered, are those proposed to the target; the confirmation of the target is given back to the client. The ZGFX segments of the target are relayed **as they are**, after decompression for the validation and the recording (history of 2.5 MiB, [MS-RDPEGFX]): the history of the client remains that of the target, the agent recompresses nothing. The validation of ADR-0019 applies (`RDP-E020`). The frame acknowledgements come from the client, never from the agent. The cache import offer of the client receives an empty response from the agent and is not transmitted. Without EGFX, the bitmap updates are relayed validated, as they are.

**Inputs**: relayed in fast-path, with priority over the display (ADR-0019 section 5). Size change ([MS-RDPEDISP]) transmitted if both sides support it.

**Channels, refusal by default** (a channel that is not granted is not declared to the target):

- **clipboard** (`cliprdr`): the policy of PR 17a, text only, bits 0 and 1, `[rdp] clipboard_max_size`, `rdp.clipboard_transfer` without the content;
- **RDPDR, drives only** ([MS-RDPEFS]): channel declared with bit 4 (redirection of drives); a read on the drive of the user's machine is served only with bit 2 (deposit to the target), a write only with bit 3 (retrieval from the target). Each opened file gives `rdp.drive_file` (path bounded and sanitised, direction, bytes, SHA-256 when the file is read or written from end to end). Complete error responses (`REG-RDP-05`), copy of 5 GB (`REG-RDP-01`);
- **refused and logged** (`rdp.device_refused`, `RDP-E033`): printers (bit 5), audio (bit 6), serial and parallel ports, smart cards, Plug and Play and USB devices, cameras, WebAuthn, location, and any unknown dynamic channel.

**Recording: the path of the portal.** The graphics observer of ADR-0023 sees the PDUs of the target, before the relay: same MKV, same `Recording` stream, same seal `transcript.sealed`, same failure closed (`RDP-E026`). The `Recording` stream is opened before any contact with the target. No input is recorded. The replay in the portal does not change.

**End and revocation**: quotas and inactivity of ADR-0018; maximum duration of the grant; the revocation of the session of the portal cuts the native sessions that depend on it, as for SSH.

### 5. IronRDP on the server side, dependencies, footprint

**`ironrdp-acceptor` `=0.12.0`**, already pinned as a test dependency (ADR-0019, section 7), becomes a normal dependency of `ostena-rdp`. It is of the same generation as the rest of IronRDP (2026-10-27) and covers, checked in its sources: the X.224 negotiation and the choice of the security protocol, CredSSP on the server side over `sspi::credssp::CredSspServer` (NTLM or SPNEGO, optional Kerberos server), the *Early User Authorization* result of `HYBRID_EX`, MCS and GCC, the joining of the channels, the licensing phase, the capability exchange, the finalisation, the deactivation-reactivation, the routing token, and the access refusal. The TLS remains that of `ostena-crypto`.

**`ironrdp-server` is not retained**: its last version (0.13.0, July 2026) depends on the previous generation (`ironrdp-pdu` 0.9) and would double the tree; its image, sound and display encoders do not serve a relay.

**What Ostena writes**: the driving of the CredSSP server (expected grant, check of the NTLM tokens, `TSCredentials`), the session loop on the client side (demultiplexing, inputs), DRDYNVC on the server side, the EGFX and bitmap relay, the filtered `cliprdr` and RDPDR relays, and `ostena-tsgu` (minimal and strict HTTP/1.1 parser for `RDG_OUT_DATA`, `RDG_IN_DATA` and the WebSocket upgrade, [MS-TSGU] packets, WebSocket frames). The value `Sec-WebSocket-Accept` comes from `ostena_crypto::websocket`, already admitted (ADR-0009). `hyper` is not taken for the gateway: non-standard methods, bodies without a length in both directions, and the agent does not link it for serving.

**New dependencies in the binary of the Windows agent**: `ironrdp-acceptor`, `ironrdp-async` (already in `Cargo.lock` through the tests), `async-trait` (macro, compilation only). No new licence, no new duplicate expected; `deny.toml` extends the envelope of IronRDP to `ironrdp-acceptor`. The Debian agent does not move.

**Expected footprint**: from +0.4 to +0.8 MiB of binary for the Windows agent (acceptor, relay, `ostena-tsgu`), to be measured by `xtask footprint` in PR 8 and 9, and under the ceiling of +1 MiB of memory at rest of RDP (ADR-0019 section 12). **Per session**, in steady state: ZGFX history 2.5 MiB, two TLS and their buffers about 0.2 MiB, CredSSP context released after the authentication, that is about 3 MiB; at worst, the DRDYNVC reassemblies (4 MiB) and the queue of the recording (8 MiB, ADR-0023) remain bounded and allocated on demand. CPU: two AES-GCM encryptions, the ZGFX decompression and the validation, without decoding an image. The criterion of 500 sessions (less than 8 MB and 2% of a core each) is measured in steady state by the bench of PR 11.

### 6. Events, codes and configuration

**Codes** (`ostena_rdp::RdpError`, continuation of the codes of ADR-0019):

| Code | Case | Event |
|---|---|---|
| `RDP-E027` | security protocol refused (without NLA on 3389, standard RDP security, CredSSP < 6) | `rdp.native_refused` |
| `RDP-E028` | invalid user name (no `#`, invalid account or target) | `rdp.native_auth_refused` |
| `RDP-E029` | NLA refused: no grant waiting, wrong NTLM response, `TSCredentials` different from the grant | `rdp.native_auth_refused` |
| `RDP-E030` | grant refused; the event carries the code `GRT` or `TUN` in question | `rdp.native_access_refused` |
| `RDP-E031` | mode requested by the client refused (Restricted Admin, Remote Credential Guard, redirection, automatic reconnection, multitransport) | `rdp.native_refused` |
| `RDP-E032` | capabilities of the client that cannot be reconciled with the target | `rdp.native_refused` |
| `RDP-E033` | device or RDPDR request refused (non-fatal) | `rdp.device_refused` |
| `RDP-E034` | too many unauthenticated connections, or authentication delay exceeded | `rdp.native_connection_limited` |
| `RDP-E035` | the core refuses to certify the listening key of an agent: `[core.rdp_native]` absent, name outside the names of the group (PR 8b2) | `rdp.listener_refused` |

**Codes of the RD Gateway** (`ostena_tsgu`, new prefix `TSG`): `TSG-E001` invalid HTTP or WebSocket request, `TSG-E002` transport or authentication method refused (RPC over HTTP, UDP, NTLM, Basic disabled), `TSG-E003` [MS-TSGU] packet invalid or out of sequence, `TSG-E004` cookie or password absent, grant refused (code in question), `TSG-E005` resource of the channel refused, `TSG-E006` delay exceeded. Events `tsg.tunnel_opened`, `tsg.tunnel_refused`, `tsg.channel_opened`, `tsg.channel_refused`, `tsg.closed` (bytes, duration, reason).

**Success**: `rdp.native_session_opened` (door, client announced, security protocol, TLS version, address of the client), `rdp.native_session_closed` (reason, bytes, duration), `rdp.native_ntlm` at each authentication of the direct door, `rdp.drive_file`. On the core side: `access.rdp_file_issued` (grant, duration, signature algorithm) and `access.native_granted` (door), in the audit chain. Code `AGT-E018` (unusable native listener). The channel of an RDP grant, `web` only until now, can also be `rdp-direct` or `rdp-file` (migration of PR 8).

**Configuration of the agent** (`CFG-V0xx` at PR 8):

- `[agent.rdp_native]`: `listen` (required), `names` (names of the certificate), `max_unauthenticated` (16), `max_unauthenticated_per_source` (4), `login_grace_secs` (30);
- `[agent.rd_gateway]`: `listen`, `names`, `websocket` (true), `basic` (false), same bounds;
- `[core.rdp_files]`: `ttl_secs` (60), `sign` (true), `signature` (`ecdsa`).

**Refusals in production and logged waivers** (codes reserved by this ADR, after `CFG-P028`):

| Code | Setting | Treatment |
|---|---|---|
| `CFG-P029` | `listen` on an unspecified address | refused in production |
| `CFG-P030` | `tls12_clients = true` (section 7) | admitted in production, logged at each start, if point 2 is accepted |
| `CFG-P031` | `[agent.rdp_native]` present (direct door, NTLM on the client side) | admitted in production, logged (deviation accepted on 2026-12-07) |
| `CFG-P032` | `[core.rdp_files] sign = false` | refused in production |
| `CFG-P033` | `[core.rdp_files] signature = "rsa"` | admitted in production, logged, if point 3 is accepted |

### 7. TLS profile of the native listeners

The native listeners serve Windows and Linux clients that do not all offer ML-KEM nor TLS 1.3 for RDP. Proposed profile, `ostena_crypto::tls::native_listener`, not negotiable beyond:

- TLS 1.3; groups `SecP256r1MLKEM768` and `X25519MLKEM768` if the client offers them, otherwise P-256 and P-384; `TLS13_AES_256_GCM_SHA384`;
- TLS 1.2 only with `tls12_clients = true`: *extended master secret* required, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, without session resumption;
- ECDSA P-256 certificate issued by the CA of the core.

It is the profile of the RDP targets (ADR-0009) seen from the server side, plus the hybrid groups: a deviation (point to settle 2).

### 8. Tests and matrix of the clients

- **Windows CI**: `mstsc` through each of the three doors against the agent, the target being the runner itself (job `rdp-windows`); measurement from the double-click to the first image.
- **Linux CI**: `xfreerdp` against the server and the gateway on a test Windows agent, or against the crates alone (`ostena-rdp` server and `ostena-tsgu`) with the test target of IronRDP.
- **Laboratory**: Windows App and Remmina; matrix client × door published in `docs/demo-m3.md`. An empty cell is reported, never worked around by weakening the security.
- **Fuzz**: `rdp_server_x224` (connection request, routing token), `rdp_server_mcs` (*Connect Initial*, GCC blocks of the client, joins), `rdp_server_credssp` (`TSRequest`, NTLM messages, `TSCredentials`), `rdp_server_client_info`, `rdp_server_input` (fast-path, *Confirm Active*), `tsgu_http` (HTTP headers and WebSocket upgrade), `tsgu_packets`, `tsgu_websocket`. Seeds produced by our tests; corpora replayed in stable CI.
- **Properties**: parsing of `account#target`, RDPDR filter (no read nor write outside the bits granted), table of the waiting grants (at most one per pair, purge at the expiry).
- **Non-regression**: `REG-RDP-01`, `REG-RDP-05`, `REG-RDP-07` in native; `REG-SEC-07` (no password of the target crosses the client: `TSCredentials` to the target never built from what the client sends).

### 9. Splitting

- **PR 8 `m3/rdp-native-server`**: server on `ironrdp-acceptor`, TLS profile of the listeners and certificate of the agent issued by the core, CredSSP server and direct grants pushed, EGFX and bitmap relay, `cliprdr` and RDPDR (`REG-RDP-01`, `REG-RDP-05`), recording, channels `rdp-direct` and `rdp-file` of the core, signed `.rdp` files in direct mode, codes `RDP-E027` to `RDP-E034`, settings and refusals; fuzz `rdp_server_*`; `mstsc` and `xfreerdp` in CI. Can be split: 8a server and direct door, 8b channels and files.
- **PR 8a, this PR** (protocol base, testable alone): `ostena_crypto::tls::native` (profile of section 7); `[agent.rdp_native]` and its rules (`CFG-V024`, `CFG-P029` refused in production, `CFG-P030` and `CFG-P031` tolerated and logged); in `ostena-rdp::server`, the parsing of `account#target`, the table of the waiting direct grants, the bounds of the unauthenticated connections, CredSSP server (NTLM against the waiting grant, then `TSCredentials`), the complete acceptance sequence on `ironrdp-acceptor` and the codes `RDP-E027` to `RDP-E034`; fuzz targets `rdp_server_x224`, `rdp_server_mcs`, `rdp_server_credssp`; end-to-end tests where the driver of the agent plays the native client. The agent still refuses `[agent.rdp_native]` (`AGT-E018`): the listener is not connected.
- **PR 8b** (relay, testable alone): in `ostena-rdp::server`, the server side of `drdynvc` towards the native client (`dvc`), the check of the fast-path output of the target (`output`), the relay (`relay`) and the native mode of the session loop of the driver; end-to-end test where the driver plays the native client and the test target, fuzz target `rdp_server_relay`.
- **PR 8b2**: the listener in the Windows agent, the listening certificate issued and renewed by the core, the push of the direct grants through the tunnel and the channel `rdp-direct` of the core (migration), the connection of the relay to the session of the driver (pre-opening), the recording, the events `rdp.native_session_opened` and `rdp.native_session_closed` in the audit, `mstsc` and `xfreerdp` in CI, the footprint.
- **PR 8c**: filtered `cliprdr` and RDPDR (`REG-RDP-01`, `REG-RDP-05`), `rdp.device_refused`, then the signed `.rdp` files in direct mode (`[core.rdp_files]`, `CFG-P032`, `CFG-P033`, channel `rdp-file`).
- **PR 8c1**: `cliprdr` and RDPDR filtered on the native client side (`REG-RDP-01`, `REG-RDP-05`), `rdp.device_refused`, `rdp.drive_file`, fuzz targets `rdp_server_rdpdr` and `rdp_server_cliprdr`.
- **PR 8c2**: the signed `.rdp` files in direct mode (`[core.rdp_files]`, `CFG-P032`, `CFG-P033`, channel `rdp-file`, `access.rdp_file_issued`) and the buttons of the portal (grant of the direct door to copy, download of the file).

Findings of the implementation of PR 8a:

- **Candidates of SPNEGO.** The SPNEGO server of `sspi` takes its candidate identities at the opening of the exchange, before the client names itself: each exchange receives a copy of the grants waiting at the moment of its first `TSRequest`, and only that of the named pair serves. The table is bounded (1,024 grants of 1,024 bytes at most, that is 1 MiB at worst per exchange, released at the end of CredSSP). The name of the `AUTHENTICATE` message is read before NTLM: a name that is not `account#target` (`RDP-E028`) or a pair without a waiting grant (`RDP-E029`) stops the exchange without playing NTLM, with `STATUS_LOGON_FAILURE`.
- **First SPNEGO token.** `sspi` 0.23 decodes the `NegTokenInit` of the client through `ApplicationTag0` of `picky-krb` 0.12.4, which reads a TLV of any tag then decodes its content with an `unwrap`: a readable TLV whose content is not a `NegTokenInit` made the agent panic (found by the fuzz target `rdp_server_credssp`). No published version corrects this point: `picky-krb` 0.13.2, the last one on 2026-12-07, keeps the same `unwrap`. `ostena-rdp` therefore plays the same decoding again, without a panic, before `sspi`, as long as the negotiation of `sspi` stays in its initial state (a `NegTokenInit` that puts NTLM first without a `mechToken` leaves it there); a refused token stops the exchange (`RDP-E012`). `ostena-rdp` depends for that directly on `picky-krb` and `picky-asn1-der`, already pulled by `sspi`, at the same versions, for the parsing only (no new crate, `deny.toml` admits `ostena-rdp` as an envelope of `picky-krb`).
- **Capabilities on the client side.** `ironrdp-acceptor` sets the capabilities of the server at its creation, before the target is reached: the gateway announces to the client a fixed set (fast-path output, fast-path inputs, 32-bit bitmap at the size requested by the client, without drawing orders) and the relay of PR 8b reconciles this set with that of the target (`RDP-E032` if impossible) instead of transmitting the *Demand Active* of the target.
- **NTLM domain of the machines.** A client that enters `account#target` without a domain can send in NTLM a domain that it chooses itself (name of the machine or of the gateway): the pair then matches no grant. To be checked in the laboratory with `mstsc` and Windows App; the possible countermeasure (ignoring a domain equal to the name of the gateway) is to be decided, not to be guessed.
Findings of the implementation of PR 8b:

- **ZGFX segments as they are.** Each message of the graphics channel of the target is decompressed and validated by the pipeline of the driver, then relayed to the client **byte for byte**: the decompression history of the client remains that of the target, the agent recompresses nothing and inserts nothing in this stream.
- **Cache import offer.** A response of the agent (even empty) would enter the ZGFX history of the client without entering that of the target and would desynchronise the following segments. The offer of the client is therefore **neither transmitted nor answered** (counted among the ignored requests); the target never sees an imported cache. A difference of form from section 4 ("empty response from the agent"), same effect.
- **EGFX capabilities.** The client opens the graphics channel and announces its sets before the target is reached: the target is offered only the sets of the gateway whose version appears in the announcement of the client (AVC420 and AVC444 according to what the client announces), so that the confirmation of the target, relayed as it is, is always acceptable to the client; no common version: `RDP-E032`. A client without `drdynvc` or that refuses the channel is served in bitmaps: the target is refused the graphics channel.
- **Fast-path output.** The frames of the target are relayed whole, header included (TLS on both sides, without RDP encryption): bitmap updates validated (and seen by the recording), pointers decoded with a cache index lower than the one announced by the client (32 at most, the size announced by the driver), synchronisation. A frame that carries orders, a palette, surface commands or a large pointer (never negotiated) is discarded and counted.
- **Inputs.** The fast-path inputs of the client are decoded then encoded again before the target; the slow-path inputs, `Refresh Rect` and `Suppress Output` are ignored and counted; a shutdown request or an MCS disconnection of the client ends the session.
Findings of the implementation of PR 8b2:

- **Listening authority.** The issuing CA of the core carries name constraints that exclude any DNS name and any IP address (agent certificates only): it cannot issue the server certificate of a listener. A separate **listening authority** (`ostena ca listener sign`, CA of path length 0, usage `serverAuth`, IP addresses excluded, optional permitted DNS domains `--permit-dns`) is certified by the root at the ceremony and loaded by the core under `[core.rdp_native]` (`listener_certificate`, `listener_private_key`, `listener_certificate_days` from 1 to 90, 30 by default). Without this section, no listening certificate is issued (`RDP-E035`).
- **Certified names.** The core certifies only names of the group of the agent, taken among `gateway_group.ssh_host_names` (case ignored): they are already the names through which the machines reach the agents of the group. A name outside the list refuses the whole request (`RDP-E035`, `rdp.listener_refused`, best effort); a certificate issued is granting (`rdp.listener_certified`: group, key, names, fingerprint, end of validity). The listening key is a P-256 key of the agent, private file `rdp_listener_key` of its state directory, sent with its proof of possession bound to the certificate of the tunnel (domain `ostena-rdp-listener-key-v1`) at each connection to the core and at two thirds of the validity. Before the first certificate, a native connection is closed at once.
- **Channel `rdp-direct`.** `POST /api/v1/access` receives `channel` = `rdp-direct`: RDP grant without a desktop size, recorded with the granting event `access.native_granted` (field `door`), then pushed to **all** the connected agents of the group (`rdp_direct_grant`). The migration `0022_native_rdp_channels` (reversible; `0021` belongs to the web proxy) admits the channels `rdp-direct` and `rdp-file`, reserved for RDP. An `rdp-direct` grant is never presented to the browser gateway; at the opening, the core sends back in `session_params` the session of the portal (`login_session`): the agent itself checks the binding of the grant to the account entered and to this session.
- **Session.** The native session is a session of the manager of the agent (quotas, inactivity, maximum duration of the core), recorded through the path of ADR-0023 (`Recording` stream opened before reaching the target), cut at the revocation of the session of the portal, reported to the core by the usual session report. The size of the desktop is that of the client, bounded from 200 to 8192. No clipboard at this stage (PR 8c).
- **Interface of the portal.** The button that requests an `rdp-direct` grant and displays it to be copied is not delivered: the API is enough for the trials; it comes with the `.rdp` files (PR 8c).

Findings of the implementation of PR 8c1:

- **Channels joined according to the grant.** `ironrdp-acceptor` joins only the declared static channels: the gateway declares `cliprdr` (bit 0 or 1) and `rdpdr` (bit 4) **after** the verification of the grant and before the MCS phase, so that a channel not granted is joined neither with the client nor with the target. Each channel requested by the client and not joined gives `rdp.device_refused` (`RDP-E033`, name of the channel): printers, sound, ports, smart cards, and the clipboard or the drives without their function. The dynamic channels remain those of PR 8b: only the graphics channel is open.
- **Clipboard.** The gateway is a `cliprdr` server of the client (`ostena-rdp::server::clip`) and remains a `cliprdr` client of the target with the module of the portal: same policy (text only, bits 0 and 1, `[rdp] clipboard_max_size`), same events `rdp.clipboard_transfer` and `rdp.clipboard_refused`. The text copied on the user's machine is requested from the client as soon as it is announced (not at the request of the target) and only with bit 0; without it, it is never read. No file stream, no lock.
- **Two requirements of Windows** (observed against Windows Server 2022 in the laboratory, 2026-12-23). The `cliprdr` messages carry `CHANNEL_FLAG_SHOW_PROTOCOL` ([MS-RDPBCGR] § 2.2.6.1.1): without it, `rdpclip` reads nothing. Those of `rdpdr` do not carry it, because Windows would then discard the messages in several chunks. With `rdpdr`, the agent also declares `rdpsnd` to the target, without ever serving it: Windows sends nothing on `rdpdr` if the client does not announce `rdpsnd` ([MS-RDPEFS], note 1 of the product behaviours). The sound remains refused to the client (`RDP-E033`). The test target applies both rules.
- **RDPDR.** No RDPDR crate is added: `ironrdp-rdpdr`, foreseen by ADR-0019, is not in the tree, and the relay needs only the headers, the device announcements, the I/O requests and their responses; `ostena-rdp::rdpdr` reads and writes them from [MS-RDPEFS], lengths checked, without an allocation on an announced length. The session loop of the target only reassembles and splits the channel; the filter (`ostena-rdp::server::drive`) lives in the task of the relay and sees both directions.
- **Policy.** Only the file systems are announced to the target (32 drives at most); the other devices receive from the gateway `STATUS_NOT_SUPPORTED`. Without bit 2, a read is refused; without bit 3, the write, the modification (`IRP_MJ_SET_INFORMATION`: renaming, deletion, size, attributes) and any opening that creates, overwrites or asks for a write or deletion permission (`CreateDisposition` other than `FILE_OPEN`, `FILE_DELETE_ON_CLOSE`) are refused. The device control and the modification of the volume are always refused; an unknown function receives `STATUS_NOT_SUPPORTED`. A refusal receives from the gateway a complete error response (`STATUS_ACCESS_DENIED`), the request does not reach the client. Bounds: 1,024 waiting requests, 256 open files.
- **Complete error responses (`REG-RDP-05`).** An error response of the client is built again with all the fields of its form ([MS-RDPEFS] 2.2.1.5: `Length` and padding included), whatever the client sent; a success response must be well formed (a read longer than requested stops the session); a response to an unknown request is discarded.
- **`rdp.drive_file`.** Emitted at the closing of each file whose data have crossed the gateway (and at the end of the session for those left open): path sanitised and bounded to 260 characters, bytes read and written, SHA-256 of the bytes read (or written) **in one piece from the start of the file**; a move in the file or an error removes the fingerprint. A file opened without a read nor a write (browsing, attributes) gives no event, so as not to flood the log. `rdp.drive_announced` logs each redirected drive. At most 64 refusals are logged one by one per session, the following ones are counted.
- **`REG-RDP-01`.** The copy of 5 GB crosses the filter in reads of 64 KiB, counted and fingerprinted from end to end (`reg_rdp_01_a_copy_of_5_gb_goes_through`, a few seconds). The real copy with `mstsc` remains to be measured in the laboratory.
- **Left for the laboratory**: `mstsc`, Windows App and `xfreerdp` with a redirected drive and the clipboard; the behaviour of the explorer of the target in the face of the refusals (`STATUS_ACCESS_DENIED` on an opening for writing, device control refused).

Findings of the implementation of PR 8c2:

- **Response of the API.** The file is not served as `application/x-rdp` by `POST /api/v1/access`: the response remains the JSON `AccessGrant` of all the doors, with the field `rdp_file` (text of the file, CRLF lines) in addition, and `Cache-Control: no-store` like the whole API. The portal saves it at once under `<resource>.rdp` (`Blob` of type `application/x-rdp`), without keeping it in the page. One more route and one more content type for the same decision brought nothing, and the portal must in any case show the grant to paste in direct mode.
- **Direct mode.** The file aims at `<first DNS name of the group>:<direct_port>` (`gateway_group.ssh_host_names`, the certified names of the listeners; `[core.rdp_files] direct_port`, 3389 by default, the core does not know the listening address of the agents) with `username:s:account#resource`, `enablecredsspsupport:i:1`, `prompt for credentials:i:1`, `authentication level:i:1`, `autoreconnection enabled:i:0`. It carries no secret: the grant (channel `rdp-file`) is pushed to the agents of the group like an `rdp-direct` grant, and the portal displays it to be pasted. Without a DNS name for the group: `INV-E005`. Without `[core.rdp_files]`: `ACC-E011` (new code, 403).
- **Redirections.** `redirectclipboard` follows bits 0 and 1, `drivestoredirect` is `*` with bit 4 and stays empty otherwise; printers, ports, smart cards, devices, cameras, USB, location, WebAuthn disabled, `audiomode:i:2`, `audiocapturemode:i:0`. The functions come from the access rule since 2026-12-23 (ADR-0022, "Functions of the desktops"); before, no RDP grant carried any.
- **Signature.** `signscope` lists all the properties of the file (scope names in mixed case: `Full Address`, `Username`, `EnableCredSspSupport`…), the signed text is the sequence of the lines of the scope, then the line `signscope`, each ended by CRLF, then a null character, in UTF-16LE; `signature:s:` carries, in base64, a header of three little-endian 32-bit words (`0x00010001`, `0x00000001`, length) followed by a detached CMS *SignedData* (version 1, SHA-256, signed attributes `contentType` and `messageDigest`, chain of the publisher), written by `ostena_crypto::rdp_file` with the DER encoder of `ostena_crypto::tsp`. **To be validated in the laboratory**: the scope names admitted by the clients (in particular `Username` and `GatewayAccessToken`), the presence of the signed attributes, the possible cutting of the line `signature`.
- **Publisher.** `ostena ca rdp-publisher sign` certifies at the ceremony a P-256 key created on the core: final certificate, `digitalSignature`, extended usage of code signing (exact usage required by the clients to be confirmed in the laboratory). `[core.rdp_files]` also admits a certificate of the PKI that the machines already know. RSA (`signature = "rsa"`, `CFG-P033`): key of 3072 to 4096 bits, PKCS#1 v1.5 / SHA-256 through aws-lc-rs; the core neither creates nor certifies an RSA key, the operations team brings it with its certificate. The core refuses to start on a key that is not that of the certificate, of another algorithm than `signature`, or on an expired certificate; the P-256 key of the publisher falls under the rule "one key, one use" (`CFG-V016`).
- **Duration.** `Issuer::issue_grant_for` issues the grant for `ttl_secs` (30 to 300 s, the bound of the verifier); the other grants keep 60 s.
- **Audit.** `access.native_granted` (`door` = `rdp-file`) then `access.rdp_file_issued` (jti, group, `ttl_secs`, `expires_at`, `rdp_file_mode` = `direct`, `signature_algorithm` = `ecdsa-p256-sha256`, `rsa-pkcs1-sha256` or `none`), granting, in the transaction that records the grant.
- **Portal.** The catalogue shows for an RDP access the buttons "Direct RDP" (`rdp-direct` grant to copy with the name `account#resource`) and ".rdp file" (file saved, grant to copy); the grant is forgotten at its deadline.

- **PR 9 `m3/rd-gateway`**: crate `ostena-tsgu` (without a database nor an API), HTTP and WebSocket transports, PAA cookie and Basic, handover in memory to the server of PR 8, `.rdp` files in gateway mode by default; fuzz `tsgu_*`; `mstsc` through the RD Gateway in CI.
- **PR 9a** (protocol base, testable alone): the crate `ostena-tsgu` (HTTP parser, body of the IN channel, [MS-TSGU] packets, state machine of the tunnel, service on a TLS connection with pairing of the two HTTP connections and relay to the RDP server provided by the caller), the test client written from the specification, the fuzz targets `tsgu_http`, `tsgu_packets` and `tsgu_websocket`. Nothing is linked in the binary yet.
- **PR 9b**: `[agent.rd_gateway]` and its rules, the listener in the Windows agent (same listening certificate as PR 8b2), the verification of the grant through the tunnel of the core, the inner connection in TLS alone (`PROTOCOL_SSL`) handed in memory to the server of PR 8, the `.rdp` files in gateway mode (`gatewayhostname`, `gatewayaccesstoken`), the footprint, and `mstsc` through the RD Gateway when the Windows CI allows it.

Findings of the implementation of PR 9a:

- **WebSocket upgrade.** It is admitted on `RDG_OUT_DATA` as on `GET`, with the checks of `ostena-ws` (version 13, key, no extension). A WebSocket message carries at most two packets (`MAX_WS_MESSAGE`, about 128 KiB): `ostena-ws` now admits a bound given by the caller up to 256 KiB (`MAX_LIMIT`), the default bound of the portal (32 KiB) does not change. The packets are read as a stream: a packet can span several messages, a message can carry several of them. The frames of the gateway are never masked; a ping receives its pong.
- **HTTP transport.** `RDG_OUT_DATA` receives `200 OK` without a length; the body is the stream of the packets of the gateway until the end of the connection. `RDG_IN_DATA` receives no response; its body is chunked (`chunked`) or of a given length (`Content-Length`), never both. The two connections are paired by `RDG-Connection-Id` (GUID), in the order in which they arrive, provided that they come **from the same address**; an identifier already waiting on the same side, or presented from another address, is refused without dislodging the waiting half (`TSG-E001`). At most `max_parked` halves wait, each at most `login_grace` (`TSG-E006`).
- **HTTP authentication.** A request without `Authorization` is admitted: the authentication is then that of the tunnel (PAA cookie required by the handshake, `TSG-E004` otherwise). The gateway issues no `401` challenge: with `basic = true`, the client must present Basic straight away. If a supported client waits for a challenge before sending Basic, the laboratory will say so, and the challenge will be added under `basic = true` only. NTLM, Negotiate and any other scheme: `TSG-E002`, response `403`.
- **PAA cookie.** It is read in UTF-16LE (with or without a final zero), the form of the string properties of the clients, or in ASCII; only a printable ASCII text is a grant. It is never formatted; the buffers that it crossed (WebSocket message, stream of packets) are erased after the verification, and at the end of the tunnel.
- **Sequence.** Handshake in version 1.0 (PAA if the client offers it, otherwise Basic if the request carries it); grant verified from the creation of the tunnel, before any creation of a channel; authentication response of the tunnel carrying the redirection flags provided by the agent (indicative: the agent applies the rights of the grant whatever the client does); a single channel, RDP protocol only (`TSG-E005` otherwise), resource checked by `ostena_tsgu::resource_allowed` (resource of the grant or name of the agent, regardless of the case and of the final dot). Refused: reauthentication, extended smart card or NTLM authentication (`TSG-E002`), any packet out of its place (`TSG-E003`). No capability is announced (neither health state, nor messages, nor UDP), except the consent message since 2026-12-22.
- **Scope.** The name requested by the channel is never reached: the inner connection goes to the RDP server of the agent, and the driver reaches the target of the grant through the scope control of ADR-0005. `ostena-tsgu` therefore does not depend on `ostena-scope`.
- **`HRESULT` values.** The error codes sent to the client (`E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED` for a refused grant, `E_PROXY_RAP_ACCESSDENIED` for a resource, `E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD`, `E_PROXY_SESSIONTIMEOUT`, `E_PROXY_INTERNALERROR`) are to be confirmed against the clients in the laboratory; they change only the message displayed.
- **HTTP refusal responses.** `400` (`TSG-E001`), `403` (`TSG-E002`, `TSG-E004`, `TSG-E005`), `408` (`TSG-E006`), always with `Connection: close` and the header `X-Ostena-Code`.
- **Events** (log of the agent; the session, once opened, follows the usual report to the core): `tsg.tunnel_opened` (session, door `paa` or `basic`, transport `websocket` or `http`, address), `tsg.tunnel_refused` (code `TSG-E001` to `TSG-E004` or `TSG-E006`, with the code `GRT` or `TUN` in question in the text, address), `tsg.channel_opened` (session, name of the machine, resource and port requested, address), `tsg.channel_refused` (`TSG-E005`), `tsg.closed` (session, reason `client_closed`, `client_ended`, `server_closed` or the error code, bytes in each direction, duration, address).
- **Footprint.** Per established tunnel: two read buffers of 16 KiB and the write buffer; at worst, 128 KiB of WebSocket reassembly and three waiting packets (about 192 KiB), bounded and released with the tunnel.
- **Tests.** A test client written from [MS-TSGU] (`ostena_tsgu::client`, feature `client`, never in the binary) plays both transports from end to end against the gateway and an echo RDP server, in memory: complete sequence, data in both directions, ping, connection keep-alive, closing by each side, refusal of a grant, of a resource, of NTLM, of RPC over HTTP, pairing from another address, delays. **Left for the laboratory**: `mstsc` and Windows App through the RD Gateway (WebSocket and HTTP), the exact form of the cookie sent, the absence of a response on the IN channel, the response without a length of the OUT channel, the need of a `401` challenge for Basic, and the `HRESULT` values.

Findings of the implementation of PR 9b:

- **Configuration.** `[agent.rd_gateway]`: `listen`, `names`, `websocket` (true), `basic` (false), the bounds of the native listeners, `max_parked` (16, from 1 to 256) and `tls12_clients` (false, `CFG-P030` logged). Rules under `CFG-V027`: those of `CFG-V024`, `[agent.rdp]` required, no address shared with `[agent.rdp_native]` or `[agent.vnc_native]`; unspecified address `CFG-P029`. The `names` join the union of the names of the shared listening certificate. The Debian agent refuses the section (`AGT-E018`).
- **Listener.** TLS with the listening certificate (profile of section 7) and the same one for the TLS of the inner connection; before the first certificate, the connection is closed. At most `max_unauthenticated` connections (and `max_unauthenticated_per_source` per address) between the TCP acceptance and the verified grant: the place is given back as soon as the verification is done, so that the established tunnels do not bound the following ones; a parked HTTP half is bounded by `max_parked`.
- **Grant.** Verified as at each door: by the agent (jti consumed in its journal), then by the core through the tunnel; the response must name RDP, a session of the portal, and the binding of the grant to this session and to the account of the RDP parameters. A refusal here, or a tunnel closed before its channel, declares the session closed to the core at once. An `rdp-direct` grant presented to the gateway is admitted too: it authorises the same session for the same user.
- **Channel.** Resource checked by `resource_allowed` (target of the grant or name of the gateway), then in-memory connection (`tokio::io::duplex`, 64 KiB per direction) to `accept_inner` (TLS alone, no CredSSP) and the session of the driver of the portal, shared with the direct door (`native_rdp::run_session`, `door = "gateway"` in the events). The redirection flags announced follow the rights of the grant (printers, ports and devices always refused; `DISABLE_ALL` without a function).
- **`.rdp` files.** `[core.rdp_files] mode = "gateway"` (default `direct`) and `gateway_port` (443): `full address` = first DNS name of the group (name of the certificate that the client verifies inside), `gatewayhostname` = this name and `gateway_port`, `gatewayusagemethod:i:1`, `gatewayprofileusagemethod:i:1`, `gatewaycredentialssource:i:5`, `gatewayaccesstoken` = the grant, `enablecredsspsupport:i:0`, `prompt for credentials:i:0`, without `username`. `access.rdp_file_issued` carries `rdp_file_mode` = `gateway`; the grant is not pushed to the agents. The portal displays no grant to paste for such a file. The gateway is not the default mode of the files yet: the agent enables it only if the operations team writes it.
- **Tests.** The logic of the gateway of the agent is generic over the core and over the native server: it is tested under Linux from end to end (TCP, TLS, WebSocket transport, [MS-TSGU] test client): channel handed over in memory, grant refused, resource refused and session declared closed, admission place given back after the grant. `accept_inner` is tested in `ostena-rdp` with an IronRDP client in TLS alone, and a client that requires NLA is refused (`RDP-E027`). Only the connection to the RDP driver (`rd_gateway::native`) is specific to Windows; it could not be compiled outside the Windows CI.
- **Footprint.** Measurement on demand (`cargo test --release -p ostena-cli --bin ostena -- --ignored --nocapture memory_per_tunnel`): 50 established tunnels, 256 KiB passed in each direction per channel, **about 221 KiB of resident memory per tunnel, gateway and test client together** (the two TLS and their buffers are in the same process); the share of the gateway therefore stays under the estimate of PR 9a (192 KiB at worst). The native RDP session behind the channel keeps the footprint of section 5 (about 3 MiB in steady state). Binary: `ostena-tsgu` adds no external dependency; the measurement by `xtask footprint` belongs to the Windows CI.
- **Correction (2026-12-25).** When the client and the target sent a lot at the same time, the relay waited to write to one without reading the other any more, and the session froze. It now keeps what waits and continues to read. Found by the client of ADR-0049, section 2; a trial sends 600 KB in both directions without reading.
- **Left for the laboratory**: `mstsc` and Windows App through the gateway with a file of the `gateway` mode (form of the cookie, acceptance of `gatewayaccesstoken` in `signscope`, absence of NLA inside with `enablecredsspsupport:i:0`), TLS 1.3 of `mstsc` on the gateway side on the Windows 10 machines (otherwise `tls12_clients = true`), and the `HRESULT` values.

Information notice (2026-12-22, exit criterion of the GDPR work package):

- **RD Gateway.** The notice of `[core.notice]`, pushed by the core (message `notice`, ADR-0008), leaves in the creation response of the tunnel: `consentMsg` of `HTTP_TUNNEL_RESPONSE_OPTIONAL` ([MS-TSGU] 2.2.10.21, flag `0x10`), French then English, CRLF ends of line. The client hands it to the person before continuing (3.7.5.2); it therefore receives it only once the grant is verified, and always before the channel, hence before any recording. It is sent, with the capability `HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN`, only to a client that announces this capability; another client connects without it, and `tsg.tunnel_opened` says so (`notice` = `unsupported`). Refusing it would close the door to supported clients for an information already given on the portal.
- **Delay.** The person has 120 s (`CONSENT_GRACE`) to accept, outside `login_grace_secs`, which starts again afterwards. They are already authenticated and their grant is consumed: the wait occupies no place of the unauthenticated connections.
- **Revocation during the reading.** The session is not yet in the manager that would cut it: the gateway follows the revocations from before the verification of the grant and refuses the channel (`TSG-E005`) if the session of the portal has been revoked, or if revocations have been lost.
- **Direct door.** Nothing standard: neither [MS-RDPBCGR] nor CredSSP carry a text of the server before the session, nor do the properties of the `.rdp` files. Drawing the notice on the screen before the relay would require a text rendering and an input specific to the gateway: rejected. The direct door requires a grant of the portal, where the notice is displayed.
- **Left for the laboratory**: the display by `mstsc` and Windows App (length of the text in both languages, capability announced, closing of the tunnel at the refusal).

## Consequences

- The administrator keeps their RDP client; no password of a target is shown to them, they present to the bastion only a grant of 60 s obtained after their authentication to the portal.
- The Windows gateway can listen, but only if the operations team enables it, and on the side of the administration zone; the *dial-back* model remains the default one.
- The image is neither decoded nor recompressed: the cost per session is that of two TLS, of the ZGFX decompression and of the validation.
- A single recording path for the portal and the native clients.
- The core keeps grants in clear for a short time for the direct door and pushes them to the agents: a compromised agent reads them, but they are single-use, bound and short.
- The direct door brings in NTLM on the client side; the RD Gateway avoids it. An operations team that refuses the deviation enables only the gateway.
- The machines must trust the root of the core and the publisher of the `.rdp` files.

### Known limits

- Neither Kerberos nor single sign-on from the machines of the domain at milestone M3.
- A client that requires NLA on the inner connection of the RD Gateway is not supported.
- The format of the field `signature` of the `.rdp` files is not publicly specified: an evolution of the clients can break it, the CI watches it.
- One waiting direct grant per pair of account and target and per group.

### Accepted deviations (maintainer of the project, 2026-12-07)

1. **NTLM deviation on the client side (direct door)**: MD4, HMAC-MD5 and RC4 of CredSSP with NTLM, in `ostena-rdp` on the Windows agent alone, to prove the knowledge of a single-use grant. Accepted: the direct door is admitted in production, logged (`CFG-P031`).
2. **TLS profile of the native listeners** (section 7): classical groups P-256 and P-384 admitted as a fallback of the hybrid groups, TLS 1.2 as an option (`CFG-P030`) for the machines that do not have TLS 1.3.
3. **Signature of the `.rdp` files**: ECDSA P-256 by default; if the laboratory shows that a supported client refuses it, RSA-3072 PKCS#1 v1.5 / SHA-256 on the core (`CFG-P033`). Accepted.

### Amendment of 2026-12-23: maximum size per file

When the grant carries a limit (ADR-0004), the filter of the drives holds it in both directions, on the **position** in the file and not per opening:
- a write to the user's machine that exceeds the limit, an end of file or an allocation set beyond it, a creation that reserves beyond it are not relayed;
- a read response that exceeds the limit is not given to the target, not even in part;
- an append-only opening (`FILE_APPEND_DATA` without `FILE_WRITE_DATA`) is refused: the user's machine would write at the end, wherever it is; likewise a write at the offset -1 and an unknown modification class.

The agent answers `STATUS_FILE_TOO_LARGE` and the session continues. The refusal gives `rdp.device_refused` (`RDP-E033`, once per open file); `rdp.drive_file` carries `limit_reached`. These events are in the log of the agent, not in the audit chain, like the other events of the drives.

**Clipboard: not concerned.** It carries only text, never a file, and each passage is bounded by `[rdp] clipboard_max_size` (64 KiB by default, 256 KiB at most), under the lowest limit (1 MiB). VNC (ADR-0029) serves no file transfer.

**Real state.** The access rule grants the drives since 2026-12-23 (ADR-0022, "Functions of the desktops"); the limit of the rule is signed in the grant and held by the agent. Not played with `mstsc`. A `MAXIMUM_ALLOWED` opening of a file that the permissions of the user's machine let be opened only in append mode is not recognised: it is the user who sets the permissions of their machine.

### Amendment of 2026-12-22: real client in front of the direct door

The M3 demonstration is the first to place an RDP client that is not ours (FreeRDP 3) in front of the production agent. The direct door refused it (`RDP-E012`): without a Kerberos ticket, FreeRDP sends **bare** NTLM in CredSSP, without the SPNEGO envelope, whereas the agent accepted only the envelope. According to the comments of the library `sspi`, `mstsc` does the same; this is not verified here.

- **Decision.** The form of the first token sets that of the whole exchange: bare NTLM or NTLM in SPNEGO. Nothing else changes: NTLM only (Kerberos remains refused), waiting grant required before any computation, CredSSP version 6, binding to the TLS key, comparison of the grant of `TSCredentials`. No new primitive (ADR-0009). The SPNEGO envelope brought no protection here: it protects the choice between several mechanisms, and the agent admits only one.
- **Proofs.** `crates/ostena-rdp/tests/native_relay.rs` opens a desktop with FreeRDP through the direct door and through the inner connection of an RD Gateway tunnel (job `vnc-interop`, which makes FreeRDP mandatory).
- **Still open.** `mstsc`, Windows App and Remmina have not been played: the matrix of [demo-m3](../demo-m3.md) says so cell by cell.
