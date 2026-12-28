<!-- source: fe1797eeafe5 -->
# ADR-0008: Tunnel between the agent and the core, and enrolment

- **Status**: Accepted in part. The transport, TLS, the multiplexing, the bounds, the heartbeat, the control messages and the two-level PKI are decided and implemented (PR 1, 2 and 3a of work package L2, part 2). The protection at rest of the CA key is decided and will be implemented with the core. The enrolment, the renewal and the revocation are implemented (work package L2, PR 3b). The reconnection (bounded backoff with full jitter, state in `ostena agent status`) is implemented (work package L2). The TLS 1.3 over TCP fallback, with its multiplexer and the `auto` mode, is implemented (milestone M2, PR 2a and 2b). The grace that keeps the SSH sessions during a short cut is implemented (milestone M2, PR 2c, ADR-0016). The messages of the native SSH access are implemented on the agent side and in the test core (milestone M1, PR 4); their processing by the core will come with PR 5 of milestone M1.
- **Date**: 2026-11-11
- **Revision**: 2026-11-15, messages of the native SSH access and `TUN-E030` (milestone M1, PR 4)
- **Revision**: 2026-11-25, host authorities in `ssh_trust`, binding of the grant required by the agent (milestone M1, PR 5a)
- **Revision**: 2026-11-25, stream class `recording` for the transcripts, four streams per session (milestone M1, PR 8, ADR-0016)
- **Revision**: 2026-11-26, TLS 1.3 over TCP fallback: multiplexer, TCP listener of the core, `auto` mode and `tunnel.fallback` (milestone M2, PR 2a and 2b)
- **Revision**: 2026-11-26, reconnection grace of the SSH sessions, resumption of the transcript stream, closer retry during the grace (milestone M2, PR 2c, ADR-0016)
- **Revision**: 2026-12-07, message `notice`: information notice sent as a banner by the SSH server of the agent (milestone M3, R1), and since 2026-12-22 as a consent message by its RD Gateway (ADR-0028)
- **Revision**: 2026-12-24, term of the core (milestone M4, PR 12b, [ADR-0041](0041-haute-disponibilite.md)): optional field `term` of `hello` and `hello_ack`, `TUN-E031`
- **Revision**: 2026-12-24, several core addresses, term kept by the agent, version of the messages (milestone M4, PR 12c, ADR-0041): `core.term`, field `messages`, `TUN-E032`
- **Revision**: 2026-12-26, all the IP addresses of the name of the core are tried; messages `target_probe` and `probe_report` ([ADR-0054](0054-administration-des-destinations.md))
- **Revision**: 2026-12-28, update of the agents (version 12 of the messages, [ADR-0063](0063-mise-a-jour-des-agents-depuis-le-portail.md))

## Context

The gateway agent must reach the core without the core being able to call it. The firewall opens only the direction agent → core (*dial-back*). The tunnel carries:
- the control plane: session parameters, scope policy, grant keys;
- the traffic of the sessions, with a minimal added latency and the priority to the keyboard and mouse inputs.

It must withstand the cuts and remain bounded in memory. The algorithms are frozen (ADR-0009).

## Decision

### Transport: QUIC, with a TLS 1.3 over TCP fallback

**QUIC (`quinn` 0.11)** is the main transport:
- independent streams, so a loss blocks only its stream;
- sending priorities per stream;
- a native flow control.

**The fallback** (milestone M2, PR 2a and 2b) goes through TLS 1.3 over TCP with a **minimal home-made multiplexer** (`ostena_tunnel::mux`), and not through HTTP/2:
- the mTLS goes from end to end, so HTTP/2 brings nothing to cross a firewall or a proxy;
- its internal scheduler would prevent the strict priority of the inputs.

**Choice of the transport** (`[agent] transport`):
- `auto` (by default): the agent tries QUIC and launches TCP in parallel if it has no answer in 1 s (`FALLBACK_AFTER`), or at once if QUIC fails on the path (connection lost, local error, handshake interrupted). The first tunnel established wins, the other attempt is abandoned. A refusal of the peer (certificate, group, suite, ALPN) is not retried over TCP: it would be the same there;
- `quic` or `tcp`: a single transport;
- the fallback is logged (`tunnel.fallback`, warning) at each connection that uses it: QUIC is tried again at each reconnection;
- in `auto` mode, a core slow to answer (it is starting, or it is loaded) sees both transports arrive: the agent keeps the first one that succeeds and **closes the other at once**. Left open, it would pass for a tunnel of the agent and the core could send sessions there that nobody serves, until the delay of the heartbeat;
- the core conducts the handshakes in parallel, at most 32 at a time per transport: a peer that starts its own and goes silent occupies only its place, until the delay `handshake_timeout`, and does not delay the agents;
- `ostena agent status` displays the transport in progress ("connected (TCP)").

It is a downgrade of performance, not of security: the TLS configuration is the same (`ostena-crypto::tls`, `SecP256r1MLKEM768` only, `TLS_AES_256_GCM_SHA384` only), the ALPN too (`ostena-tunnel/1`). The core listens in TCP **on the same port** as QUIC (8443 by default): the agent has only one address of the core. The core conducts at most 32 TCP handshakes at a time; beyond that, the connections wait.

**The multiplexer** takes up the model of QUIC, more simply:
- **frames**: a header of 8 bytes (type, null flags, length on 16 bits, stream on 32 bits), then 16 KiB of data at most. Twelve types: `SETTINGS`, `OPEN`, `DATA`, `FIN`, `RESET`, `STOP`, `CREDIT`, `FIN_ACK`, `MAX_STREAMS`, `PING`, `PONG`, `CLOSE`;
- **same streams**: the control stream first, opened by the agent, then up to four streams per session with their header of 18 bytes. The agent opens the odd streams, the core the even ones, each the next one on its side;
- **strict priorities**: the writer always serves the highest priority that has something to send (same values as in QUIC), in turn between equals, one frame of 16 KiB at most at a time. A keystroke therefore waits at most for one transfer frame, plus the batch being written (32 KiB);
- **end-to-end flow control**: windows per stream and per connection, those of `Limits` (256 KiB and 8 MiB). A writer queues only the credit granted by the peer, which renews it (`CREDIT`) only once the bytes are read by the application. The buffers therefore remain bounded as in QUIC, and the back-pressure goes back up to the TCP window of the target;
- **stream limit**: each side announces in `SETTINGS` the number of streams that the peer can open (`Limits::max_streams`), then raises it (`MAX_STREAMS`) at each stream closed on both sides. One more stream waits;
- **bounds and liveness**: `PING` every 5 s (`keep_alive`), connection declared lost after 15 s without a frame (`TUN-E013`), in addition to the application heartbeat;
- **closing**: `CLOSE` carries the code and the message of the error (200 bytes at most), like the closing frame of QUIC: the agent receives the code of the core (`TUN-E005` at the revocation, for example);
- **stop and reset**: `STOP` and `RESET` carry an application code, `FIN_ACK` says that the peer has received all the data and the end (the equivalent of the QUIC acknowledgement that the recording stream waits for, ADR-0016).

**Any frame received is an untrusted input.** The decoder checks the header (known type, null flags, length allowed for the type, null stream or not according to the type) before waiting for the payload: a forged length never makes it buffer more than one frame. The state then refuses any violation (`TUN-E010`, the connection is closed with this code): first frame other than `SETTINGS`, parameters outside the bounds of `Limits`, opening out of sequence or beyond the limit, data on a stream never opened or after its end, overrun of a window, null credit, falling stream limit, `FIN_ACK` of an end not sent. Another version gives `TUN-E011`. Late frames for a stream already forgotten are ignored (their data give their credit back to the connection). `cargo-fuzz` target: `tunnel_mux_decode` (decoder and state, with a corpus replayed by the tests).

**Codes over TCP.** In QUIC, the reason of a TLS refusal travels in the closing frame; over TCP, only the TLS alert reaches the peer. The codes remain the same on both sides, except in three cases:

| Refusal | Side that detects it | What the other side sees over TCP |
|---|---|---|
| group `SecP256r1MLKEM768` absent (`TUN-E001`) | core | `TUN-E002` (alert `handshake_failure`) |
| register of the core unreadable (`TUN-E029`) | core | `TUN-E016` (alert `bad_certificate`) |
| certificate of the core not issued by the root (`TUN-E017`) | agent | `TUN-E016` |

The side that detects the refusal always logs the exact code.

**QUIC Initial.** QUIC protects its *Initial* packets with AES-128-GCM and keys derived from a public salt and from the connection identifier (RFC 9001 § 5.2).
- This hides nothing from an observer: these packets carry only the beginning of the handshake.
- The handshake itself and all the data use `TLS_AES_256_GCM_SHA384`.
- AES-128 is not offered in the negotiation (`ostena_crypto::tls::quic_initial_suite`).

### TLS

Parameters (ADR-0009, built by `ostena-crypto::tls` only):
- TLS 1.3 only;
- `TLS_AES_256_GCM_SHA384` only and `SecP256r1MLKEM768` only;
- ECDSA P-256 / SHA-256 signatures only;
- neither session resumption nor 0-RTT;
- ALPN `ostena-tunnel/1`, checked after the handshake.

**On the agent side:**
- the **offline root** is pinned (`agent.tls_core_ca`);
- the certificate of the core must be **signed directly by the root**, with the EKU serverAuth and the name of `agent.core_address`, or of the address tried among `agent.core_addresses` (DNS name or IP address);
- a core that presents a chain (for example a certificate signed by the online issuing CA, with its intermediate) is refused before any other check (`TUN-E017`); without its intermediate, this certificate does not lead up to the root (`TUN-E003`).

**On the core side:**
- the client certificate is **mandatory at the TLS level**;
- it is verified against the issuing CA or CAs (two during a rotation), then against the **register** at each handshake: an unknown agent gives `TUN-E006`, a revoked agent `TUN-E005`. The register identifies an agent by the SHA-256 of its certificate;
- `quinn` transmits the reason of the refusal in the closing frame: the agent obtains the same code as the core.

### Multiplexing, priorities, bounds

- **Control stream**: the first bidirectional stream, opened by the agent, of priority 40.
- **Session streams**: up to four per session, one per class, opened on demand, each preceded by a header of 18 bytes (version, class, session UUID).

| Class | Content | QUIC priority |
|---|---|---|
| interactive | inputs, SSH terminal | 30 |
| display | RDP and VNC graphics | 20 |
| transfer | files, large clipboard contents | 10 |
| recording | transcript of the session, from the agent to the core (ADR-0016) | 25 |

The recording stream goes before the display and the transfer: an output is relayed to the user only once it has been handed to the recorder, and this stream must not delay it. It stays behind the interactive one. The core stops a recording stream that it refuses (application code 1, `REC-E002`) and, at milestone M1, any session stream of another class (`tunnel.channel_refused`): it does not relay session data yet.

**Default bounds** (`Limits`, validated at start):
- 256 sessions, that is 1025 streams at most (four per session and the control stream). The limit is **applied by QUIC itself**: one more stream waits for credit;
- window of 256 KiB per stream and of 8 MiB per connection, that is **16 MiB of buffers at most per tunnel**, allocated on demand;
- neither unidirectional stream nor datagram.

**End-to-end flow control**: the agent reads the socket of the target only if its stream has credit. The back-pressure therefore goes back up to the TCP window of the target.

### Robustness

- **Detection of a cut**:
  - QUIC keep-alive every 5 s, inactivity delay of 15 s (`TUN-E013`);
  - **application heartbeat** on the control stream: Ping every 10 s at most (the interval is announced by the core in `HelloAck`), and peer declared silent without a Pong for 30 s (`TUN-E012`). It detects a core whose QUIC answers but whose application is blocked.
- **Reconnection** (`ostena_tunnel::link::AgentLink`, started with the agent, whatever the transport):
  - if the name of the core has several IP addresses (IPv4 and IPv6, four at most): the first one, then the others in parallel after 1 s or as soon as it fails, at the enrolment as for the link (revision of 2026-12-26: only the first one was tried, and a core that listens only in IPv4 remained unreachable);
  - with several addresses (`agent.core_addresses`, ADR-0041): the last one that answered, then the others in parallel after 1 s or as soon as it fails; the backoff is then bounded to 10 s and the handshake to 4 s;
  - exponential backoff from 1 s to 60 s, with a **full jitter**: a delay drawn at random between zero and the bound, so that agents cut together do not come back together;
  - the sequence starts again from zero after a connection that stayed stable for 60 s;
  - as long as a session transcript waits for its resumption (grace, ADR-0016), the delay is brought back to 2 s at most: the grace is running;
  - the address of the core is resolved at each attempt;
  - the key and the certificate are **read again at each connection**, so that a renewed certificate serves from the next one;
  - the state is shared with the control plane: `ostena agent status` displays "connected (QUIC) for N s, RTT …" (or "(TCP)"; over TCP, the RTT is measured by the `PING` of the multiplexer) or "not connected, next attempt in N s (code: cause)", and the deadline of the certificate.
- **Start**: the names of the Ostena components are resolved **before** the link. In production, a name that cannot be found refuses the start (`CFG-P010`). The names are resolved again every 5 minutes; a failure keeps the previous addresses, and the union keeps the old addresses one period more. Without `tls_core_ca` (development), the link is not started and `status` says so.
- **State of the agent**: the key, the certificate and the anti-replay journal are on disk. The policy and the key set are pushed again by the core at each connection. The SSH sessions in progress survive a cut shorter than their grace (`[agent.ssh] reconnect_grace_secs`, 60 s by default): their transcript is kept on the agent, in memory and bounded, then resumed on the new connection; beyond that, they are cut (ADR-0016).

### Control messages v1

- **Format**: strict JSON (`deny_unknown_fields`), prefixed by its length on 4 bytes.
- **Sizes**: 64 KiB at most per message, 1 MiB for a policy. The length is checked before any allocation.

| Direction | Messages |
|---|---|
| agent → core | `hello`, `ping`, `pong`, `session_request`, `session_closed`, `reports_lost`, `renew`, `ssh_host_key`, `ssh_grant_request`, `vault_request` (ADR-0038), `assertion_request` (ADR-0047) |
| core → agent | `hello_ack`, `ping`, `pong`, `policy`, `key_set`, `session_params`, `session_refused`, `certificate`, `shutdown`, `ssh_trust`, `ssh_grant`, `login_revoked`, `session_deadline`, `report_ack`, `notice`, `vault_answer` (ADR-0038), `assertion_answer` (ADR-0047) |

**Term** (`term`, ADR-0041): the agent sends the highest one that it knows (0 if it knows none), the core answers with its own. The agent keeps it in `core.term`, beside `keyset.version` and written in the same way, before using the connection; it refuses a core that announces a lower one, or no longer any. Unreadable, this file refuses the start (`TUN-E015`). Only recovery: `ostena agent core-term reset`. An older agent does not send the field: the core then omits it from `hello_ack`, which an unknown field would make it refuse. An older core would refuse the `hello` of a more recent agent: the core is updated first, as always. An agent that knows a higher term is refused (`TUN-E031`): this core is no longer the active one.

**Version of the messages** (`messages`, ADR-0041): each announces the version of the messages that it understands, the agent in `hello`, the core in `hello_ack` (omitted if the agent did not send it). A peer that announces nothing counts as 0, that is, all the messages from before 2026-12-24. A message more recent than the peer is not sent (`TUN-E032`). The unknown fields of `hello` and `hello_ack` are ignored, so that these two messages can still evolve; everywhere else, an unknown field remains a violation. **Adding a message or a field**: raise `MESSAGES_VERSION` and say so in `Message::since`; a test that freezes the fields recalls it.

`target_probe` and `probe_report` (version 10, ADR-0054): the core asks the agent to try a target (`request_id`, protocol, host, port, expected identity, optional SSH account), the agent answers with the step where it stopped, what the target presented and its SSH public key. Four trials at a time per agent; beyond that, it answers `busy`. No session is opened.

`update_offer`, `update_chunk`, `update_status`, `update_fetch` and `update_progress` (version 12, ADR-0063): at each connection, the agent says its version, its series and whether it can update itself (`update_status`). The core offers it a signed file (`update_offer`), whose chunks the agent asks for one by one, 32 KiB at most (`update_fetch`, `update_chunk`): there is never more than one on the way, and a keystroke does not pass behind it. `update_progress` says the step reached, or the code of the refusal. The core serves only the file whose order it gave to this machine.

`session_closed` carries `report_id` and `closed_at`; `reports_lost` (number of reports discarded, first and last instant, `unreadable`) and `report_ack` serve the encrypted queue of the reports of the agent (ADR-0012, PR 11d).

The messages `ssh_*` and `login_revoked` are described below ("Native SSH access").

`notice` (milestone M3, R1) carries `banner`, the information notice of `[core.notice]`: the French text, then the English one if it differs, separated by an empty line. The core sends it at each connection, after the policy and before `ssh_trust`: as the agent processes the messages in order, its SSH server has the notice as soon as it has an identity. The last one received applies (`agent.notice_applied`), without a version: going back to an earlier notice weakens nothing. Check: 1 to 8,194 bytes, no control character apart from the end of line, no bidirectional or invisible mark. As for the messages added since v1, an agent older than the core refuses this unknown type (`TUN-E010`): agent and core are updated together.

**Any message received is an untrusted input.** Any invalid value closes the tunnel (`TUN-E010`), and another protocol version gives `TUN-E011`.

| Check | Rule |
|---|---|
| Texts | bounded, without a control character (they end in the logs) |
| Identifiers | canonical UUIDs |
| Grant | valid text form |
| Key set | 16 keys at most, `kid` consistent with the key, no duplicate `kid`, key on the curve |
| Policy | compiled as in production: no exception to the floor, no unjustified weakening |
| Session host | syntax checked, then checked again by `ostena-scope` before the connection |

**The local configuration is a ceiling** (`ostena_tunnel::gateway`). The effective policy is the intersection of the local policy (`[agent.scope]`) and of that of the core, plus the infrastructure floor. **If the local policy is empty, nothing passes, whatever the core pushes.** A compromised core cannot widen the scope of a gateway.

**What the core pushes**:
- **Policy** (`policy`): it must name the group of the agent (`TUN-E028` otherwise), and must compile in production on the agent (`TUN-E028`). A target passes only if the local policy and that of the core both authorise it; the Ostena components resolved by the agent (`CFG-P010`) are added to both. **As long as the core has not pushed a policy, nothing passes** (`TUN-E026`). A version lower than the one applied is refused (`TUN-E025`); the same version is ignored. A refusal leaves the previous policy in place.
- **Grant keys** (`key_set`): the set pushed replaces the previous one; an absent key is removed. **Its version never goes back** (`TUN-E024`), even after a restart of the agent: the last version accepted is written in `keyset.version`, beside the anti-replay journal, **before** being used. The file is created with its final permissions (0600, or a protected ACL reserved for the account of the agent), synchronised, then renamed over the old one (atomic write). If it cannot be written, the set is refused. If it exists but is unreadable, the agent refuses to start (`TUN-E015`): the protection could no longer be guaranteed. The recovery is explicit: `ostena agent keyset-state repair`, with the agent stopped and after confirmation, keeps the original (`.corrupt-<timestamp>`), logs `keyset_state.repaired` and resets the state. The agent then accepts the version pushed at the next connection (`agent.keyset_applied` with `initial`), then none lower: it is the only window where going back is not prevented, hence the confirmation and the instruction to note the version on the core first. After a restart, the agent has no keys as long as the core has not sent a version at least equal.

**Opening of a session** (`Gateway::open_session`):
1. neither policy nor keys pushed: refusal (`TUN-E026`);
2. the agent verifies the grant with the keys pushed and **consumes its jti in its own journal** (`GRT-E…`);
3. it sends `session_request`; the core verifies the grant again and **consumes the jti in its own register**: a grant replayed on another gateway of the same group is refused by the core (`session_refused`, `GRT-E010`);
4. without an answer within 5 s: `TUN-E027`;
5. the answer `session_params` must match the grant (protocol, duration at most that of the grant), otherwise `TUN-E010`;
6. the host answered is resolved once and pinned by the local scope control, then each address is checked by the policy of the core (`SCP-E…`).

Events: `agent.policy_applied`, `agent.policy_refused` (code), `agent.keyset_applied`, `agent.keyset_refused` (code), `agent.session_granted`, `agent.session_refused` (code of the core), `agent.session_answer_unexpected`; recovery of the state: `keyset_state.repaired`, `keyset_state.repair_failed`.

### Native SSH access (decided on 2026-11-15, milestone M1, PR 4)

The path is that of ADR-0010; the tunnel carries five more messages. No field name contains `key`: the masking rule of the logs (`ostena_common::logging`) would erase them.

| Message | Direction | Content | Checks (otherwise `TUN-E010`) |
|---|---|---|---|
| `ssh_host_key` | agent → core | `p256_public` (uncompressed SEC1 point, base64url), `proof` | point on the curve; `proof` signature of 64 bytes |
| `ssh_grant_request` | agent → core | `request_id`, `subject`, `login_session`, `certificate_sha256`, `account`, `resource`, `client_address` | canonical UUIDs, 64 lower-case hexadecimal digits, account of 1 to 256 bytes without a control character nor a space at the edges, resource `[a-z0-9][a-z0-9.-]{0,62}`, `ip:port` |
| `ssh_trust` | core → agent | `version`, `user_ca_p256_public` (1 to 4), `host_ca_p256_public` (1 to 4, required), optional `host_certificate` | non-null version, authorities of each kind on the curve and distinct, host certificate of the frozen type of at most 4096 bytes |
| `ssh_grant` | core → agent | `request_id`, `grant` | text form of the grant |
| `login_revoked` | core → agent | `login_session` | canonical UUID |
| `session_deadline` | core → agent | `session_id`, `deadline_secs`, `code` | canonical UUID; `deadline_secs` from 0 (access refused: cut after the warning of the agent) to 43,200, relative to the reception; `code` among `POL-E001`, `POL-E002`, `POL-E003`, `POL-E007` (ADR-0031, section 6) |

`session_params` gains `account` and `target_p256_public` (pinned host key of the target): **both required when the protocol is SSH**, refused for the other protocols (`TUN-E010`).

**Proof of possession of the host key.** On the model of `renew`: signature by the SSH host key of the agent of `"ostena-ssh-host-key-v1\0"` ‖ SHA-256 of the certificate of the current tunnel ‖ the key (`ostena_tunnel::ssh`). The core verifies it (`TUN-E022`) before certifying the key and sending the host certificate back in `ssh_trust`.

**SSH trust** (`GatewayState::apply_ssh_trust`): the version does not go back (`TUN-E030`, the previous trust stays); the same push repeated is ignored, but the same version with another content is refused (`TUN-E030`). It is published to the SSH server of the agent, which verifies the host certificate before using it, **including its signature by one of the host authorities pushed** (`SSH-E018`, ADR-0010). The authorities are lists to allow a rotation.

**Opening of an SSH session** (`Gateway::open_ssh_session`):
1. no policy, keys or SSH trust pushed: refusal (`TUN-E026`);
2. the agent sends `ssh_grant_request`; without an answer within 5 s: `TUN-E027`; a refusal of the core comes back as `session_refused` with its code;
3. the agent verifies the grant and consumes its jti in its journal, then requires the subject of the certificate, the SSH protocol and the **binding** to the sign-in session and to the account requested (format v2, ADR-0004) (`TUN-E010`): a grant that does not match is therefore burnt;
4. the common path follows: `session_request`, jti consumed by the core, `session_params`;
5. the answer must carry the account requested and the host key of the target (`TUN-E010`), then the target is pinned by the scope control.

`login_revoked` is broadcast to the SSH server, which cuts the sessions of this sign-in session.

Events: `agent.ssh_trust_applied`, `agent.ssh_trust_refused` (code), `agent.login_revoked`.

The test core (`ostena_tunnel::testing`) answers `ssh_grant_request` from an inventory of named resources (with settings to misbehave: other subject, other protocol, other account, binding to another account, host key absent), records the host keys received and pushes the trust of its own user and host authorities. The real core processes them since PR 5b of milestone M1 (ADR-0014): decision from its inventory, host certificate, pushes of the SSH trust and broadcast of `login_revoked`, including at the reconnection of an agent for the sign-in sessions revoked and not yet expired for which it received a grant.

### Enrolment, renewal, revocation

**The token** (`EnrollmentService::issue_token`):
- issued by the core for a group of gateways;
- an identifier of 128 bits and a secret of 256 bits; the core keeps only the SHA-256 of the secret, compared in constant time;
- valid 15 min by default, 1 h at most;
- text form `ostena-enroll-v1.<id>.<secret>` (base64url), handed to the agent through a file or through the standard input, never as an argument.

**The enrolment listener**:
- separate port (`agent.enrollment_address`, by default the host of the core on port 8444), in TLS 1.3 with the server certificate signed by the root, without a client certificate;
- **closed by default**: it is bound when a token is issued, and closed as soon as no valid token remains (all used or expired; a task watches the closest deadline);
- it serves **only** the enrolment protocol:
  - another ALPN fails at the TLS handshake (`TUN-E008`);
  - any message other than a well-formed request receives `refused` with `TUN-E010`.

These three behaviours are tested.

**The protocol**, on a stream opened by the core (strict JSON, 16 KiB at most):
1. the core sends `challenge`: 32 random bytes;
2. the agent, which has generated its ECDSA P-256 key and has already written it on disk (file in `0600`), sends `request`: identifier and secret of the token (protected by TLS), group of its configuration, public key, and a **proof of possession**. The latter is a signature by the new key over: a domain prefix, the challenge, the identifier of the token, the group, the public key, and the SHA-256 of the certificate of the core seen by the agent (channel binding);
3. the core checks everything, in this order, and **under a same lock**:

   | Check | Refusal |
   |---|---|
   | known token and exact secret | `TUN-E018` |
   | token not used | `TUN-E020` |
   | token not expired | `TUN-E019` |
   | group of the token equal to that of the request | `TUN-E021` |
   | valid proof of possession | `TUN-E022` |

   Then it **consumes the token before issuing**.

   A group error does not consume the token: it is a configuration error of the agent, which the operator corrects before starting again. On the other hand:
   - **each failure on a known token counts, whatever the reason** (wrong secret, expired, other group, invalid proof). At the **third**, the token is **burnt** for good (`TUN-E023`), even for the right group;
   - a token presented for another group, an invalid proof of possession or a burnt token emit the security event **`tunnel.enrollment_suspicious`**: address of the caller, group requested, identifier of the token, number of failures and code. **Never the secret.**
4. the core answers `accepted`: the certificate (30 days, SAN `urn:ostena:gateway-group:<uuid>` and `urn:ostena:agent:<uuid>`), the identifier of the agent and the validity. The agent checks that the certificate does carry its public key.

No PKCS#10, hence no ASN.1 parser exposed on the core side.

**`ostena agent enroll --config … --token-file <file|->`**:
- reads the configuration without requiring the key nor the certificate;
- refuses if one of them already exists;
- writes the key before any exchange. If the enrolment fails, the key stays: a **key without a certificate** is reused at the next attempt (or created again if it is unreadable), so that a new attempt is never blocked. A key accompanied by a certificate is never overwritten;
- then writes the certificate.

**The renewal**, at 2/3 of the validity, through the tunnel:
- the agent generates a **new key** and sends `renew`: the public key and a signature by this key over a domain prefix, the SHA-256 of the certificate of the current tunnel and the public key;
- the core verifies the proof (`TUN-E022`), issues a certificate for the same agent and the same group, records it, and answers `certificate` with the validity. The agent thus plans the next renewal without parsing X.509;
- the old certificate stays valid until its expiry, unless revoked.

**On the agent side, the renewal is automatic**:
- the agent reads the validity of its certificate (minimal DER reading, `pki::certificate_validity`) and arms a deadline at 2/3;
- at the deadline, it sends `renew` with a new key;
- on reception of `certificate`, it checks that the certificate does carry its new key;
- it creates `agent.key.new` **with its final permissions before writing anything there** (`ostena-platform::private_file`): mode `0600` passed at the creation under Linux; under Windows, a protected security descriptor (without inheritance) passed to `CreateFileW`: SYSTEM and Administrators in full control, the account of the agent in read and delete;
- it writes `agent.crt.new`, then renames the key, then the certificate. The renaming replaces the old key, which disappears from the disk;
- as soon as no session channel is open, it closes the connection and reconnects at once with the new identity, without a waiting delay. A session in progress is never cut for that.

**The old key in memory.** The key read on disk is kept only for the time needed to build the TLS configuration (`SecretBytes`, erased at the release). It then lives only in the TLS state of the connection in progress (aws-lc erases the keys that it releases). The reconnection that follows the renewal releases it: without an open session, it is immediate; with open sessions, it is at the closing of the last one.

**The identity lives in the state folder** (`/var/lib/ostena`, `C:ProgramDataOstenastate`): it is the only folder where the service can write (`ProtectSystem=strict` under Linux; read-only on the configuration folder under Windows). `ostena agent install` gives the service, under Windows, the read and the deletion on the key (`(R,D)`), so that a renewal can replace it. At start, if the folder of the key or of the certificate is not writable, the agent reports it at once (`agent.renewal_impossible`), rather than at the renewal, twenty days later.

**Late renewal.** A watch, independent of the connection, reads the validity of the certificate on disk again every hour. From **90%** of the validity without a successful renewal:
- `ostena agent status` displays a warning;
- the agent emits `tunnel.renewal_overdue` (deadline, seconds remaining), **repeated every hour** until the renewal.

The clock is injectable (`link::Clock`): the tests that depend on time use a simulated clock and the suspended time of Tokio, without a tolerance margin.

**Renewal interrupted** by a stop of the agent, handled at the next connection, before reading the identity:
- `agent.key.new` still present: the renamings had not started, the current pair is consistent; the `.new` files are deleted and the renewal will be requested again;
- only `agent.crt.new` remains: the key was renamed; the certificate is renamed in its turn.

**The revocation**:
- it is a status in the register, checked at each handshake (`TUN-E005`);
- the core **closes at once the tunnels open** under this certificate, with the code `TUN-E005`, which the agent receives as such.

**Events**:
- on the core side: `enroll.token_issued`, `enroll.listener_opened`, `enroll.listener_closed`, `enroll.accepted` (agent, group, fingerprint), `enroll.refused` (code), `tunnel.enrollment_suspicious` (security);
- on the agent side: `agent.enrolled`.

### Key of the CA of the core (decided on 2026-11-11)

**1. Two-level hierarchy, separate roles:**

| | Offline root | Online issuing CA |
|---|---|---|
| Algorithm, duration | ECDSA P-256, 10 years | ECDSA P-256, 1 year |
| Where the key lives | offline: two sealed copies on two media, then HSM | on the core |
| What it signs | the issuing CA and the **server certificate of the core** (1 year), during a ceremony | **only the agent certificates** |
| Constraints | `pathLen 1` | `pathLen 0`, EKU clientAuth only, name constraints excluding **all the DNS names and all the IP addresses** |
| Who trusts it | the agents (they pin it) | the core, for the client certificates |

**Deviation from the initial request.** An X.509 name constraint restricting the SANs to `urn:ostena:agent` and `urn:ostena:gateway-group` is impossible:
- RFC 5280 § 4.2.1.10: the URI constraints bear only on the host part, and a URI without a host (which is the case of a URN) must make the certificate be **rejected**;
- webpki does not handle this type of constraint.

The restriction is therefore ensured otherwise:
- the DNS and IP exclusion constraints prevent the issuing CA from producing a server certificate valid for anyone (tested);
- the issuing code (`IssuingAuthority::issue_agent`) accepts only identifiers in lower case, digits and hyphens;
- the register of the core accepts only the certificates that it has issued.

**Consequence: the compromise of the issuing CA makes it possible only to forge agent certificates**, and these are refused by the register (unknown fingerprint, `TUN-E006`). It does not make it possible to impersonate the core to the agents: they accept only a certificate signed directly by the root (`TUN-E017`).

**2. Storage on the core** (Linux):
- PKCS#8 key in `/var/lib/ostena/ca/issuing.key`;
- folder in `0700` and file in `0600`, owned by the account of the service of the core;
- certificate in `/etc/ostena/ca/issuing.pem`;
- server certificate and its key beside it (`server.pem`, `server.key`), with the same permissions and the same protection at rest.

**3. Protection at rest, bound to the TPM 2.0, while waiting for the HSM**:
- the key is **never in clear on disk**: it is encrypted with `systemd-creds encrypt --with-key=tpm2` (or `host+tpm2`) and loaded by the unit of the core with `LoadCredentialEncrypted=`;
- systemd decrypts it at start in `$CREDENTIALS_DIRECTORY` (unswapped ramfs, readable by the service only); the core reads it in a `Secret`;
- **in production, an encryption without a TPM 2.0 is refused**: the core does not start, unless there is an explicit waiver.

  On the model of `allow_short_names`, the waiver requires:
  - a justification of at least 20 characters;
  - a deadline of at most one year;
  - a logging at each start.

  Once the deadline has passed, the refusal comes back.

**4. Production rules** (implemented with the work package of the core, which has no configuration yet):
- **`CFG-P011`**: key of a CA or of the server readable beyond the account of the service, or folder modifiable by another account;
- **`CFG-P012`**: key of a CA or of the server loaded in clear from a file, instead of an encrypted systemd credential or, later, of an HSM;
- **`CFG-P013`**: credential not bound to the TPM 2.0 without a valid waiver (justification of at least 20 characters, deadline of at most one year).

In development, the three are logged and accepted.

**5. Ceremony** (`ostena ca`, procedure in `docs/exploitation/ceremonie-racine.md`):
- **On the isolated machine**, `ostena ca root init --name … --out <medium A> --out <medium B>`:
  - draws the root key and a **secret of 256 bits**, which seals the key (see ADR-0009). The root lives 10 years, hence beyond 2030: 256 bits respect the post-quantum recommendation of PG-083 v3.00 (`RecoPQTailleCléSym`, § 2.1.1: at least 192 bits) and align with AES-256;
  - splits this secret into **three shares of which any two are enough** (Shamir 2-of-3 sharing), one per custodian: the loss of an envelope does not make the root unrecoverable, and no custodian alone can open it again;
  - displays the shares only once, each in 56 base32 characters (identifier, 32 bytes of value, CRC-16); the CRC-16 detects any error on one character;
  - writes on each medium `root.pem`, `root.name` and `root.key.sealed`.
- **On the core**, `ostena ca key new` generates each key (issuing CA, server). Only the public key is carried to the ceremony.
- **At the ceremony**, `ostena ca issuing sign` and `ostena ca server sign` certify these public keys with the root. Two shares are read on the standard input.
- **Lost envelope or change of custodian**: `ostena ca root reseal` opens the root again with two shares and seals it under a new secret, in three new shares, on fresh media. The old media and envelopes are then destroyed.
- Nothing is ever overwritten.

**Implementation of the sharing: `vsss-rs`** (Apache-2.0 or MIT), used in `ostena-crypto` only.
- Its authors mention security audits funded by two industrial users. It is in production at several of them, and offers a byte-by-byte sharing over GF(256).
- Rejected:
  - `sharks`: abandoned since 2021, with a bias corrected only in its fork;
  - `blahaj`, that fork: not audited;
  - `shamirsecretsharing`: older C binding, which pulls `rand` 0.8 as a duplicate;
  - `gf256`: its author presents it as educational.
- `vsss-rs` adds only small crates without a duplicate version (`ff`, `subtle`, `rand_core`, `typenum`, `generic-array`, `hybrid-array`).
- **The randomness of the coefficients comes from `aws-lc-rs`**: it is drawn in advance by `ostena-crypto`, then served to `vsss-rs`.

**6. Yearly rotation** (at 2/3 of the validity), in a single ceremony:
1. on the core, generate the new keys of the issuing CA and of the server;
2. have them certified by the root;
3. install the new server certificate. The agents accept it as it is: they pin the root;
4. install the new issuing CA: the core issues with it and accepts both issuing CAs during the overlap;
5. the agent certificates (30 days) migrate by themselves at the renewal;
6. after 30 days plus a margin, remove the old issuing CA.

**7. Compromise of the issuing CA**:
- **limited reach**: only agent certificates can be forged, and the register refuses those that it has not issued;
- **response**: the CA is removed from the set accepted by the core (the tunnels that depend on it are closed), a new one is certified by the root, and the agents enrol again with a new token.

**Compromise of the server certificate**: a ceremony is needed to certify a new one, then revoke it. The agent has no revocation list: until the expiry of the old certificate (1 year at most), an attacker who has stolen its key can impersonate the core on the network. **This limit is accepted in v1.** It is recorded in the [points to settle](../points-a-trancher.md) of work package L15, with its two leads: a revocation list distributed to the agents, or shorter server certificates.

**8. Rotation of the root** (10 years, or in case of a compromise): the new root must be deposited on each agent (`tls_core_ca`), following a documented procedure. A future control message could push it, signed by the old root.

**9. HSM**: the issuing CA and the root will move to PKCS#11. The signature interface of `ostena-crypto::pki` is designed for a non-exportable key.

**Alternative rejected**: a single online CA. Its compromise would make it possible to impersonate the core, and its rotation imposes redeploying the CA on all the agents.

### Codes

| Code | Error |
|---|---|
| `TUN-E001` | group `SecP256r1MLKEM768` not negotiated |
| `TUN-E002` | suite or version not negotiated |
| `TUN-E003` | unknown CA, or issuer with the name of the CA but with another key |
| `TUN-E004` | certificate expired or not valid yet |
| `TUN-E005` | agent revoked |
| `TUN-E006` | agent unknown to the register |
| `TUN-E007` | no client certificate |
| `TUN-E008` | ALPN |
| `TUN-E009` | name of the core |
| `TUN-E010` | protocol violation |
| `TUN-E011` | version |
| `TUN-E012` | heartbeat |
| `TUN-E013` | connection lost |
| `TUN-E014` | local error |
| `TUN-E015` | configuration |
| `TUN-E016` | other handshake failure |
| `TUN-E017` | certificate of the core not signed directly by the pinned root |
| `TUN-E018` | enrolment token unknown or wrong |
| `TUN-E019` | enrolment token expired |
| `TUN-E020` | enrolment token already used |
| `TUN-E021` | token issued for another group |
| `TUN-E022` | invalid proof of possession |
| `TUN-E023` | token burnt after three failures |
| `TUN-E024` | key set of a version lower than the last one accepted, even before a restart |
| `TUN-E025` | policy of a version lower than the one applied |
| `TUN-E026` | session refused: the core has not pushed a policy or keys yet |
| `TUN-E027` | the core did not answer the session request |
| `TUN-E028` | policy of the core refused (other group, or does not compile in production) |
| `TUN-E029` | register of the agents (or token store) of the core unreadable: refusal rather than an outdated copy (ADR-0011) |
| `TUN-E030` | SSH trust pushed by the core refused (version lower than the one applied, or same version with another content) |
| `TUN-E031` | term of the core lower than the one that the agent knows: this core is no longer the active node (ADR-0041) |
| `TUN-E032` | message not sent: the peer is too old to understand it (ADR-0041) |

Events: `tunnel.connected` (with the transport), `tunnel.refused`, `tunnel.message_refused`, `tunnel.accept_failed` (TCP listener of the core); on the agent side: `tunnel.fallback` (warning: fallback to TCP, and why), `agent.core_connected` (address, term), `agent.core_address_failed` (address, code), `agent.core_term_kept` (new term), `agent.core_disconnected` (code, delay before the next attempt), `agent.core_link_disabled`, `agent.renewal_requested`, `agent.certificate_renewed`, `agent.renewal_failed`, `agent.infrastructure_refreshed`, `agent.infrastructure_unresolved`, `agent.identity_rotated`, `agent.renewal_impossible`, `tunnel.renewal_overdue` (warning, repeated every hour).

## Consequences

- **Added latency** measured by `cargo bench -p ostena-tunnel` (round trip of 64 bytes on an interactive channel, compared with TCP on the loopback): **22 µs at p99 under Windows 11** and **140 µs at p99 under Linux in a Docker container** (WSL2 virtual machine, noisier), for an indicative objective of 1 ms. The bench is displayed in CI without a blocking threshold (ADR-0005).
- **Latency of the TCP fallback**, same bench (case `round_trip_64_tcp`), on 2026-11-26 under Linux (shared machine with 4 cores, loopback): **81 µs added at p99** (20 µs at p50), against **21 µs** (14 µs at p50) for QUIC on the same machine. The fallback remains far below the objective of 1 ms; the difference comes mostly from the writing task and from the TLS encryption by batch. On a network with losses, TCP adds in addition the head-of-line blocking between streams, which the loopback bench does not measure.
- **The test core** is behind the feature `testing`. `cargo xtask check-release` fails if it is enabled in the release binary or if the binary contains its marker; the build jobs check it.
- **TCP fallback**: `tokio-rustls` (already linked in the core and in the agent for the sign-in API, ADR-0015) is authorised in `ostena-tunnel`; it only carries the configuration of `ostena-crypto::tls`. No new crate. The firewall of the core must open port 8443 in TCP in addition to UDP.
- **New dependency**: `quinn`, with `quinn-proto`, `quinn-udp`, `socket2` and `rand` (connection identifiers, nothing cryptographic). `deny.toml` reserves `quinn` for `ostena-tunnel`.
- **wasm32 target removed from `cargo deny`**: `quinn-proto` depends on `ring` under wasm32. `ostena-frame`, the only wasm crate, has no dependency. This target will have to be put back, targeted, with `ostena-web-client`.
- **Windows Server 2016**: the old UDP stack is not covered in CI. The trial S5 checks the QUIC tunnel and the TCP fallback (installation sheet, work package L2, PR 6).
