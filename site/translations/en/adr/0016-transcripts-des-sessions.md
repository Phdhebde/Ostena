<!-- source: b53edc382979 -->
# ADR-0016: Session transcripts

- **Status**: Accepted, implemented (milestone M1, PR 8): format of the stream, asciicast writer, cryptographic primitives, capture by the agent, reception, storage and sealing by the core, offline verification.
- **Date**: 2026-11-25
- **Amendment**: 2026-12-07, milestone M3 (GDPR work package, R2): keyed fingerprint of the unknown identifiers in `login.refused`, under the key of the commands, and `ostena audit hmac` for the audit role (section "Amendment of 2026-12-07")
- **Amendment**: 2026-12-24, milestone M4 (PR 13b and 13c, ADR-0041): a recording continues in a new file after the stop of the core; a full buffer freezes the session instead of cutting it (section "Amendment of 2026-12-24")
- **Revision**: 2026-12-24, milestone M4 (PR 13a, ADR-0041): with a pair of nodes, the core acknowledges to the agent only what is written on both nodes, and the purge waits for both removals; `REC-E005` also seals, on the promoted node, the transcripts in progress at the loss of the active one
- **Revision**: 2026-12-23, milestone M3 (F-09): note 24 `file-digest`, size and SHA-256 of the transferred files (ADR-0010)
- **Revision**: 2026-12-22, milestone M3 (PR 14a): replay of the transcripts in the portal (section "Replay in the portal")
- **Revision**: 2026-12-07, milestone M3 (GDPR work package, R5b, ADR-0035): transcripts encrypted at rest by the core (AES-256-GCM by chunks, one key per recording wrapped by `core.ssh.recording_key`); the seal covers the encrypted file, still verifiable without a key
- **Revision**: 2026-11-27, milestone M2 (PR 11a): append-only then immutable files (ADR-0012, `REC-E006`)
- **Revision**: 2026-11-26, milestone M2 (PR 2c): reconnection grace. Application acknowledgements of the core, bounded buffer on the agent, resumption of the stream on the new connection, deferred sealing; the failure closed is kept beyond the grace or the buffer.
- **Revision**: 2026-11-26, note frame (type 6): transfers, operations on files, redirections and refused requests, as markers in the asciicast (milestone M2, PR 4a)
- **Revision**: 2026-11-25, security review: session cut when the core no longer reads, writing outside the async workers, limit of the stream refusals, `AUD-E019`, `AUD-E020`, `AUD-W007`, `AUD-W008`, `CFG-P016`, fingerprint of the command in the seal with the identifier of its key, end of command recorded, bidirectional characters escaped, bound of what can be shown without being recorded

## Context

Strong traceability is a primary requirement of the bastion: an auditor must be able to see again what a session showed, and prove that the trace was not retouched. ADR-0010 provides for the SSH driver to write a transcript and to transmit it to the core; ADR-0012 provides the audit chain and its offline verifier.

Constraints:

- **the agent holds nothing**: no database, no lasting trace;
- the core receives the transcript from an agent, an untrusted input: strict, bounded, *fuzzable* decoder;
- the trace must be verified offline, without a secret;
- a command line can contain a secret: its simple fingerprint (`ssh.exec`, ADR-0010) can be found by dictionary.

## Decision

### What is recorded

The outputs of the target (standard and error) and the size changes of the window, with the terminal type and the command of an `exec`, and the end of the shell or of the command as the target announces it (`exit-status` or `exit-signal`). **Not the keystrokes** at milestone M1.

### Format: asciicast v2, written by the core

The stored file is an **asciicast v2**, readable by the common players. It is written by the core, in a **deterministic** way: the same events give the same bytes, hence the same SHA-256.

- **Header**, keys in this order: `version` (2), `width`, `height` (80 × 24 without a terminal), `timestamp` (Unix seconds, clock of the agent), `command` (an `exec` only), `title` (`ostena <session>`), `env` (`TERM`, with a terminal only).
- **Events**: `[t, "o", text]` for an output, `[t, "r", "COLSxROWS"]` for a size change, a marker `[t, "m", "exit-status N"]` or `[t, "m", "exit-signal NAME"]` (followed by ` core-dumped` if the target indicates it) for the end of the shell or of the command; `t` in seconds, six decimals, since the start of the session (monotonic clock of the agent).
- **UTF-8**: decoded from one event to the next (a cut sequence waits for the rest). Each invalid sequence becomes U+FFFD and is **counted**; the number is sealed with the transcript. It is an accepted loss: a terminal displays U+FFFD anyway.
- **Escaping**: no control character in the file apart from the ends of line. C0, DEL and C1 are written `\uXXXX`, escape sequences of the session included: displaying the file in a terminal does not alter it. The bidirectional format characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are escaped likewise, in the command as in the outputs: they could make one command read as another. An asciicast player replays the session.
- **Risk of the replay**: a player that replays the transcript in a real terminal executes there the escape sequences of the session, as the session did (window title, clipboard, even responses injected by some emulators). A transcript is replayed in an isolated player (browser, disposable terminal), not in the terminal of an administrator.

Alternative rejected: an exact binary format from which the asciicast would be derived. It keeps the invalid bytes, but doubles the formats and separates what is sealed from what is read.

### Stream from the agent to the core

The agent captures the events and sends them as the session goes, on a stream of the tunnel (class `Recording`, ADR-0008), after the channel header of 18 bytes and a **preamble** of 4 bytes: `type u8 ‖ 0 u8 ‖ grace in seconds u16`. The type is 1 for a new transcript, which announces the grace of the agent (300 s at most, a greater value is brought back to 300), and 2 for the resumption of a transcript already started (grace at 0). The stream is then a sequence of frames, big-endian integers:

| Size | Field |
|---|---|
| 1 | type: 1 start, 2 output, 3 size, 4 end, 5 end of command, 6 note |
| 8 | time, in microseconds since the start |
| 4 | length of the payload |
| n | payload |

Payloads: start `cols u16 ‖ rows u16 ‖ start in Unix ms u64 ‖ length of the terminal type u8 ‖ type ‖ command present u8 (0 or 1) ‖ command` (until the end of the payload); output: the bytes; size `cols u16 ‖ rows u16`; end `reason u8 ‖ output bytes u64`; end of command `1 ‖ code u32` (`exit-status`) or `2 ‖ core u8 (0 or 1) ‖ signal name` (`exit-signal`, 1 to 32 printable ASCII characters, `KILL` and not `SIGKILL`); note `kind u8 ‖ text`.

**Notes** (milestone M2, PR 4a, ADR-0010): what the agent observes outside the outputs. Kinds: 1 transfer (protocol), 2 refusal (function and detail), 3 redirection (function and destination), printable ASCII text of 256 bytes at most; 16 read, 17 write, 18 deletion, 19 renaming, 20 folder creation, 21 folder deletion, 22 change of attributes, 23 link, text: a path (two, separated by a null byte, for the renaming and the link), 4,096 bytes at most each, without a null byte elsewhere. An unknown kind is refused. Kind 24 (milestone M3): file closed, text `<direction> <state> bytes=N [reason=…] [hashed=N] [sha256=…]` (printable ASCII, 256 bytes at most), a null byte, then the path; or the first part alone when the agent does not see the files (`rsync`). The path comes last: a file name cannot pass itself off as a fingerprint. **Update the core before the agents**: an earlier core refuses this kind, and the transfer session is cut. A note comes after the start and before the end. The asciicast writer makes of it a marker `[t, "m", "file-rename /a -> /b"]` (name of the kind: `transfer`, `refused`, `forward`, `file-read`, `file-write`, `file-remove`, `file-rename`, `file-mkdir`, `file-rmdir`, `file-setstat`, `file-link`, `file-digest`), escaped like the rest.

**Return direction: acknowledgements of the core.** The core answers on the same stream with big-endian integers of 8 bytes: the cumulative number of transcript bytes (counted after the preamble, from one stream to the next) that it has written in the file, that is, handed to the kernel; the last acknowledgement follows the final synchronisation on the disk. On a resumption stream, the first integer is the resumption offset: the bytes that the core has received, partial frame included (it keeps the state of its decoder). An acknowledgement that goes back or that exceeds what the agent has sent is a violation: the session is cut.

**Strict decoder** (`ostena_recorder::wire::Decoder`), hence `encode(decode(b)) == b`:

- the start comes first, at time 0, only once; the end last, with the exact number of output bytes received; nothing after;
- the times never go back;
- at most one end of command, before the end; the agent records only the first one announced by the target, and records it before relaying it;
- bounds: output of 1 byte to 32 KiB (the agent splits beyond that), command of 32 KiB at most, terminal type of 64 printable ASCII characters at most, 1 to 10,000 columns or rows (0 and 0 without a terminal), frame of 32 KiB and 91 bytes at most;
- **limits of the core**: size (256 MiB of output by default) and duration (8 h 10 min): `REC-E003`;
- the decoder memorises at most one incomplete frame.

### Failure closed (decision of the maintainer of the project, 2026-11-25), with a bounded grace

**A session whose transcript can no longer be transmitted is cut.** An output is never shown to the user without having been handed to the agent for sending, and no recording data is lost in silence: what the core has not acknowledged is either sent later, or counted in the error that cuts the session, and the core then seals the incomplete transcript.

At milestone M1, the loss of the stream cut the sessions at once, including at the cut of the tunnel. Milestone M2 adds a **reconnection grace**: during a cut shorter than the grace, the session continues and its transcript is kept on the agent, in memory, until it is taken up again. Storing the transcript on the disk of the agent remains excluded.

Implementation:

- **agent** (`ostena_ssh::transcript`): at the opening of a shell or of an `exec`, the start frame goes in a bounded queue (2 frames, 64 KiB of output). Each output of the target enters it **before** being relayed to the user, and a full queue makes the relay wait (back-pressure, no loss). A wait of more than 15 s (`SEND_TIMEOUT`) cuts the session.
- **buffer and acknowledgements** (`ostena_tunnel::recording`): the sending task empties the queue in a **buffer of 1 MiB** (`BUFFER`) that it writes on the `Recording` stream. Each byte stays there until the acknowledgement of the core. When connected, a full buffer makes the queue wait (back-pressure). If the core, connected, acknowledges nothing for 15 s (`WRITE_TIMEOUT`), the agent resets the stream (code 2) and treats it as a cut.
- **grace**: `[agent.ssh] reconnect_grace_secs`, 60 s by default, from 0 to 300; 0 gives back the behaviour of milestone M1. When the stream is lost with its connection, the session continues and the outputs accumulate in the buffer. The agent waits for the link to come back: it then retries every 2 s at most (`URGENT_RETRY`), instead of the exponential delay that can rise to 60 s. It then opens a resumption stream and sends the buffer again from the offset that the core has received. The grace runs from the moment when the agent notices the loss (inactivity delay of the tunnel, 15 s by default). The renewal of the certificate, which reopens the connection, benefits from the same resumption.
- **cut of the session** (`SSH-E021`, `ssh.transcript_lost`, `agent.transcript_lost`), in each of these cases:
  - the grace is exceeded;
  - the buffer is full during the cut;
  - the core refuses the stream or the resumption (stream stopped or finished by the core);
  - an acknowledgement is invalid.

  The error says how many bytes the core has never acknowledged.
- **normal end**: the agent finishes the stream and waits 5 s at most for the core to acknowledge all the bytes, synchronised on the disk. That does **not** say that the core has sealed them: the seal is read in the audit chain (`transcript.sealed`).
- **SSH handler**: it never waits for the core. A size change is kept and recorded before the next output. The end of the transcript is awaited 40 s at most; the session permit and the report are always given back. The report (`session_closed`) goes through the encrypted queue of the agent, kept until the acknowledgement of the core, beyond the grace and a restart (ADR-0012, PR 11d).
- **interrupted opening**: if the agent cannot start a session that the core has opened (account or host key of the target different, `Recording` stream impossible to open), it sends its report at once (`session_closed`, reason "interrupted opening").
- **end reason** sealed: `closed`, `revoked`, `expired`, `shutdown` or `error` (transcript lost).

**Bound of what can be shown without being written by the core**: the buffer of the agent (1 MiB), plus the queue (2 frames of 32 KiB). The receive window of the transport no longer counts, since the agent releases a byte only on the application acknowledgement. In duration, it is the grace, plus the time to notice the cut. These bytes are never lost in silence: they are written after the resumption, or the session is cut, the number of lost bytes logged and the transcript sealed incomplete. This replaces the bound of milestone M1 (about 352 KiB or 15 s, without a count of what was lost).

### Reception and sealing by the core

- The core accepts a `Recording` stream only for an SSH session that is **open, of this agent** (`access_session`); otherwise, and for any other class of stream, it stops the stream (`transcript.refused`, `REC-E002`; `tunnel.channel_refused`) and the agent cuts the session. `transcript.refused` is of protective class (ADR-0012). The refusals are limited per agent (8 in a row, then one every 15 s, `rate::Limiter`): beyond that, the tunnel of the agent is closed and a single aggregated log `tunnel.streams_limited` replaces one event per refusal.
- The file `<session>.cast` is created in `[core.ssh] transcripts_dir` (exclusive creation, mode 0600, directory 0700), then the directory is synchronised on the disk. A row `session_transcript` (migration 0005) goes from `recording` to `sealed` or `incomplete`. At start, this directory must belong to root or to the account of the service, without any permission for the group nor the others; as long as it does not exist, its parent must be modifiable by nobody else (`CFG-P016`, refused in production).
- **Acknowledgements**: the writer publishes, after each flush of its buffer in the file, the offset of the last complete frame written; the reading side sends it to the agent. The last acknowledgement leaves after the final synchronisation and the switch to read-only, before the sealing.
- **Sealing deferred during the grace**: if the stream is lost with its connection, or reset by the agent for lack of an acknowledgement (code 2), the core does not seal. It keeps the decoder, the open file and the counters, and waits for a resumption stream during the grace announced by the agent plus 30 s (`RESUME_MARGIN`). This margin covers the difference between the instant when the core and the one when the agent notice the cut. A resumption stream is accepted only for a transcript being recorded by this core and coming from the same agent; otherwise it is refused (`REC-E002`, `transcript.refused`) and the agent cuts the session. A resumption stream that arrives while the old one still seems alive replaces it (the old one is stopped, code 3). Once the delay has passed, the transcript is sealed incomplete (`REC-E005`), as before. Events: `transcript.interrupted`, `transcript.resumed` (log).
- **Writing outside the async workers**: the reading of the QUIC stream remains asynchronous; the frames go through a bounded queue (16 frames) to a dedicated writer (`spawn_blocking`), which writes the file, synchronises it and seals it. A slow disk blocks no worker of the runtime.
- At the start frame of an `exec`, the core records `access.ssh_exec`: length of the command and HMAC (below), never the text.
- A malformed stream, a limit exceeded or an impossible write stops the stream: the transcript is sealed incomplete with its code (`REC-E001`, `REC-E003`, `REC-E004`) and the session is cut by the agent.
- **Seal of a file after a write error**: the core measures the real file on the disk (size, SHA-256) and seals this measurement, never what it thought it had written; an absent file is sealed without a fingerprint nor a size. If the measurement itself fails, nothing is sealed: the row stays `recording` (`transcript.seal_failed`, error level) and the recovery of the next start seals it.
- **Sealing**: at the end of the stream, the file is synchronised on the disk, read-only (0400) from its creation, and made immutable (`core.audit.worm`, ADR-0012); its SHA-256, its size, the number of events, of output bytes and of invalid UTF-8 sequences, the end reason and the code if any are written in the row and in the audit record `transcript.sealed`, in a same transaction. A stream cut without an end frame is sealed incomplete (`REC-E005`).
- **Recovery**: at start, the rows still `recording` (core stopped during a session) are sealed incomplete, `REC-E005`, on the content present in the file; the log shows `transcript.recovered`.
- **No SSH without a transcript**: with `[core.ssh]`, `transcripts_dir` and `command_mac_key` are mandatory; otherwise, the configuration is refused, and the core refuses to start (`REC-E002`).

### Offline verification

`ostena audit verify --transcripts <directory>` compares each transcript sealed in a verified export with the file of the directory, without a secret: absent `AUD-E017`, modified (size or SHA-256) `AUD-E018`, `.cast` file without a seal `AUD-W005`, transcript sealed incomplete `AUD-W006`. Only the `.cast` files of the directory are read.

The verifier also checks the seals themselves and their coverage:

- a `transcript.sealed` with absent or malformed fields, or a second seal for the same session, is an error (`AUD-E020`), with or without `--transcripts`;
- with `--transcripts`, any SSH `access.session_opened` of the export without a `transcript.sealed` is an error (`AUD-E019`) as soon as the session should have ended (opening plus maximum duration plus 5 min, before the instant of the export); before, it is a warning (`AUD-W007`, session perhaps still open);
- with `--transcripts`, a seal later than the last signed head gives a warning for its transcript (`AUD-W008`): the record could still be changed with its file.

### Fingerprint of the command: HMAC-SHA-256 computed by the core

The agent now logs only the length of a command. The core, which receives the command in the start of the transcript, records a **keyed hash** of it: HMAC-SHA-256 under a 256-bit key specific to the core, of single purpose, through `ostena_crypto::hmac`. Only the one who holds the key verifies that a given command was launched; an offline auditor reads the command in the sealed transcript.

- Authenticated message: `ostena/ssh-exec/v1\0 ‖ session identifier (16 bytes) ‖ command`; the same command in two sessions gives two fingerprints.
- Key: 32 random bytes, `ostena ca key new-mac --out <file>` (mode 0600, never overwritten), referenced by `[core.ssh] command_mac_key` like the other keys of the core (systemd credential or file). A null key or one of the wrong size is refused at start.
- The fingerprint is in the event `access.ssh_exec`, in the row `session_transcript` and in the seal `transcript.sealed`, with its length and the **identifier of the key** (`kid`): the first 16 hexadecimal digits of `HMAC(key, "ostena/ssh-exec/key-id/v1\0")`. It designates the key without revealing it: after a rotation, one knows under which key to compute a fingerprint again.

### Replay in the portal (milestone M3, PR 14a)

The page "My sessions" opens the player of a sealed transcript, complete or not, through the route of the recordings (`GET /api/v1/access-sessions/{id}/recording`, ADR-0023, § 7): same rights, same verification of the seal, same decryption by the core (ADR-0035), same `recording.viewed`, same reason required from the audit role for the session of another user (M3 plan, R8), asked by the page "Sessions (audit)" (ADR-0023, § 7). The player adds nothing on the core side.

- **Reading**: the player (`portal/src/cast.ts`) reads the asciicast line by line, as the bytes are received, without a new dependency. The header is strict: version 2, `width` and `height` integers from 1 to 9999; otherwise the replay is refused (`REC-E001`). An event line that is unreadable, of an unknown type (`"i"`, which the core does not write) or of more than 1 MiB is skipped and counted; the time of an event is never behind that of the previous one.
- **Display**: the outputs are written at their time in an xterm.js terminal (already embedded for the terminal of the portal) that only shows: no input (`disableStdin`, the responses of the terminal to the requests of the session are lost), no link, no clipboard, no API offered. The escape sequences of the session act only in this terminal, in the page: it is the isolated player asked for by the section "Format" (risk of the replay). The terminal takes the size of the header then that of the `"r"` events, not that of the page.
- **Markers**: the `"m"` (end of the shell, operations on files, transfers, refusals) are listed as the replay goes, 500 at most, the following ones counted.
- **Controls**: play, pause, restart, speed ×1 to ×8, like the RDP player. An incomplete transcript stops with `REC-E005`.
- **Memory**: the player requests the rest of the file only once it has almost played what it has read (256 events ahead); it keeps only the current line and the events not played. The file comes by windows of 4 MiB (PR 14b, ADR-0023, § 7): the page holds one window at a time.

### Amendment of 2026-12-07: unknown identifiers in `login.refused`

**Context.** `login.refused` wrote the name entered, even when it matches no account. Yet an unknown name is often a password typed in the wrong field: it ended in clear in the immutable chain and in the log (gap E4 of the GDPR work package, M3 plan). The problem is that of the commands: an audited value that must not be found by dictionary.

**Decision.**

- For a name that matches no account (no user identified, whatever the cause: local account absent, unknown source or suffix, user absent from the directory or outside its groups, client of an unknown Kerberos ticket), `login.refused` no longer carries the field `name`, but `length` (length in bytes), `name_hmac` (HMAC-SHA-256, 32 bytes) and `kid`. The log (`login.refused`) carries the length and the fingerprint in hexadecimal, never the name. All the ways go through the same code: `ostena login` (channel `cli`), the portal (`web`), the RADIUS second factor, Kerberos SPNEGO. The SSO refusals already carried no name (the code `SSO-…` and the reason only); the device authorisation (`ostena login --device`) receives no name.
- **The name of a known account stays in clear** (`name`, `user_id`): it identifies the person, it is not a secret, and the auditor needs it to read the chain.
- Authenticated message: `ostena/login-name/v1\0 ‖ name`, the name as the client sends it (in lower case, ADR-0021, for example `corp/jdupont`). No session identifier in the message: a same name gives the same fingerprint from one refusal to the next, which makes it possible to count the attempts and to check a given name.
- **Key**: that of the commands, `[core.ssh] command_mac_key`, same management (systemd credential or file, `ostena ca key new-mac`, same `kid`). `[core.login]` already requires `[core.ssh]`: the key is always there when a sign-in can be refused. The two uses are separated by their domain (`ostena/ssh-exec/v1\0` followed by a session identifier of 16 bytes, against `ostena/login-name/v1\0`): a fingerprint of a name cannot stand for that of a command, nor the reverse. A separate key would have required one more mandatory field at each installation, without a security gain: the two fingerprints have the same purpose and the same holder.
- Without a key (authenticator built without it, in a test), the length alone is written: never the name.
- **Verification of a name**: the key does not leave the core. A user of the role `audit` launches `ostena audit hmac` (after `ostena login`); the request `POST /v1/audit/name-hmac` of the sign-in API is signed by the key of their session, like `ostena logout`, under the domain `ostena-audit-name-hmac-v1\0`, name included. The core checks the session (valid, not revoked, active user) and the role, writes `audit.name_hmac_computed` (granting: user, session, `name_hmac`, `kid`, `length`, role, address; never the name), then answers the fingerprint, the `kid` and the length. Any other case receives `AUTH-E001` after the floor of the refusals (`audit.name_hmac_refused` in the log). Each request counts as an attempt of the address (limit of `[core.login]`): the oracle is traced and bounded.

**Consequences.**

- The chain no longer contains any unknown identifier in clear; an auditor who suspects a name (a typing error of a colleague, a deleted account) checks it, and their check is itself traced.
- A fingerprint remains verifiable as long as the key is known: after a rotation of `command_mac_key`, the old fingerprints can be checked only if the old key is put back in service; the `kid` says which one.
- A holder of the key (the core, hence its system administrator) can test names offline by dictionary: it is the same limit as for the commands, and the reason why the key stays in the core.
- The chains written before this amendment keep the unknown names in clear: their removal belongs to the epochs of the chain (GDPR work package, R4).
- Nothing changes for the offline verification: `ostena audit verify` does not read the names.

### Amendment of 2026-12-24: segments, and frozen session

Replaces, in the sections above, what says that a stop of the core cuts the sessions and that a full buffer cuts them during a cut of the link.

- **Resumption after the stop of the core.** At start, a row `recording` that can continue waits for the agent during the announced grace (`session_transcript.grace_secs`) plus 30 s. If it comes back, the file is sealed with `REC-E007` ("continued"), and the rest goes in `<session>.2.cast`, then `.3`, each with its key (ADR-0035). Otherwise it is sealed incomplete (`REC-E005`). The clear text of the files put end to end is the recording: same format, same bytes as without a stop.
- **Resumption state**: `<session>[.n].state`, encrypted, see ADR-0041 ("State after PR 13b"). If it is missing whereas the file has a content, nothing is cut nor continued: sealed incomplete.
- **Verification.** A rank that is missing, repeated or after the last file is `AUD-E020`. A session whose last seal is not final is `AUD-E019`, or `AUD-W007` as long as it can last. An export that starts in the middle of a session gives `AUD-W013`.
- **Frozen session.** With a full buffer, the queue waits, and the session with it, until the acknowledgement of the core or the end of the grace. The wait of a frame is therefore bounded by the grace plus 20 s, and no longer by 15 s. The bound of what is shown without being written does not change in SSH: 1 MiB plus the queue.

### Codes

| Code | Meaning |
|---|---|
| `REC-E001` | malformed transcript stream (frame, order) |
| `REC-E002` | transcript refused by the core (session unknown, closed or of another agent, stream of another class), or `[core.ssh]` without transcripts |
| `REC-E003` | maximum size or duration exceeded |
| `REC-E004` | writing of the transcript impossible |
| `REC-E005` | incomplete transcript: stream finished without an end frame or in the middle of a frame, or interrupted by the stop of the core |
| `REC-E006` | directory of the transcripts that does not allow append-only then immutable files, with `core.audit.worm = "required"` (ADR-0012) |
| `REC-E007` | file closed by the resumption of the recording: the rest is in the next file |
| `SSH-E021` | session cut by the agent: transcript lost |
| `AUD-E017` | sealed transcript absent from the verified directory |
| `AUD-E018` | transcript modified since its sealing |
| `AUD-W005` | transcript file without a seal in the export |
| `AUD-W006` | transcript sealed incomplete |
| `AUD-E019` | SSH session opened in the export without a sealed transcript, or whose last file is not sealed |
| `AUD-E020` | malformed transcript seal, second seal for the same file, or rank that does not follow |
| `AUD-W007` | SSH session without a sealed transcript, perhaps still open |
| `AUD-W008` | transcript seal not covered by a signed head |
| `AUD-W013` | first files of a recording sealed before the start of the export |
| `CFG-P016` | directory of the transcripts accessible beyond the account of the service, or parent modifiable by another account |

Events: `access.ssh_exec`, `transcript.sealed`, `transcript.refused` (audit chain); `ssh.transcript_lost`, `agent.transcript_lost`, `agent.transcript_interrupted`, `agent.transcript_resumed`, `transcript.interrupted`, `transcript.resumed`, `transcript.recovered`, `transcript.write_failed`, `transcript.seal_failed`, `tunnel.channel_refused`, `tunnel.streams_limited` (log).

### Crate

New crate `ostena-recorder`, provided for in the organisation of the repository: events, codec of the stream, asciicast writer. Dependencies: `ostena-crypto` (streaming SHA-256) and `thiserror`, no new third-party crate. Neither a runtime nor a database. Two `cargo-fuzz` targets: `recorder_decode` (decoder, arbitrary splitting of the stream, canonical output) and `recorder_cast` (decoder then writer: UTF-8 lines without a control character, seal equal to the SHA-256 written). Their corpora are replayed as tests on the stable toolchain.

`ostena-crypto` gains `hmac` (HMAC-SHA-256, key of exactly 32 bytes, neither `Debug` nor `Clone`, verification in constant time) and `sha256::Hasher` (incremental SHA-256, fingerprint of a prefix without stopping).

## Consequences

- A transcript is verified with `sha256sum` against the hash sealed in the audit chain, or through `ostena audit verify --transcripts`.
- The directory of the transcripts grew without a limit; since milestone M3, the transcripts are purged when `core.retention.recordings_days` expires, sealed by `recording.purged` (ADR-0033). Since milestone M2 (PR 11a, ADR-0012, "Append-only storage"), each transcript is append-only during the recording and immutable once sealed (`core.audit.worm`, `REC-E006`, `CFG-P024`).
- The writing of the file is done in a dedicated writer, by blocks; a slow disk slows down, through back-pressure, the only session concerned, which the agent cuts after 15 s of waiting.
- The transcripts contain what the session displayed, secrets included, and the command of an `exec` in clear: they are as sensitive as the session itself.
- A failure of the link between the agent and the core longer than the grace (60 s by default) cuts the SSH sessions in progress; a session that displays more than 1 MiB during the failure freezes (amendment of 2026-12-24). It is the price of the traceability.
- **During the grace, the core can no longer impose anything on the session**: a revocation (sign-in session, agent) reaches it only at the reconnection, when the core repeats it. The maximum duration of the session is still applied by the agent. The grace therefore lengthens by as much the delay before a revocation takes effect; it is bounded to 300 s, and 0 makes the cut immediate.
- The agent keeps up to 1 MiB per SSH session (64 sessions by default, that is 64 MiB at worst), only during a cut or when the core acknowledges slowly.
- The UTF-8 decoding with replacement loses the invalid bytes; their number is sealed.

### Known limits

- During a cut, the user can see up to 1 MiB of output (the buffer), or the duration of the grace, that the core will never write if the link does not come back in time. It is never silent: the session is then cut, the number of lost bytes logged, the transcript sealed incomplete.
- A restart of the core during the grace cuts the sessions: at start, the core seals incomplete the transcripts left open and refuses their resumption. A cut before the first byte of the transcript has reached the core also cuts the session: the resumption of an unknown transcript is refused.
- A session opened by the core but that the agent could not start (interrupted opening) has no transcript: the verification with `--transcripts` reports it `AUD-E019`. The report of the agent closes it, but no seal "without a transcript" is written at milestone M1.
- `AUD-W007` rests on the maximum duration of the session plus a margin of 5 min, compared with the instant of the export: a clock of the core off by more than 5 min can make a finished session pass for an open one, or the reverse.
- A transcript recovered at start (`REC-E005`) is sealed on the content of the file, with counters of events and of invalid UTF-8 sequences at 0: they are not computed again.
- An end of command is recorded as the target announces it: a compromised target can lie about its exit code.
- The duration of a session rests on the clock of the agent: the core does not impose a delay of its own on a silent stream, which stays open as long as the link lives.
- The core is single-instance at milestone M1: at start, it seals incomplete all the transcripts left open. Several instances sharing the database will require recovering only those of the instance.
- Each output of the target is copied three times on the agent before the sending, and the line buffer of the core keeps its maximum capacity (about 200 KiB per stream). To be reduced if the benches or the footprint call for it.
