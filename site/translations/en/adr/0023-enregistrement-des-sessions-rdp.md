<!-- source: bf2705ff846b -->
# ADR-0023: Recording of the RDP sessions

- **Status**: Proposed
- **Date**: 2026-11-30
- **Complements**: ADR-0016 (transcripts), ADR-0019 (RDP driver, section 6), ADR-0012 (audit chain)
- **Implementation**: PR 14a (format, capture by the agent, fuzz, `REG-RDP-07` on the agent side), PR 14b (reception and sealing by the core, offline verification, REST route and player of the portal), PR 13d (wiring in the Windows agent, section 9)
- **Revision**: 2026-12-22, milestone M3 (PR 14b): reading by windows (`?from=`), the player of the portal replays the recordings beyond 256 MiB in bounded memory; the reading of an entire file is reduced to one window and the simultaneous readings are bounded (finding PT-M3-03)
- **Revision**: 2026-12-07, milestone M3 (GDPR work package, R5b, ADR-0035): recordings encrypted at rest; the replay of the portal decrypts as a stream from the disk, the limit of 256 MiB of the body in memory remains
- **Revision**: 2026-12-22, milestone M3 (PR 14a): page "Sessions (audit)" of the portal and form of the reason; replay of the SSH transcripts through the same route (ADR-0016)
- **Revision**: 2026-12-08, milestone M3 (GDPR work package, R8, deviation E8): mandatory reason to replay the session of another user (parameter `reason`, `WEB-E013` without it), written in `recording.viewed`

## Context

An RDP session through the browser must be recorded like an SSH session: what the user saw, sealed in the audit chain, verifiable offline, and replayable in the portal. ADR-0019 (section 6) planned that the core would write the file from the stream that it relays to the browser.

Constraints:

- the agent decodes no image (ADR-0019) and keeps nothing on its disk (ADR-0016);
- the recording must add nothing noticeable to the latency of the session;
- the H.264 stream is recorded **as it is**, without transcoding;
- a session falling back without EGFX (bitmap updates) must be recorded too;
- the file must be readable by a common player and replayable exactly by the portal.

## Decision

### 1. Capture by the agent, transport and sealing of ADR-0016

**Deviation from ADR-0019, section 6**: the recording is written by the **agent**, on the extension point `GraphicsObserver` of `ostena-rdp` (PR 13), and not by the core from the relay.

- A single path for the browser and, later, native RDP, where the stream does not go through the core.
- The core relays `ostena-frame` without analysing it; it does not have to decode the graphics PDUs of the relay to record them.
- The stream takes up the whole transport of the SSH transcripts: `Recording` stream of the tunnel, preamble, application acknowledgements of the core, buffer of the agent until the acknowledgement, reconnection grace, failure closed (`ostena_tunnel::recording`). The report of the session goes, as for SSH, through the encrypted queue of the agent (PR 11d); the recording itself is never written on the disk of the agent.
- **Cost**: the graphics stream goes up twice from the agent to the core (relay and recording), that is 1 to 10 Mbit/s more per active session. This is the objection of ADR-0019, accepted here for the uniqueness of the path. The core writes bytes that it only validates.

The observer only adds to the buffer of the recording, in memory, under a lock that is never contended. The buffer is handed to a queue that is unbounded but counted in bytes at the end of each EGFX frame (`EndFrame`), outside a frame, or every 64 KiB. A task pours it into the queue of the pump of the tunnel. The critical path therefore does only one memory copy and no wait.

**Failure closed**: a PDU or an update that the recording cannot take is refused. This is the case if the queue exceeds its budget (8 MiB by default, `rdp.recording_lost`), or if the pump has disappeared. The observer returns `false`, the relay is refused and the session ends (`RDP-E020`). Nothing is shown that the recording has not taken. The queue of the observer adds to the bound of ADR-0016 (buffer of the pump): at most 8 MiB and one frame, in the memory of the agent.

**End**: `Recording::finish(reason)` writes the end block and closes the queue. Without it (agent stopped, session lost), the core seals the recording as incomplete (`REC-E005`), like a transcript.

### 2. Format: Matroska written live, a canonical form

The file is a **Matroska** (EBML, RFC 8794; elements, RFC 9559). It is written **by the agent**, as the session goes (`ostena_recorder::graphics`, EBML writer without a dependency), and stored **byte for byte** by the core after a strict reading. The bytes sealed are therefore those that the agent sent.

- **Header**: `EBML` (DocType `matroska`, version 4, read version 2), `Segment` of unknown size (written live). `Info` contains the identifier of the session as `SegmentUUID`, its beginning (clock of the agent) as `DateUTC`, the millisecond as the unit of time, and the title `ostena <session>`. `Tracks` declares two tracks.
- **Track 1, `S_OSTENA/RDPGFX`** (metadata, private): each message relayed, one block each, in order. The first byte gives the kind:
  - 1: whole EGFX PDU;
  - 2: EGFX PDU whose H.264 stream is the next block of track 2 (`offset u32 ‖ PDU without this stream`);
  - 3: bitmap update;
  - 15: end (`reason u8`, same reasons as ADR-0016).

  This is what the player of the portal replays exactly.
- **Track 2, `V_MPEG4/ISO/AVC`**: the main H.264 stream of a surface, **as the target sent it** (Annex B, parameters in the stream), readable by a common player (checked with `ffmpeg` in `REG-RDP-07`). To avoid storing it twice, it is **cut out** of its PDU: the PDU is rebuilt by putting the video block back at the offset indicated. The key frame flag follows the presence of an IDR image.
  - The surface is the first one that sends H.264; at its deletion, the next one takes the track.
  - The other surfaces, and the auxiliary stream of AVC444, stay whole in track 1.
  - For AVC444, track 2 carries the main stream (YUV 4:2:0 view), readable alone.
- **Clusters** of unknown size: a cluster opens at the first block, then at the first block 5 s or more after the beginning of the current cluster. The blocks are `SimpleBlock` without lacing, time relative to the cluster.
- **Canonical form**: sizes and integers on the fewest possible bytes; only the segment and the clusters have an unknown size. The reader accepts only what the writer produces: a file has only one encoding. It checks the order of the times, the rule of the clusters, the pairing of the cut blocks, the own length of each rebuilt PDU, the end block last and nothing after. It accepts no block size beyond 4 MiB (maximum size of a message, ADR-0019).
- **No index** (`Cues`) nor duration in the header: the file is written live, without going back. A common player reads it whole; the portal too.

Alternatives rejected:

- an own binary format, from which the MKV would be derived by the core: two formats, and what is sealed is not what is read;
- the H.264 in both tracks: doubles the volume;
- one video track per surface: the tracks must be declared in the header, before the surfaces exist.

### 3. Fallback without EGFX: the updates as relayed

A target that paints through bitmaps (fallback without EGFX) is recorded in track 1, each update **as relayed**: rectangles, in RLE or raw, already validated by the agent. This is the compact form wanted, without more work.

**No periodic key images**: the agent would have to decode the bitmaps in an image of the desktop. This contradicts ADR-0019 (the agent decodes no image) and would cost about 3.7 MB per session in 1280 × 720, plus the decoding of each update. Consequence: to go to an instant, the player replays from the beginning (WebAssembly decoding of the web client, much faster than real time). If this becomes a problem on long sessions, the core will be able to compute key images offline, without touching the sealed file.

### 4. Inputs: nothing in clear, nothing at all

The observer is only on the graphics path: **no input** (keyboard, mouse, touch) is recorded, neither in clear nor as metadata.

Even the instants of the keystrokes betray an entry (rhythm of a password): they are not kept. What the user types and that is displayed is in the image, as for SSH. The report of the session already counts the input frames (`inputs`, ADR-0019). The clipboard and the redirected drives belong to PR 17.

### 5. Reception, storage and sealing by the core (PR 14b)

The core reuses the reception of the transcripts (ADR-0016): `Recording` stream, preamble, acknowledgements, resumption during the grace, writing outside the async workers, append-only then immutable file (`core.audit.worm`), seal in the same transaction as the row.

- The reader is chosen according to the **protocol of the session** (`access_grant.protocol`): asciicast for SSH, `GraphicsReader` for RDP. An RDP session opened by this agent is the only one accepted (`REC-E002` otherwise).
- The file `<session>.mkv` is created in the directory of the transcripts, with the same permissions. The core writes there the validated units, as received.
- The row `session_transcript` gains a column `format` (`asciicast`, `mkv`), migration 0014; `events` counts the messages there, `output_bytes` the bytes of the H.264 track.
- At milestone M2, the directory is `[core.ssh] transcripts_dir`: the reception of the `Recording` streams is active only with `[core.ssh]`. An RDP configuration section of the core will come with the RDP access decision (PR 13c).
- The seal remains `transcript.sealed`, with the field `format = "mkv"`, the SHA-256, the size, the number of messages and of video bytes. A single verifier therefore serves both formats.
- Limits: 4 GiB and 8 h 10 min by default (`REC-E003`).

### 6. Offline verification (PR 14b)

`ostena audit verify --transcripts <directory>` covers the `.mkv` files. A seal with an unknown `format` is malformed (`AUD-E020`). The codes remain those of the transcripts: absent `AUD-E017`, modified `AUD-E018`, without a seal `AUD-W005`, incomplete `AUD-W006`. Any RDP session opened in the export must have its seal (`AUD-E019`, or `AUD-W007` as long as it can last). The verifier reads only the fingerprints again: the strict reading took place at the reception.

### 7. Replay in the portal (PR 14b)

- **Route** `GET /api/v1/access-sessions/{id}/recording`: the file as sealed, `video/x-matroska` for RDP (`application/x-asciicast` for SSH, served likewise).
  - Access: the user of the session, or an account with the audit role (ADR-0022); otherwise 404 `WEB-E005`, without saying whether the session exists. A recording in progress or without a file gives the same answer. The use of the audit role cumulated with another one is recorded (`admin.role_cumulation_used`).
  - Only the sealed recordings, complete or not, are served. The core reads the file again and checks its size and its SHA-256 against the row of the seal: an altered file is not served (`WEB-E012`, log `web.recording_altered`).
  - Without the parameter `from`, the file is served only if it fits in **one window (4 MiB)**; beyond, `WEB-E012` before any reading and any event: it is read by windows.
  - **Reading by windows** (milestone M3, PR 14b): with `from=<byte>.<chunk>`, the core serves a window of **4 MiB at most** of the decrypted file (whole chunks for an encrypted recording, ADR-0035) and the position of the next one in the header `Ostena-Recording-Next` (absent after the last one). The player of the portal reads only by windows and asks for the next one only once the previous one is read: the core and the browser hold one window at a time, whatever the size of the recording (4 GiB at most, the limit of the recorder).
    - **Opening**: at `from=0.0`, or when the core no longer knows the opening (other login session, 30 min without a window, 1,024 readings open at most, then the oldest one is forgotten), the entire file is hashed through a buffer of fixed size and compared with the seal (`WEB-E012` otherwise), then `recording.viewed` is written, granting. The following windows of the same login session write nothing: one reading, one event. Starting the replay again reopens the reading (new event).
    - **Following windows**: rights and reason checked at each request, size of the file compared with the seal; for an encrypted recording, each chunk authenticates itself (nonce and associated data bound to the number of the chunk and to the recording: a position that the core did not give decrypts nothing, `WEB-E012`); a position outside the file or malformed is refused (`WEB-E006`). A recording in clear (earlier than the encryption, or development mode) does not have this authentication per chunk: between the opening and a following window, its integrity rests on the immutable attribute of the WORM storage (ADR-0012) and on the check of the size.
    - **Memory of the core**: one window (4 MiB and one chunk) per reading in progress, **16 readings at most for the whole core, including 4 per user**, that is about 64 MiB. A reading counts from the verification of the seal to the last byte sent: a client that reads slowly keeps its place, not those of the others. Beyond, the request waits 5 s, then receives 503 `WEB-E014` (log `web.recording_busy`).
  - **Reason** (milestone M3, R8): the audit role that replays the session of another user gives a reason, `?reason=…` (10 to 256 characters after removal of the leading and trailing spaces, without a control character, form encoding). Without a reason: 400 `WEB-E013`, nothing is read nor written; reason malformed or out of bounds: 400 `WEB-E006`. The reason is asked for only once the role is checked: for any other account, the session stays hidden (404). The user who replays their own session does not give one (a reason supplied is ignored). The reason is written **in clear** in the chain: it serves to control the consultations, and the person recorded finds it in the export of their data (`ostena audit user-export`, R6). The page "My sessions" lists only the sessions of the user. The audit role has its page, "Sessions (audit)" (milestone M3, PR 14a): `GET /api/v1/audit/access-sessions` (role `audit`, filter `q` on the identifier of the user or `account@resource`, 100 sessions at most, each with its `user`); the button "Replay" of a session of another user first opens a form for the reason (10 to 256 characters, button inactive out of bounds), then the player with `?reason=…`. Reading the list writes nothing in the chain; the use of the cumulated audit role is recorded by the router (`admin.role_cumulation_used`).
  - Each consultation writes `recording.viewed` in the audit chain (access session, login session, format, size, channel, address; `role = audit` and `reason` when the session is not that of the user). The event is **granting**: if it cannot be written, nothing is served (`AUTH-E006`, 503).
  - The route is described in the OpenAPI (`getRecording`).
- **Player**: the file is read by the same `GraphicsReader`, compiled to WebAssembly in `ostena-web-client` (`Replay`). `ostena-recorder` is taken there without its feature `seal`, hence without `ostena-crypto`. The messages are read one by one, as the replay goes: the browser keeps the file only once. Each message is drawn at its time by the viewer of the live session (`portal/src/rdp/viewer.ts`): WebCodecs for H.264, bitmap decoder of the web client. Nothing is acknowledged. Controls: play, pause, start again, speed ×1 to ×8. An incomplete recording is replayed as far as it goes, with its code (`REC-E005`).
- The column "Replay" of the page "My sessions" opens the player for an RDP session whose recording is sealed or incomplete. The replay of the SSH transcripts came at milestone M3 (PR 14a, ADR-0016, section "Replay in the portal"), through the same route.

### 8. Tests and measurements

- **`REG-RDP-07`**:
  - agent side (PR 14a): browser session from end to end against the test target; the recording is read again byte for byte against what the browser received, its H.264 track is decoded by `ffmpeg` when it is present, and each image is neither black nor uniform;
  - core side (PR 14b, `an_rdp_recording_is_written_as_received_and_sealed`): the recording is written as received and sealed with `format = "mkv"`; a non-canonical stream is refused and sealed as incomplete (`REC-E001`) with what was valid;
  - offline (`reg_rdp_07_rdp_recordings_are_checked_against_their_seals`): any modification of the file is detected (`AUD-E018`);
  - player (`recordings_are_served_to_their_user_and_the_audit_role`): served to its user and to the audit role only, as sealed, an altered file refused (`WEB-E012`), each consultation in the chain; the WebAssembly `Replay` returns the messages at their time and stops on `REC-E005` for a cut file. The player was tried in headless Chrome on the recording of `REG-RDP-07`: the three H.264 images are decoded by WebCodecs and drawn;
  - AVC444 will follow with PR 13c.
- **Fuzz**: `recorder_graphics`, the reader on an arbitrary input cut at random. It checks that the result does not depend on the cutting, that the units are the stream itself and that each rebuilt PDU has its own length. The corpus is replayed in CI on stable. The player of the portal is the same code.
- **Measurements**: bench `cargo bench -p ostena-rdp --bench graphics`, third pass with the recording (section "Measurements" below).

### 9. Wiring in the Windows agent (PR 13d)

The RDP sessions of the portal are served by the Windows agent alone (ADR-0019, section 12). Each session is recorded there:

1. **Opening first.** Once the session is admitted by the manager (quotas), the agent opens the `Recording` stream of the session on the tunnel and starts the recording (`Recording::start`: header with the identifier of the session, the time of the agent and the size of the desktop requested by the portal). This is done **before** the negotiation with the browser and before any contact with the target. If the stream cannot be opened, the session is refused (`RDP-E026`, `rdp.recording_unavailable`): no credentials are sent to the target.
2. **During the session.** The observer is handed to the graphics pipeline of the driver (`Graphics::observer`). One task pours its queue into the pump of the transcripts (`ostena_tunnel::recording::run`), another task. If the pump stops in error (stream refused or stopped by the core, link lost, core that no longer acknowledges), the session is cut without waiting for the next PDU: `RDP-E026`. A pump already stopped at the time of connecting prevents the connection to the target. After a connection, the cut goes through the normal closing, which closes the Windows session (ADR-0026).
3. **End.** The reason of the end of the session is written in the end block: closed, expired (inactivity included, as for SSH), revoked, shutdown, error. The agent then waits for the core to have acknowledged all the bytes (bounded by the pump: 5 s once the recording is complete, 15 s without an acknowledgement). Then the session leaves the manager: a shutdown of the agent therefore waits for the recording, within the shutdown grace, before closing the link. An incomplete recording is logged (`agent.transcript_lost`); the core seals it as incomplete (`REC-E005`). The report is `rdp.recording_ended` (PDUs, cut PDUs, bitmap updates, bytes, peak of the queue).
4. **No reconnection grace** for a portal session: the stream of the browser goes through the same connection of the tunnel and does not survive it. The preamble announces a zero grace; the core seals at once a recording whose stream is lost.
5. **Footprint at rest**: nothing is allocated before a session. The buffer of 64 KiB, the queues and the two tasks exist only during a session.

**Test**: `crates/ostena-cli/tests/agent_rdp.rs`. The real agent (`ostena agent run`) is launched against the test core of `ostena_tunnel::testing`, which now answers the RDP parameters of a resource (`issue_rdp_grant`). The test plays the browser: negotiation, acknowledgement of each image for 3 s, then closing. It checks that the recording received by the core is finished by the agent, readable by the strict reader, that it carries the session and the size in its header and the end block `closed`, and that it contains each graphics byte received by the browser, in order. A test core that refuses the recordings (`Behaviour::refuse_recordings`) causes the session to be cut, with a report `RDP-E026`. The test core does not seal: the sealing of the `.mkv` by the real core is covered under Linux with PostgreSQL (section 8).

**Limit**: this test does not run in the CI job `rdp-windows`. The target of this job listens on the loopback of the runner, which is also the host of the agent. Yet the scope control of the agent refuses the loopback and its own addresses (floor, ADR-0005). A local floor exception changes nothing: the policy pushed by the core keeps the floor and cannot lift it (`TUN-E010`). The test therefore requires a target distinct from the agent, that of the laboratory (ADR-0025), designated by the variables `OSTENA_AGENT_RDP_TARGET_*`. Its connection to the laboratory remains to be done, and the choice is left to the person in charge of the project: connection to the laboratory, or a development floor exception recognised by the verification of the pushed policy.

### Codes and events

| Code | Meaning |
|---|---|
| `RDP-E020` | PDU or update not handed to the recording (queue beyond the budget, pump gone): session cut |
| `RDP-E026` | recording impossible to start (session refused before any contact with the target) or lost during the session (session cut); event `rdp.recording_unavailable` |
| `REC-E001` | malformed recording stream (non-canonical form, order, pairing, length of a PDU) |
| `REC-E003` | maximum size or duration exceeded |
| `REC-E005` | recording without an end block, or cut in the middle of a block |

| `WEB-E012` | recording not served to the player: more than 4 MiB requested without `from`, or different from its seal |
| `WEB-E013` | session of another user requested by the audit role without a reason (R8) |
| `WEB-E014` | too many readings of recordings in progress (503), to be tried again |

Events: `rdp.recording_lost`, `rdp.recording_unavailable`, `rdp.recording_ended`, `agent.transcript_lost` (log of the agent); `transcript.sealed` with the field `format` (`mkv`), `transcript.refused` for a refused recording, `recording.viewed` (audit chain); `web.recording_too_large`, `web.recording_busy`, `web.recording_altered`, `web.recording_unreadable` (log of the core).

## Consequences

- The RDP sessions are recorded and sealed by the proven mechanisms of the transcripts; the reconnection grace benefits them.
- The upstream flow of the agent doubles for the graphical sessions. To be measured in the laboratory; if the link of the agent is the bottleneck, coming back to the writing by the core (section 6 of ADR-0019) remains possible without changing the format.
- A recording is read with a common player (H.264 track), and exactly with the portal.
- The file contains what the session displayed, secrets included: it is as sensitive as the session.
- The storage grows by 1 to 10 Mbit/s per active session; the recordings are purged at the end of `core.retention.recordings_days` (ADR-0033).

### Measurements (PR 14a)

In-memory bench, without a network, release, shared development machine with 4 cores (see the description of the PR for the raw figures):

- **latency added** by the recording, from the MCS frame of the target to the last byte read by the browser: p50 2.2 µs and p99 2.9 µs for a P frame of 879 bytes; p50 28 µs and p99 51 µs for a row of macroblocks of 31 kB. The measurement is an upper bound: in the single-threaded bench, the task that pours the queue sometimes runs during the measurement. The p99 of the agent with the recording stays at 15 µs and 176 µs, for a budget of 0.5 ms;
- **CPU**: +42 % and +30 % of the time of the agent on the graphics path, that is about 2 µs per small frame and 18 µs per frame of 31 kB (two memory copies and the encoding of the blocks). At 60 frames per second of 31 kB, about 1 ms of CPU per second of session;
- **memory**: a buffer of 64 KiB per session, plus the queue as long as the pump has not taken it (measured peak: 31 KiB, one frame; bound: 8 MiB). No image of the desktop;
- **volume**: the file exceeds what the browser received only by a few bytes per message (block headers, 1 % at most in `REG-RDP-07`).

### Known limits

- A single video track: a session with several simultaneous H.264 surfaces has only the first one in the track readable by a common player (all stay in track 1).
- The change of size of the desktop during a session (deactivation-reactivation, or [MS-RDPEDISP]) is not noted: track 2 keeps the size of the beginning. The H.264 stream carries the new size, which a common player follows.
- The cursor is not recorded (pointer drawn by the browser, updates of the pointer not relayed).
- No quick jump in a session in bitmap fallback (section 3).
- AVC444 and the EGFX tile codecs await PR 13c: their PDUs are already recorded whole, but not replayed.
- The player of the portal reads by windows of 4 MiB (milestone M3, PR 14b): without `from`, the API serves only a file of one window at most. Going back starts again from the beginning (no key image in the file, § 3): a long recording is read again from the beginning.
- No quick jump backwards in the player: it starts again from the beginning (section 3).
- `ostena-rdp` is not yet linked to the binary of the agent: the start of the recording and of its pump for each browser session is plugged in with PR 13c.
