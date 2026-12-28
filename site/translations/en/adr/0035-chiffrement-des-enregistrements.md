<!-- source: 6df1fa8156c0 -->
# ADR-0035: Encryption of the recordings at rest

- **Status**: Accepted (decision of the maintainer of the project of 2026-12-07: encryption per recording delivered before any installation at a pilot; the instruction to use an encrypted volume stays in the operations documentation)
  - PR R5a (milestone M3, GDPR work package, deviation E3): format, `ostena_crypto::recording`, property tests, fuzz target `recording_open`, bench and measurement of memory.
  - PR R5b: master key in the configuration (`CFG-P035`), migration 23, encrypted writing by the core, seal on the ciphertext, cryptographic erasure at the purge, decrypted replay in the portal. The VNC recordings go through the same writer since PR 6d2 of ADR-0029.
  - PR 7b1 (ADR-0030): the journal of the web applications (content 3) goes through this writer, seal on the ciphertext (migration 27).
  - Amendment of 2026-12-24 (milestone M4, PR 13b, ADR-0041): one key per file when a recording has several; the resumption state of an asciicast, encrypted in AES-256-GCM under a key derived from the master key and from the wrapped key of the file, is erased with it.
- **Date**: 2026-12-07
- **Complements**: ADR-0009 (cryptographic choices), ADR-0011 (keys of the core), ADR-0016 (transcripts), ADR-0023 (RDP recordings), ADR-0033 (retention and purge)

## Context

The SSH transcripts and the graphical recordings (RDP, then VNC) contain what the administrators saw and did, displayed secrets included; the journal of the web applications (`web-jsonl-v1`, ADR-0030) says where they went. The core writes them in clear in `core.ssh.transcripts_dir` (deviation E3 of the GDPR work package, M3 plan). The encrypted volume (LUKS) required by the operations documentation protects against the theft of the disk, not against a copy made on the running machine, a badly protected backup of files or an account of the system that reads the directory.

Constraints:

- the seal of the audit chain must remain verifiable **without a secret** (`ostena audit verify --transcripts`, ADR-0016);
- the file is written **as a stream**, as the session goes on, append only then immutable (ADR-0012); what is acknowledged to the agent must be in the file (ADR-0016, acknowledgements); a stopped core leaves a cut file, sealed as incomplete at the next start;
- a truncation must be told apart from a complete file, even when cut at a boundary;
- the purge at the end of the term (ADR-0033) must make **every copy** of the file unreadable, backups included;
- latency and memory: nothing noticeable on the path of the session, a bounded memory per recording in progress.

## Decision

### 1. Streaming format: AES-256-GCM by chunks

Format version 1 (`ostena_crypto::recording`), big-endian integers:

```text
file    = header ‖ chunk… ‖ final chunk
header  = "OSTRECE1" ‖ suite u8 (1) ‖ content u8 ‖ 0 u16 ‖ identifier of the recording (16)
chunk   = word u32 ‖ AES-256-GCM(data key, nonce, ad, clear text) ‖ tag (16)
word    = final (bit 31) ‖ length of the clear text (bits 0 to 16, 65,536 at most)
nonce   = 0 u32 ‖ chunk number u64 (0, 1, 2…)
ad      = header (28 bytes) ‖ word
```

- **Content**: 1 asciicast (ADR-0016), 2 Matroska (ADR-0023, ADR-0029), 3 `web-jsonl-v1` (ADR-0030). The identifier is that of the access session.
- **Nonce derived from the chunk number**: a chunk that is moved, removed or repeated does not open. The data key serves a single file, written only once and never reopened for writing (the resumption during the grace period keeps the writer in memory, ADR-0016; after a stop of the core the file is sealed as incomplete, not continued): a nonce never repeats under a key. At most 2^32 chunks (256 TiB).
- **End marker**: the final bit is authenticated with the length; a file ends with exactly one final chunk, possibly empty, and nothing after. Only the final chunk can be empty. A cut file, even between two chunks, is **truncated** (`OpenError::Truncated`), never taken for complete.
- **Header in each associated data**: a chunk is bound to its recording and to its type of content; a header rewritten for another recording decrypts no chunk.
- **Flush = short chunk**: the writer keeps at most one chunk in memory; each flush of the core (when its queue is empty, ADR-0016) writes what is waiting as a short chunk. What is acknowledged to the agent is therefore encrypted and in the file. Overhead: 20 bytes per chunk, 0.03% for a full chunk, more for an interactive session (one line of echo per chunk) whose volume remains small.
- **Reading**: a reader without input-output (`Opener`) and a `Read` (`DecryptReader`), which return clear text only once its chunk is authenticated, and say "end" only after the final chunk. An incomplete file returns the clear text of its authentic chunks, then the truncation error.

This is the streaming construction with a nonce derived from the block number and an authenticated end bit described in the public literature on online authenticated encryption ("STREAM"); AES-256-GCM is retained by ADR-0009 (compliant with ANSSI-PG-083, § 2.1.2.1, 256-bit key). No deviation.

Alternatives rejected:

- a single GCM message for the whole file: impossible to write as a stream and to read again without keeping everything in memory;
- random nonces per chunk: 12 more bytes per chunk and no check of the order;
- encryption by the file system alone (fscrypt, LUKS): it survives neither the copy of the file nor the backup, and does not allow the erasure of a single recording.

### 2. Keys: one data key per recording, wrapped by a master key of the core

- **Data key**: 256 random bits, drawn at the registration of the session (`MasterKey::new_data_key`), never written in clear.
- **Wrapping**: AES-256-GCM (random nonce, `ostena_crypto::aead`), the associated data naming the recording and its type of content (`ostena/recording-key/v1\0 ‖ identifier ‖ content`); a wrapped key moved to another row does not open. Wrapped key: 61 bytes. AES-KW (RFC 3394) would give the same service without the link to the recording: rejected.
- **Master key**: 32 random bytes, `[core.ssh] recording_key = { credential = "recording.key" }`, read like the other keys of the core (ADR-0011): encrypted systemd credential bound to the TPM in production, file in mode 0600 tolerated until 2027-04-30 (`CFG-P011`, `CFG-P012`). The wrapping key and the identifier are derived from it (HKDF-SHA-256, separate domains): the master key itself encrypts nothing. A key of the wrong size or made of a single repeated byte is refused; so is a key equal to the key of the commands or to that of the TOTP secrets (one key, one use, as ADR-0009 requires of the symmetric keys of the core).
- **Identifier** (`kid`, 16 hexadecimal digits, `HKDF(key, "ostena/recording/key-id/v1")`): stored with each wrapped key. After a rotation, it says which master key opens a recording; the old keys remain readable through `recording_previous_keys` (read-only).
- **Where the wrapped key is**: in the row `session_transcript` (migration 23: `wrapped_key`, `key_kid`), **never in the file**. The file alone, or its backup alone, does not open; nor does the row alone without the master key, which is in no backup (credential bound to the TPM). The row receives its wrapped key before the creation of the file: no encrypted file exists without its key.

### 3. Seal on the ciphertext, verification without a key

The writer hashes what it writes: the size and the SHA-256 sealed in `session_transcript` and `transcript.sealed` are those of the **encrypted file**. `ostena audit verify --transcripts` and `sha256sum` verify the integrity and the presence without any key, as before (`AUD-E017`, `AUD-E018`). `transcript.sealed` gains `encrypted = true` and `recording_kid`; the counters (events, output bytes) remain those of the clear text. A file measured after a write error (ADR-0016) is sealed on what is on the disk, encrypted too.

### 4. Cryptographic erasure

The purge at the end of the term (ADR-0033, § 2) erases the wrapped key (`wrapped_key = NULL`, `key_destroyed_at`) in the **same transaction** as `recording.purged`, which carries `crypto_erased = true`, before removing the file. As soon as it is committed, no copy of the file (backup, replica, recovered disk) can be decrypted any more, even if the removal of the file fails or is late (`AUD-W011`). Only the earlier backups **of the database** remain readable, with the master key: their retention period, set by the operations team, bounds the real duration of the erasure (operations documentation, `docs/conformite/`, R7).

### 5. Development mode and production

- **Production**: `[core.ssh]` without `recording_key` is refused at startup (`CFG-P035`).
- **Development**: accepted, logged and written in the audit (`config.waiver`) at each start; the new recordings are then in clear, the row without a wrapped key.
- The recordings written before the update stay in clear (row without `wrapped_key`); they are read and purged as before. The format of a file is read in **its row**, never in its header: a file in clear substituted for an encrypted one is in any case refused by its seal.

### 6. Replay and export

- **Portal** (ADR-0023, § 7): the core reads the file outside the *runtime* (`spawn_blocking`) and decrypts it **by windows** from the disk: at the opening, SHA-256 and size of the ciphertext computed over the whole file, with a buffer of fixed size, and compared with the seal; then key unwrapped and chunks opened one by one. A chunk that is not authentic, a truncation of a recording sealed as complete or a different seal refuse the answer (`WEB-E012`, log `web.recording_altered`); an unknown master key (identifier absent from `recording_key` and `recording_previous_keys`) or a wrapped key that does not open make the recording unreadable (`web.recording_unreadable`). An incomplete recording (sealed after a stop of the core) is served up to its last authentic chunk. `recording.viewed` remains granting: written once the seal is verified, before the first byte served.
- **Windows** (milestone M3, PR 14b): no answer holds more than one window in memory any longer; without `from`, only a file of one window at most is served (sealed size, hence encrypted), and the simultaneous readings are bounded (ADR-0023, § 7): `ostena_crypto::recording::read_window` opens whole chunks from a position given by the previous window (offset in the file and chunk number), up to 4 MiB of clear text; a chunk at another position or with another number does not authenticate. The seal is verified over the whole file at the opening of the reading.
- **Decrypted export** for an offline auditor: the replay route of the portal itself, open to the role `audit` (ADR-0023, § 7), returns the original clear text (asciicast, Matroska), readable by the usual players, and the viewing is traced (`recording.viewed`, `role = audit`). No command on the command line: the master key is decrypted only in the systemd unit of the core (credential), to which a command launched by an administrator does not have access. The file taken away becomes again a piece of data to be protected by whoever takes it.

### 7. Measurements (PR R5a, development container, Xeon 2.3 GHz, 4 shared cores)

`cargo bench -p ostena-crypto --bench recording` and `cargo test -p ostena-crypto --test recording_memory`:

| Measurement | Value |
|---|---|
| SHA-256 alone (the seal of today) | 1,763 MiB/s |
| Encryption and SHA-256 of the ciphertext, writes of 64 KiB | 1,405 MiB/s, 44 µs per full chunk |
| Interactive line of 40 bytes then flush (one chunk) | p50 231 ns, p99 288 ns |
| Decryption and SHA-256 (replay) | 1,154 MiB/s |
| Heap of a writer (recording in progress) | 65,556 bytes, one allocation, none per write |
| Heap of a reader (replay) | 163,860 bytes |

The encryption is done by the dedicated writer of the core (`spawn_blocking`, ADR-0016), outside the path of the session: it adds nothing to the latency of a keystroke. A graphical flow of 10 Mbit/s costs about 1 ms of computation per second. The encrypting writer replaces the 64 KiB buffer of the file: the memory per recording in progress is unchanged.

## Consequences

- A recording file copied outside the core, backed up or recovered from a disk can no longer be read without the row of the database **and** the master key; the purge makes it unreadable everywhere at the moment when it seals.
- The offline verification needs no key; reading the content needs one: an auditor goes through the portal, traced.
- **Losing the master key means losing all the recordings** that it wraps. A credential bound to the TPM disappears with the motherboard: the operations documentation imposes an escrow copy of the key, outside the bastion, under seal, like the shares of the root. Without it, a hardware failure amounts to an erasure.
- The account of the service and the system administrator of the core, who hold the master key on the running machine, can always read the recordings: encryption per recording protects the copies and serves the erasure, not against the core itself. The viewing remains traced in the portal (`recording.viewed`).
- The files are no longer directly readable by `asciinema` or `ffmpeg` in the directory: one has to go through the portal.
- An interactive session grows by 20 bytes per flush of the core; the graphical recordings, by 0.03%.
- The backup of the database becomes as precious as that of the files: without the row `session_transcript`, a recording can no longer be read (see § 4 for the opposite effect on the erasure).
- New code: `CFG-P035`; migration 23 (`wrapped_key`, `key_kid`, `key_destroyed_at`); new fields: `encrypted`, `recording_kid` (`transcript.sealed`), `crypto_erased` (`recording.purged`); no new event.
