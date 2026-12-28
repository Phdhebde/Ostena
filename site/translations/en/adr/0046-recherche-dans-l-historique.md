<!-- source: 2a18e50e0435 -->
# ADR-0046: Search in the history of the sessions

- **Status**: Accepted, implemented (line 11)
- **Date**: 2026-12-25
- **Scope**: milestone M5, lines 7 (this ADR) and 11 (implementation) of [plan-m5.md](../plan-m5.md)
- **Complements**: [ADR-0016](0016-transcripts-des-sessions.md) (transcripts), [ADR-0030](0030-applications-web-par-proxy-isole.md) (journal of the web applications), [ADR-0033](0033-conservation-et-purge.md) (purge), [ADR-0035](0035-chiffrement-des-enregistrements.md) (encryption), [ADR-0011](0011-socle-du-core-et-postgresql.md) (PostgreSQL)

## Context

After an incident, the auditor asks: "who ran `iptables -F` this year?". The core keeps everything that the terminals displayed, but each recording has to be opened to find out.

The exit criterion of M5: a search over 100 million events answers in less than 1 s at p95.

One difficulty dominates the others. The recordings are encrypted one by one and their key is destroyed at the purge (ADR-0035). An index in clear **would make a readable copy, alongside, of everything that was displayed**, passwords included, in the database and in its backups.

## Decision

### 1. PostgreSQL, without one more engine

The index is a table of the database of the core, with a GIN index. No embedded engine, no service, no extension.

### 2. The index contains no words, only their keyed fingerprints

- Each word is replaced by `HMAC-SHA-256(key of the month, normalised word)`, truncated to 32 bits. A search computes the fingerprint of the words requested and compares.
- **One key per month** (a twelfth of a mean year, counted since 1970), drawn at random, wrapped like the keys of the recordings. It is destroyed with the partition of the month: an old backup of the index becomes mute, like the recordings that it goes with.
- 32 bits are enough, because the result is **always verified**: the core opens the passage of the recording and looks for the real words in it. A collision costs a reading, never a false result.
- What remains visible to whoever reads the database without the key: how many passages share a same fingerprint within a month. This is much less than the text, but it is not nothing. The encrypted volume is still required.

### 3. One index row for a passage, not for a word or for a terminal line

- A **passage** groups 32 displayed lines at most. The index row carries the instant, the session, the segment, the position in the recording and the array of the distinct fingerprints.
- The table is **partitioned by month**. The search goes from the most recent month to the oldest and stops as soon as it has 50 results. A frequent word is therefore found in the last month, a rare word goes through twelve almost empty indexes: both are fast.

### 4. What is indexed

| Source | Content indexed |
|---|---|
| SSH terminal | what is displayed, escape sequences removed, the command of an `exec`, and the transfer notes (names of the files) |
| Web application in mode 1 | method, host and path of the journal `web-jsonl-v1`, which already has neither query nor body |
| Web application in the isolated browser ([ADR-0013](0013-applications-web-et-navigateur-isole.md)) | the same lines, taken from the recording of the screen; nothing of the images |
| RDP | nothing: the recording keeps only images. The title of the RemoteApp windows, first planned here, is not recorded ([ADR-0048](0048-remoteapp.md)) |
| VNC | nothing |

The keystrokes are not recorded (ADR-0016), hence not indexed. A command is found because the terminal displays it. A password typed without echo is neither in the recording nor in the index.

Recognising text in the image of a desktop (OCR) remains out of reach of version 1.0.

### 5. Splitting into words

Lower case, without accents. A word is a series of letters, digits and `_`, of 128 bytes at most. Two neighbouring words separated only by punctuation are also indexed **together**: `/etc/ssh/sshd_config` gives `etc`, `ssh`, `sshd_config`, `etc/ssh` and `ssh/sshd_config`. An IP address or the beginning of a path can therefore be searched as they are, without bringing back everything that contains a `10` or an `etc`.

A passage ends as soon as the current line is finished after 32 lines, and at the latest at 64 lines or 8 KiB. It can be read on its own, without anything of what precedes.

A terminal line is followed with its corrections (backspace, movements and erasures within the line): a command typed letter by letter is found whole. What was displayed then covered is kept.

The search finds the passages that contain **all** the words. A text between quotation marks must follow on exactly as it is, on a same line: the verification in the recording takes care of it. **No search by the beginning of a word or by pattern**: a fingerprint does not lend itself to it. This is the price of section 2, and the page says so.

### 6. When the index is made

After the sealing, by a background task that reads the recording again. Nothing is added to the path of a session. The task resumes where it was after a stop and also indexes the recordings older than the update. **A session in progress is therefore not found**; it is watched (ADR-0045).

On a pair, only the active node indexes; the index follows the replication of the database.

### 7. Who searches, and what remains of it

- Everyone searches in **their own** sessions. The role `audit` searches in all of them, with a reason, as for a replay.
- A result gives the person, the target, the instant, an excerpt of three lines, and opens the replay at this instant. The replay keeps its own reason and its own event.
- Event `recording.searched` (**granting**: without a trace, no result), with the reason and the number of excerpts shown. When the role `audit` sees the excerpt of someone else's session, a `recording.excerpt_shown` (also granting, in the same transaction) names the session, the person and the number of excerpts: their data export contains it. **The words searched do not appear in clear**: one sometimes searches for a password that has leaked. The chain keeps a keyed fingerprint of them, as for an `exec` command (ADR-0014).
- At most 200 passages opened per search and 4 searches at a time. Beyond that, or after 15 s, the page asks to be more specific. Codes: `SCH-E001` (search turned off, or no `recording_key`), `SCH-E002` (too long), `SCH-E003` (too many searches at a time).

### 8. Purge

The index rows of a recording are erased in the transaction that purges it. An empty partition is deleted, its key with it. A recording on legal hold keeps its own, and the key of its month. The erasure of a person changes nothing in the index, which does not carry their name.

## Measurements

100 million rows over twelve months, 10 words per row: nine drawn from a vocabulary of 200,000 words according to a Zipf distribution, one almost unique (address, number). 264 searches: one, two or three words, rare, very frequent, absent words. 50 results requested, the most recent first. Machine with 4 cores and 15 GiB, PostgreSQL 16 with its original settings.

| | Fingerprints per passage | Text and `tsvector` | `tantivy` 0.25 |
|---|---|---|---|
| p50 | 7 ms | 10 ms (1) | 8 ms |
| **p95** | **146 ms** | **more than 3 s** (1) | 256 to 277 ms |
| p99 | 189 ms | more than 3 s (1) | 406 to 501 ms |
| cold p95 (caches emptied) | 148 ms | not measured | not measured |
| Disk | 11 GiB, 8 of them index | 21 GiB, 9 of them index | 3.5 GiB |
| Construction | 6 min 32 s | 16 min 4 s | 10 min 18 s |
| Content readable without a key | no | yes | yes |
| Additional dependencies | 0 | 0 | about 125 crates |

(1) A sample of 47 of the 264 searches, stopped at 3 s: 10 of them were, those of the frequent words, for which PostgreSQL reads and sorts all the rows of the month before keeping 50. The p50 is that of the 37 others. One more index on the instant could help for those words; it was not tried, the text in clear being enough to reject the solution.

The passages are added to an index that is already full at a rate of 27,000 rows per second on one core.

These times do not include the verification in the recordings. Measured separately (line 11, non-optimised binary, 200 encrypted recordings of 600 KiB, warm system cache), it adds 0.2 s for 50 results and 0.8 s in the worst case, 200 passages opened for nothing. At p95, the total stays under 1 s; the worst case comes close to it. The two measurements were not made together on 100 million rows. The text is synthetic; a real terminal repeats its words more, which reduces the index and concentrates the results.

## Solutions rejected

- **`tantivy`**: the smallest on disk, and fast. But the index is a set of files beside the database: we would have to replicate it on the pair, back it up at the same instant, purge it and encrypt it ourselves. It adds some 125 crates to a security binary.
- **Full-text search of PostgreSQL on the text**: simple, with the search by the beginning of a word, but it keeps the text or its words in clear. One index row per displayed line also makes it twice as large, and too slow on the frequent words.
- **Elasticsearch or OpenSearch**: a Java virtual machine, excluded from the product.
- **No index, reading all the recordings**: hours over a year of history.

## Consequences

- No new dependency. The search requires `core.ssh.recording_key`, already mandatory in production: without it, nothing is indexed. One more key in the hierarchy of the recording keys, without a new setting.
- The disk of the database grows by about 110 bytes per displayed line: the sizing guide says so.
- The extraction of the text of a terminal is a new parser of hostile data: property tests and fuzz target.
- `[core.search] enabled = false` turns the indexing off. It is active by default: the index contains nothing that the recording does not already contain.
- **Known limits**: no search by the beginning of a word; no sessions in progress; nothing on the content of a desktop; a full-screen program (editor, monitor) gives a chopped text, some words of which may be missing.
