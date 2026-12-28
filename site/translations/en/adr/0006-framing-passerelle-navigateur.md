<!-- source: 3a2e0349eeea -->
# ADR-0006: Binary framing between the gateway and the browser

- **Status**: Accepted
- **Date**: 2026-11-11
- **Revision**: 2026-11-30, PR 12 (web SSH) and PR 13 (browser RDP): version 2, three types for the terminal and two for the graphics ("v2 types")
- **Revision**: 2026-11-30, PR 17 (RDP channels): v2 type `0x32` for the text clipboard, and functions of the session in the v2 HelloAck ("v2 types (text clipboard)")
- **Revision**: 2026-12-24 — version 4, one type for the message of a supervisor ("v4 types")
- **Revision**: 2026-12-25 — version 5, two types for the person's sign-in with their identity provider ("v5 types")
- **Revision**: 2026-12-25 — version 4 again, two types for the files that an application in the isolated browser asks for, and the file types served for the first time ("v4 types (files)")
- **Revision**: 2026-12-22 — version 3, one type for the keyboard layout of an RDP session ("v3 types")

## Context

The web portal opens a session (SSH, RDP, VNC, web application) in the browser. The gateway and the web client exchange frames over a WebSocket encrypted by TLS: keyboard, mouse and touch inputs in one direction, screen updates in the other, plus the clipboard, the files and the live audit.

Constraints:
- less than 20 ms of added latency, hence **an input must never wait for an image**;
- decoding without a copy and without an allocation on the hot path;
- a single code for the gateway and for the browser, compiled to WebAssembly (`no_std` + `alloc`);
- a format that makes it possible to resume a session after a cut;
- no secret in the frames.

## Decision

### Header

Everything is in big-endian. **This header is frozen for all the versions**; only the payloads evolve.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version: 0 during the negotiation, then the negotiated version |
| 1 | 1 | type |
| 2 | 1 | flags: bit 0 `MORE` (a fragment follows), the others reserved at 0 |
| 3 | 1 | reserved, 0 |
| 4 | 2 | channel |
| 6 | 2 | length of the payload |
| 8 | 8 | sequence number |

- **Bounds**: each type has a maximum length. A header that announces more is refused as soon as it is read, even before the payload arrives.
- **Two decoding modes**:
  - message: a buffer contains exactly one frame, this is the case of a WebSocket message. A truncated or extended frame is refused;
  - stream: the decoder returns "incomplete" as long as the bytes have not all been received.

### v1 types

| Code | Type | Direction | Maximum payload |
|---|---|---|---|
| `0x01` | Hello: mask of the supported versions, capabilities (0 in v1) | browser → gateway | 8 B |
| `0x02` | HelloAck: version retained | gateway → browser | 8 B |
| `0x03` | Close: reason code | both | 4 B |
| `0x04` | Error: code (number `FRM-E0xx` or other) and detail, **without text** | both | 4 B |
| `0x05`, `0x06` | Ping, Pong: u64 token | both | 8 B |
| `0x07` | Ack: highest sequence number received without a gap | both | 8 B |
| `0x08` | Resume: highest sequence number received before the cut | both | 8 B |
| `0x10` | Keyboard: scancode or keysym, press or release, modifiers | browser → gateway | 8 B |
| `0x11` | Mouse: absolute position, buttons, wheels | browser → gateway | 9 B |
| `0x12` | Touch: identifier, phase, position, pressure | browser → gateway | 9 B |
| `0x20` | Display update: codec, rectangle, data (can be fragmented) | gateway → browser | 9 B + 16 KiB |
| `0x21` | Imposed size | gateway → browser | 6 B |
| `0x22` | Request to change the size | browser → gateway | 6 B |
| `0x30` | Clipboard: offer of formats | both | 4 B |
| `0x31` | Clipboard: data (can be fragmented) | both | 1 B + 16 KiB |
| `0x40` | File: announcement (identifier, size, name) | both | 13 B + 255 B |
| `0x41` | File: chunk (identifier, offset, data) | both | 12 B + 16 KiB |
| `0x42` | File: end (32-byte fingerprint computed outside this crate) | both | 36 B |
| `0x43` | File: cancellation | both | 6 B |
| `0x50` | Presence of observers and recording in progress ([ADR-0045](0045-supervision-des-sessions-en-direct.md), section 5) | gateway → browser | 4 B |

- **Direction**: each type indicates the directions where it is allowed. The decoder refuses a type received in a forbidden direction (`FRM-E005`), and the encoder refuses to produce it.
- **Channels**: the control and the audit are always on channel 0.
- **Fields**: all have a domain. The unknown values (codec, phase, button, format) and the non-zero reserved fields are refused. Decoding then encoding again an accepted frame gives back exactly the same bytes.

### v2 types (terminal)

Version 2 adds the terminal of web SSH (ADR-0020, § 4). The v1 frames carry no terminal: their keyboard frames are scancodes or keysyms, whereas the terminal of the browser produces text, pastes and IME input included. The header does not change; v1 can still be negotiated.

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x13` | Terminal input: bytes typed or pasted (can be fragmented) | browser → gateway | 1 KiB per fragment, 1 B at least | inputs |
| `0x23` | Terminal output: bytes from the target (can be fragmented) | gateway → browser | 16 KiB per fragment, 1 B at least | display (bulk) |
| `0x24` | Size of the terminal: columns, rows (u16 each, from 1 to 10,000) | browser → gateway | 4 B | inputs |

- **Version of appearance**: each type carries the first version that knows it. A version 1 frame that carries a v2 type is refused (`FRM-E003`), at the reading as at the writing. The mask of the versions announced by the crate covers all the versions up to its own (`0b11`): a peer that speaks only v1 negotiates v1, without a terminal.
- **Input**: the fragments of 1 KiB at most bound the wait of a keystroke behind a long paste. The bytes are not checked as UTF-8: a sequence can be cut between two fragments, and the target receives them as from an SSH client. The gateway passes on each fragment as soon as it is received, without reassembly.
- **Size**: a pending size is replaced by the most recent one, like `0x22`. The bounds are those of the transcripts (ADR-0016).
- **Closing**: a terminal session ends with `Close`, whose reason says why: 1 closed (by the user or the target), 2 maximum duration reached, 3 inactivity, 4 revoked, 5 shutdown of the agent, 6 error (including the loss of the transcript), 7 frame refused, 8 target unreachable. A type that the session does not serve (keyboard, mouse, clipboard, files) is refused by `Error` (code 4, detail: the type), then `Close` 7.

**Clipboard and files in both directions**: the format allows the clipboard and the file transfer in both directions. **The filtering according to the permissions of the grant (clipboard to or from the target, upload or download of files) belongs to the session layer, not to this crate.** The decoder accepts a well-formed frame; it is the session that decides to pass it on or to refuse it, according to the permissions carried by the grant.

### v2 types (RDP graphics)

Version 2 also adds the graphical relay of RDP in the browser (ADR-0019, § 5), with the same rules of version of appearance (`FRM-E003` for a v2 type in a v1 frame).

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x14` | Graphics acknowledgement: `FRAME_ACKNOWLEDGE` (frame, queue depth, frames decoded) or `QOE_FRAME_ACKNOWLEDGE` (frame, timestamp, differences) of the browser | browser → gateway | 16 B | control |
| `0x25` | Graphics PDU: nature (EGFX, bitmap), then PDUs decompressed and validated by the agent (can be fragmented) | gateway → browser | 1 B + 16 KiB | display |

- **Decoding capabilities**: in v2, the capabilities field of the Hello carries what the browser decodes (bit 0: AVC420 through WebCodecs, bit 1: AVC444, bit 2: tiles in WebAssembly); another bit is refused (`FRM-E007`). That of the HelloAck carries the functions of the session (next section).

### v2 types (text clipboard)

Version 2 adds the text clipboard of an RDP session (ADR-0019, § 11), with the same rules of version of appearance: a `0x32` in a v1 frame is refused (`FRM-E003`).

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x32` | Text clipboard: UTF-8 text copied on one side, to be pasted on the other (can be fragmented; empty admitted) | both | 16 KiB | clipboard |

- **Why one more type**: `0x30` and `0x31` (v1) describe a deferred exchange with several formats (offer, then data of a chosen format) that nothing uses yet. The clipboard of M2 is text only, sent as soon as it is copied: a dedicated type has no format identifier to validate nor to misuse, and the gateway has only one case to bound.
- **Functions of the session**: in v2, the capabilities field of the HelloAck carries the functions that the right grants to the browser (bit 0: clipboard to the target, bit 1: clipboard from the target); another bit is refused (`FRM-E007`), and the field stays 0 in v1. The browser calls the Clipboard API only in the directions announced, and refuses a `0x32` received without bit 1 (`FRM-E008`, the session is closed). The gateway checks again: a text received without the right, beyond the maximum size or that is not UTF-8 is refused by an Error frame (code `0x0100`, outside the numbers `FRM-E0xx` that close the session; detail `0x32`) and the session goes on.
- **Size**: the browser bounds a text to 256 KiB (reassembly included); the agent applies its own bound, `[rdp] clipboard_max_size`.

### v3 types (keyboard layout)

Version 3 adds one type, with the same rules of version of appearance: a `0x15` in a v1 or v2 frame is refused (`FRM-E003`).

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x15` | Keyboard layout: Windows identifier (u32), 0 for that of the target | browser → gateway | 4 B | control |

- **Place**: first frame of the browser after the HelloAck of an RDP session. The agent waits for it before reaching the target, which receives the layout at the connection and no more afterwards.
- **Compatibility**: an agent that stayed at v2 receives nothing; a browser that stayed at v2 is not waited for. In both cases the target keeps its layout, as before.
- **Check**: the frame accepts any u32; the admitted list is applied by the agent (ADR-0019, section 14).

### v4 types (message of a supervisor)

Version 4 adds one type: a `0x51` in a v1 to v3 frame is refused (`FRM-E003`).

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x51` | Message of a supervisor: one line of UTF-8 text, without a control character (`FRM-E008` otherwise) | gateway → browser | 1 KiB | audit |

- **Compatibility**: the agent sends nothing to a browser that stayed at v3; in a terminal, it then writes the message in the displayed flow (ADR-0045, section 3).
- **Closing**: reason 9 of the Close frame says that a supervisor cut the session. It does not require version 4: an older portal displays an end of session without further detail.

### v4 types (files)

The isolated browser (ADR-0013) is the first to serve files. It uses the types `0x40` to `0x43` of version 1, and two others, added to version 4 before its first publication:

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x44` | File: request of the application (number, several files or a single one) | gateway → browser | 5 B | files |
| `0x45` | File: answer of the person (number, number of files that follow, 0 to refuse) | browser → gateway | 6 B | files |

- **Upload**: answer, then each file one after the other: announcement, chunks in order, end. An upload that nothing asked for is refused.
- **Unknown size**: the announcement of a download whose source does not tell the size carries `2^64 - 1`. The end is authoritative.
- **Fingerprint**: SHA-256 of the whole file, verified by the one that receives.
- **Cancellation**: in both directions; the one that receives it throws away what it already has.

### v5 types (sign-in to Entra ID)

Version 5 adds two types, to open a machine joined to Entra ID ([ADR-0049](0049-acces-aux-parcs-windows-existants.md), section 3):

| Code | Type | Direction | Maximum payload | Class |
|---|---|---|---|---|
| `0x52` | Sign-in requested: the `https` address where the person signs in | gateway → browser | 8 KiB | control |
| `0x16` | Answer of the provider, as it came back to the page | browser → gateway | 8 KiB | control |

- **Content**: visible ASCII characters only (`FRM-E008` otherwise). The page opens the address only if it is in `https`.
- **Compatibility**: the agent refuses the session of a page that stayed at v4, with a message that asks to reload it. No other session is concerned.

### Fragmentation

- **16 KiB is a maximum, not a fixed size.** The size of the fragments is a parameter of the sender, for example 4 KiB on a slow link, without a change of format; the decoder accepts any size up to 16 KiB.
- **What it guarantees**: an input never waits more than one fragment being sent. At worst, about 13 ms behind 16 KiB at 10 Mbit/s, and 3 ms with fragments of 4 KiB.
- **Mechanics**: each fragment repeats the metadata of the message (codec and rectangle, or format). `MORE` is set on all but the last.
- **Reassembly**: it is done per type and per channel, outside the hot path, with a bounded size and a bounded number of messages in progress (`FRM-E011`). The files are not fragmented: each chunk carries its offset.

### Sequence numbers and resumption

- **Numbering**: the sequence is a u64 per direction. **It begins at 0** with the first frame of each direction (Hello for the browser, HelloAck for the gateway) and increases by 1 at each frame, all channels together.
- **Order**: the number is assigned at the exit of the scheduler, hence the order on the network is always the order of the numbers.
- **Check**: the receiver requires consecutive numbers; a duplicate or a gap is refused (`FRM-E010`).
- **Acknowledgement**: Ack makes it possible to acknowledge. The sender keeps what has not been acknowledged.
- **Resumption**: after a reconnection, Resume indicates the last number received, and the sender sends the rest again. The receiver then resumes at the expected number. **The resumption itself is not implemented here**, but the format allows it without a change.

### Version negotiation

1. The browser sends Hello in version 0, with the mask of the versions that it supports (bit `v-1` for version `v`).
2. The gateway retains **the highest common version** and answers HelloAck, or Error `FRM-E009` ("no common version") then Close.
3. Only Hello and HelloAck always use version 0; Error and Close accept it too, to be able to refuse a negotiation.
4. Any other frame before the negotiation is refused (`FRM-E013`), and so is a second negotiation.

### Scheduling

- **Structure**: a pure `Scheduler`, without a runtime. The session loop, tokio on the gateway or the event loop of the browser, entrusts frames to it and takes them back when the transport can write.
- **Strict priority**: control > inputs > audit > bulk data.
- **Bulk data**: display, clipboard and files share the rest through a round robin weighted by bytes (*deficit round robin*), so that a file transfer does not starve the screen.
- **Merging**: a pending mouse movement is replaced by the next one if the buttons have not changed; a click is never lost. A pending request to change the size is replaced by the most recent one.
- **Saturation**: a full queue is refused (`FRM-E012`) and it is up to the caller to decide.

### No secret in the frames

- **No frame carries a secret or a token.** The authentication takes place in the WebSocket handshake, before the first frame. The crate therefore needs no `Secret` type, which leaves it `no_std`.
- **Contract for the gateway** (implementation to come):
  - **the grant NEVER goes in the URL of the WebSocket**: URLs end up in the logs of proxies and servers, in the history of the browser and in the `Referer` headers. It goes either through the header `Sec-WebSocket-Protocol`, or through an **`HttpOnly`, `SameSite=Strict`, single-use cookie**, set by the portal just before the opening and invalidated at its first use;
  - **the gateway checks the `Origin` header against an authorised list** before accepting the WebSocket. This is the protection against *cross-site WebSocket hijacking*: a browser sends the cookies with a WebSocket opened by any site;
  - the future resumption ticket will follow the same rules.
- **User data**: the keyboard, the clipboard and the files carry, by nature, what the user types or copies, passwords included. Their types have a `Debug` that displays nothing (`KeyInput([REDACTED])`) or only the length (`Opaque(n octets)`), and no `Display`. There is no free text field: the errors are codes.
- **File name**: it is the only text field. It must be in UTF-8, be 1 to 255 bytes long and contain only one path component. Refused are:
  - the control characters and `< > : " / \ | ? *`;
  - `.` and `..`;
  - a final dot or space;
  - the reserved names of Windows (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, and their superscript variants), with or without an extension, whatever the case.

### Codes

| Code | Refusal |
|---|---|
| `FRM-E001` | truncated frame |
| `FRM-E002` | extra bytes |
| `FRM-E003` | version unknown, not negotiated, or repeated negotiation |
| `FRM-E004` | unknown type |
| `FRM-E005` | type forbidden in this direction |
| `FRM-E006` | length out of bounds for the type |
| `FRM-E007` | unknown flag, non-zero reserved byte or field |
| `FRM-E008` | field outside its domain (including the file name) |
| `FRM-E009` | no common version |
| `FRM-E010` | unexpected sequence (duplicate or gap) |
| `FRM-E011` | invalid fragmentation |
| `FRM-E012` | sending queue full |
| `FRM-E013` | frame received before the negotiation |
| `FRM-E014` | invalid channel for the type |

### Implementation

- **`ostena-frame`**: `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, **without any dependency**. `Display` and `core::error::Error` are written by hand.
- **Decoding**: `Frame<'a>` borrows the buffer and the payloads are read at fixed positions. A test with `dhat` proves the absence of allocation at the decoding and in the check of the sequences.
- **WebAssembly**: the CI builds the crate for `wasm32-unknown-unknown`.

## Consequences

- The gateway and the web client share the same format code: a divergence between the two is impossible.
- Version 2 (terminal, RDP graphics) is negotiated as planned, without changing the header: the v1 frames remain valid in v2.
- Making the format evolve requires a new version, negotiated. The header never changes.
- The check of the permissions (clipboard, files) and the resumption of a session remain to be written in the session layer.
- **Verification**:
  - unit tests per type and per rule;
  - proptest properties: encoding then decoding gives back the identical frame; any truncated or extended frame is refused; a type received in the wrong direction is refused; the scheduler never lets out a frame of a lower class as long as a frame of a higher class is waiting;
  - two fuzz targets (`frame_decode`, `frame_reassembly`), which also check that decoding then encoding again gives back the same bytes; their corpora are replayed on the stable toolchain;
  - a bench: about 26 ns to decode an input frame on the development machine, for an objective of 50 ns. It is displayed in CI without a blocking threshold, as for ADR 0005.
