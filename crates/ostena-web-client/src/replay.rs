//! The player of the RDP recordings (ADR-0023, § 7): the recording served
//! by the core, read by the same strict reader as on the core
//! (`ostena_recorder::graphics`), one message at a time, so that the
//! portal holds the file once.
//!
//! [`Recording`] is plain Rust, tested natively; [`Replay`] is its binding.
//!
//! The recording is fed window after window (plan M3, PR 14b): when the
//! bytes fed are all read, [`Recording::starving`] says so until the next
//! window comes, and [`Recording::end_input`] says there is none. The
//! reader holds only what it has not yet returned.
//! The portal draws each message at its time with the viewer of the live
//! session: kind 1 is EGFX PDUs, kind 2 a bitmap update, as the gateway
//! hands them over; a VNC recording (ADR-0029, section 10) has kind 3
//! only, a picture of the screen (`width u16 ‖ height u16 ‖ access unit`,
//! big-endian), decoded by `WebCodecs`. An isolated browser (ADR-0013) has
//! kind 4, a picture of the page of the same form with a JPEG, and kind 5,
//! the journal line of a request, as JSON.

use ostena_recorder::graphics::{Content, GraphicsReader, Limits, Message};
use wasm_bindgen::prelude::wasm_bindgen;

/// Kind of an EGFX message, as `GraphicsKind` of `ostena-frame`.
pub const EGFX: u8 = 1;
/// Kind of a bitmap update.
pub const BITMAP: u8 = 2;
/// Kind of a picture of a VNC screen.
pub const SCREEN: u8 = 3;
/// Kind of a picture of an isolated browser.
pub const IMAGE: u8 = 4;
/// Kind of the journal line of a request of an isolated browser.
pub const REQUEST: u8 = 5;

/// A picture after its size.
fn picture(width: u16, height: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// A recording being read.
#[derive(Debug)]
pub struct Recording {
    reader: GraphicsReader,
    width: u16,
    height: u16,
    started_ms: u64,
    /// The message read last: time, kind, bytes.
    current: Option<(u64, u8, Vec<u8>)>,
    /// The end block was read: the recording is complete.
    complete: bool,
    /// Why the reading stopped before the end block.
    error: Option<String>,
    /// No more bytes will come.
    input_ended: bool,
    /// The bytes fed are all read: the next window is awaited.
    starving: bool,
}

impl Recording {
    /// The whole recording in `bytes`, its header read.
    ///
    /// # Errors
    ///
    /// The header is missing or malformed (`REC-E…`).
    pub fn new(bytes: &[u8]) -> Result<Self, String> {
        let mut recording = Self::first_window(bytes)?;
        recording.end_input();
        Ok(recording)
    }

    /// The first window of a recording, its header read; the next ones
    /// come by [`Self::feed`].
    ///
    /// # Errors
    ///
    /// The header is missing or malformed (`REC-E…`).
    pub fn first_window(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = GraphicsReader::new(Limits::default());
        reader.feed(bytes);
        let header = match reader.next_unit() {
            Ok(Some(unit)) => match unit.content {
                Content::Header(header) => header,
                _ => return Err("REC-E001".into()),
            },
            Ok(None) => return Err("REC-E005".into()),
            Err(e) => return Err(e.code().into()),
        };
        Ok(Self {
            reader,
            width: header.width,
            height: header.height,
            started_ms: header.started_ms,
            current: None,
            complete: false,
            error: None,
            input_ended: false,
            starving: false,
        })
    }

    /// Takes the next window of the recording.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.input_ended {
            return;
        }
        self.reader.feed(bytes);
        self.starving = false;
    }

    /// No more bytes will come: a message cut at the end is `REC-E005`.
    pub fn end_input(&mut self) {
        self.input_ended = true;
        self.starving = false;
    }

    /// Whether the reading waits for the next window.
    pub fn starving(&self) -> bool {
        self.starving
    }

    /// Reads the next message; `false` at the end, complete or not.
    pub fn advance(&mut self) -> bool {
        self.current = None;
        if self.complete || self.error.is_some() {
            return false;
        }
        match self.reader.next_unit() {
            Ok(Some(unit)) => match unit.content {
                Content::Message {
                    time_ms, message, ..
                } => {
                    self.current = Some(match message {
                        Message::Egfx(pdu) => (time_ms, EGFX, pdu),
                        Message::Bitmap(update) => (time_ms, BITMAP, update),
                        Message::Screen {
                            width,
                            height,
                            h264,
                        } => (time_ms, SCREEN, picture(width, height, &h264)),
                        Message::Image {
                            width,
                            height,
                            jpeg,
                        } => (time_ms, IMAGE, picture(width, height, &jpeg)),
                        Message::Request(line) => (time_ms, REQUEST, line),
                    });
                    true
                }
                Content::End { .. } => {
                    self.complete = true;
                    false
                }
                Content::Header(_) => {
                    self.error = Some("REC-E001".into());
                    false
                }
            },
            // More bytes may come: the next window is awaited.
            Ok(None) if !self.input_ended => {
                self.starving = true;
                false
            }
            // The bytes end before the end block: cut, sealed incomplete.
            Ok(None) => {
                self.error = Some("REC-E005".into());
                false
            }
            Err(e) => {
                self.error = Some(e.code().into());
                false
            }
        }
    }

    /// The current message: time since the start (ms), kind, bytes.
    pub fn current(&self) -> Option<(u64, u8, &[u8])> {
        self.current.as_ref().map(|(t, k, d)| (*t, *k, &d[..]))
    }

    /// Takes the bytes of the current message.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        self.current.as_mut().map(|(_, _, d)| std::mem::take(d))
    }

    /// Desktop size at the start.
    pub fn size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// Start, Unix milliseconds.
    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }

    /// Whether the end block was read.
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// The code that stopped the reading before the end block.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// Lossless below 2^53 ms: about 285 000 years.
#[expect(
    clippy::cast_precision_loss,
    reason = "milliseconds of a recording, far below 2^53"
)]
fn js_number(v: u64) -> f64 {
    v as f64
}

/// The binding of [`Recording`] to JavaScript.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Replay {
    recording: Recording,
}

#[wasm_bindgen]
impl Replay {
    /// The recording in `bytes`, its header read.
    ///
    /// # Errors
    ///
    /// The code (`REC-E…`) of a missing or malformed header.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<Self, String> {
        Recording::new(bytes).map(|recording| Self { recording })
    }

    /// The first window of a recording read by windows, its header read.
    ///
    /// # Errors
    ///
    /// The code (`REC-E…`) of a missing or malformed header.
    #[wasm_bindgen(js_name = firstWindow)]
    pub fn first_window(bytes: &[u8]) -> Result<Replay, String> {
        Recording::first_window(bytes).map(|recording| Self { recording })
    }

    /// Takes the next window.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.recording.feed(bytes);
    }

    /// No more windows will come.
    #[wasm_bindgen(js_name = endInput)]
    pub fn end_input(&mut self) {
        self.recording.end_input();
    }

    /// Whether the reading waits for the next window: `next()` gave
    /// `false` without the end.
    pub fn starving(&self) -> bool {
        self.recording.starving()
    }

    /// Desktop width at the start.
    pub fn width(&self) -> u16 {
        self.recording.size().0
    }

    /// Desktop height at the start.
    pub fn height(&self) -> u16 {
        self.recording.size().1
    }

    /// Start, Unix milliseconds.
    #[wasm_bindgen(js_name = startedMs)]
    pub fn started_ms(&self) -> f64 {
        js_number(self.recording.started_ms())
    }

    /// Reads the next message; `false` at the end, complete or not.
    #[wasm_bindgen(js_name = next)]
    pub fn advance(&mut self) -> bool {
        self.recording.advance()
    }

    /// Time of the current message since the start, milliseconds.
    pub fn time(&self) -> f64 {
        self.recording
            .current()
            .map_or(0.0, |(t, _, _)| js_number(t))
    }

    /// Kind of the current message: 1 EGFX, 2 bitmap, 0 none.
    pub fn kind(&self) -> u8 {
        self.recording.current().map_or(0, |(_, k, _)| k)
    }

    /// The bytes of the current message, once.
    #[wasm_bindgen(js_name = takeData)]
    pub fn take_data(&mut self) -> Vec<u8> {
        self.recording.take().unwrap_or_default()
    }

    /// Whether the end block was read.
    pub fn complete(&self) -> bool {
        self.recording.complete()
    }

    /// The code that stopped the reading before the end block, or
    /// `undefined`.
    pub fn error(&self) -> Option<String> {
        self.recording.error().map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]

    use super::*;
    use ostena_recorder::EndReason;
    use ostena_recorder::graphics::{GraphicsWriter, Header};

    /// An EGFX PDU of `len` bytes, its own length in its header.
    fn pdu(cmd: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0x5a; len];
        p[..2].copy_from_slice(&cmd.to_le_bytes());
        p[2..4].fill(0);
        p[4..8].copy_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
        p
    }

    fn recording(end: bool) -> (Vec<u8>, Vec<Vec<u8>>) {
        let header = Header {
            profile: ostena_recorder::graphics::Profile::Rdp,
            session: [4; 16],
            started_ms: 1_700_000_000_000,
            width: 1280,
            height: 720,
        };
        let mut out = Vec::new();
        let mut w = GraphicsWriter::new(&header, &mut out);
        let messages = vec![pdu(0x0b, 16), pdu(0x0c, 12)];
        w.pdu(0, &messages[0], &mut out);
        w.bitmap(40, b"bitmap update", &mut out);
        w.pdu(6_000, &messages[1], &mut out);
        if end {
            w.end(6_010, EndReason::Closed, &mut out);
        }
        (out, messages)
    }

    #[test]
    fn messages_come_back_at_their_time() {
        let (bytes, messages) = recording(true);
        let mut r = Recording::new(&bytes).unwrap();
        assert_eq!(r.size(), (1280, 720));
        assert_eq!(r.started_ms(), 1_700_000_000_000);
        let mut read = Vec::new();
        while r.advance() {
            let (time, kind, _) = r.current().unwrap();
            read.push((time, kind, r.take().unwrap()));
        }
        assert_eq!(
            read,
            [
                (0, EGFX, messages[0].clone()),
                (40, BITMAP, b"bitmap update".to_vec()),
                (6_000, EGFX, messages[1].clone()),
            ]
        );
        assert!(r.complete());
        assert_eq!(r.error(), None);
        assert!(!r.advance());
    }

    /// Plan M3, PR 14b: fed window after window, of any size from the
    /// header on, the same messages, the reader waiting between windows
    /// and holding only what it has not returned.
    #[test]
    fn windows_give_the_same_messages() {
        let (bytes, _) = recording(true);
        let mut whole = Recording::new(&bytes).unwrap();
        let mut expected = Vec::new();
        while whole.advance() {
            let (time, kind, _) = whole.current().unwrap();
            expected.push((time, kind, whole.take().unwrap()));
        }
        // The header is in the first window (4 MiB in the portal): the
        // shortest first window that holds it.
        let header_len = (1..bytes.len())
            .find(|n| Recording::first_window(&bytes[..*n]).is_ok())
            .unwrap();
        for size in [1, 2, 7, 33, 1000] {
            let (first, rest) = bytes.split_at(header_len);
            let mut r = Recording::first_window(first).unwrap();
            let mut windows = rest.chunks(size);
            let mut read = Vec::new();
            loop {
                if r.advance() {
                    let (time, kind, _) = r.current().unwrap();
                    read.push((time, kind, r.take().unwrap()));
                    continue;
                }
                if !r.starving() {
                    break;
                }
                assert!(r.reader.pending() <= size + header_len + 64);
                match windows.next() {
                    Some(w) => r.feed(w),
                    None => r.end_input(),
                }
            }
            assert_eq!(read, expected, "{size}");
            assert!(r.complete(), "{size}");
        }
        // Cut: the end of the input says so.
        let (bytes, _) = recording(false);
        let mut r = Recording::first_window(&bytes).unwrap();
        while r.advance() {}
        assert!(r.starving());
        r.end_input();
        assert!(!r.advance());
        assert_eq!(r.error(), Some("REC-E005"));
    }

    #[test]
    fn a_vnc_recording_gives_its_pictures() {
        let header = Header {
            profile: ostena_recorder::graphics::Profile::Vnc,
            session: [5; 16],
            started_ms: 1_700_000_000_000,
            width: 640,
            height: 480,
        };
        let idr = [0u8, 0, 0, 1, 0x65, 0x88];
        let mut bytes = Vec::new();
        let mut w = GraphicsWriter::new(&header, &mut bytes);
        w.screen(200, (640, 480), &idr, &mut bytes);
        w.end(300, EndReason::Closed, &mut bytes);
        let mut r = Recording::new(&bytes).unwrap();
        assert!(r.advance());
        let (time, kind, data) = r.current().unwrap();
        assert_eq!((time, kind), (200, SCREEN));
        assert_eq!(data[..4], [2, 128, 1, 224]);
        assert_eq!(data[4..], idr);
        assert!(!r.advance());
        assert!(r.complete());
    }

    #[test]
    fn an_isolated_browser_gives_its_pictures_and_requests() {
        let header = Header {
            profile: ostena_recorder::graphics::Profile::Web,
            session: [5; 16],
            started_ms: 1_700_000_000_000,
            width: 640,
            height: 480,
        };
        let jpeg = [
            0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 1, 0xe0, 2, 0x80, 1, 1, 0x11, 0,
        ];
        let line = format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1,\"session\":\"{}\",\"kind\":\"request\",\
             \"origin\":\"https://bmc.lan.example\",\"method\":\"GET\",\"path\":\"/\",\"status\":200,\
             \"bytes_in\":0,\"bytes_out\":0,\"duration_ms\":4}}",
            "05050505-0505-0505-0505-050505050505"
        );
        let mut bytes = Vec::new();
        let mut w = GraphicsWriter::new(&header, &mut bytes);
        w.request(100, line.as_bytes(), &mut bytes);
        w.image(200, (640, 480), &jpeg, &mut bytes);
        w.end(300, EndReason::Closed, &mut bytes);
        let mut r = Recording::new(&bytes).unwrap();
        assert!(r.advance());
        assert_eq!(r.current().unwrap(), (100, REQUEST, line.as_bytes()));
        assert!(r.advance());
        let (time, kind, data) = r.current().unwrap();
        assert_eq!((time, kind), (200, IMAGE));
        assert_eq!(data[..4], [2, 128, 1, 224]);
        assert_eq!(data[4..], jpeg);
        assert!(!r.advance());
        assert!(r.complete());
    }

    #[test]
    fn a_cut_or_altered_recording_stops_with_its_code() {
        let (bytes, _) = recording(false);
        let mut r = Recording::new(&bytes).unwrap();
        let mut n = 0;
        while r.advance() {
            n += 1;
        }
        assert_eq!((n, r.complete(), r.error()), (3, false, Some("REC-E005")));

        let (mut bytes, _) = recording(true);
        let last = bytes.len() - 1;
        bytes.push(0);
        bytes[last] ^= 0xff;
        let mut r = Recording::new(&bytes).unwrap();
        while r.advance() {}
        assert!(!r.complete());
        assert!(r.error().is_some());

        assert_eq!(Recording::new(b"").unwrap_err(), "REC-E005");
        assert_eq!(Recording::new(b"not a recording").unwrap_err(), "REC-E001");
    }
}
