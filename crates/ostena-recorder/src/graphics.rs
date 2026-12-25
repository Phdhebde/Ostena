//! The recording of an RDP session (ADR-0023), or of a VNC screen
//! (ADR-0029, section 10): a Matroska file written live by the agent and
//! read back strictly by the core, the verifier and the player.
//!
//! **File**: an EBML header, a segment of unknown size with its `Info`
//! (the session as `SegmentUUID`, its start as `DateUTC`, milliseconds as
//! the time unit) and two tracks, then clusters of unknown size made of
//! `SimpleBlock`s:
//!
//! - track 1, `S_OSTENA/RDPGFX` (metadata, private): every message
//!   relayed, in order, one block each ([`kind`]); this is what the player
//!   of the portal replays exactly, with the decoders of the live viewer;
//! - track 2, `V_MPEG4/ISO/AVC`: the H.264 stream of one surface, as the
//!   target sent it (Annex B, in-band parameter sets), readable by common
//!   players. Its samples are **cut out** of their EGFX PDU (block kind
//!   [`kind::SPLICED`]), never stored twice: the PDU is rebuilt by putting
//!   the video block back at the offset its private block names.
//!
//! **VNC profile** (`S_OSTENA/VNC`): the private track carries only
//! [`kind::SCREEN`] blocks (the size of the screen), each followed by its
//! picture on the video track, encoded by the agent ([`crate::h264`]); the
//! first picture, and the first after a change of size, is a key picture.
//! A file has one profile; the kinds of the others are refused.
//!
//! **Web profile** (`S_OSTENA/WEB`, ADR-0013): an application in the isolated
//! browser of an agent. The private track carries [`kind::IMAGE`] blocks, each
//! followed on the video track (`V_MJPEG`) by the image as the browser made
//! it, whole, and [`kind::REQUEST`] blocks: a line of the journal of the web
//! applications ([`crate::web`]), without its newline. The end block closes
//! the file: there is no `end` line.
//!
//! A cluster opens with the first block, then with the first block at
//! [`CLUSTER_SPAN_MS`] or more after the start of the current cluster. An
//! end block ([`kind::END`]) is the last one; a stream without it is
//! incomplete (`REC-E005`). The reader accepts only what the writer
//! writes: the same bytes from the same calls, and a file has one
//! encoding only.

use std::ops::Range;

use crate::error::RecorderError;
use crate::event::EndReason;
use crate::mkv::{self, put_bytes, put_id, put_size, put_uint};
use crate::{jpeg, web};

/// The kinds of the blocks of the private track (first byte of a block).
pub mod kind {
    /// A whole EGFX PDU, header included.
    pub const PDU: u8 = 1;
    /// An EGFX PDU whose H.264 stream is the next block, on the video
    /// track: `offset u32 ‖ PDU without it`.
    pub const SPLICED: u8 = 2;
    /// A bitmap update (`TS_UPDATE_BITMAP_DATA`), as relayed.
    pub const BITMAP: u8 = 3;
    /// A picture of a VNC screen, the next block on the video track:
    /// `width u16 ‖ height u16` (VNC profile only).
    pub const SCREEN: u8 = 4;
    /// An image of an isolated browser, the next block on the video track:
    /// `width u16 ‖ height u16` (web profile only).
    pub const IMAGE: u8 = 5;
    /// A line of the journal of a web application (web profile only).
    pub const REQUEST: u8 = 6;
    /// The end: `reason u8`.
    pub const END: u8 = 15;
}

/// Track of the relayed messages.
pub const TRACK_GRAPHICS: u8 = 1;
/// Track of the H.264 stream.
pub const TRACK_VIDEO: u8 = 2;
/// Codec of the private track.
pub const CODEC_GRAPHICS: &str = "S_OSTENA/RDPGFX";
/// Codec of the private track of a VNC recording.
pub const CODEC_SCREEN: &str = "S_OSTENA/VNC";
/// Codec of the video track.
pub const CODEC_VIDEO: &str = "V_MPEG4/ISO/AVC";
/// Codec of the private track of a web recording.
pub const CODEC_WEB: &str = "S_OSTENA/WEB";
/// Codec of the video track of a web recording.
pub const CODEC_IMAGES: &str = "V_MJPEG";
/// Longest span of a cluster.
pub const CLUSTER_SPAN_MS: u64 = 5_000;
/// Largest relayed message (a PDU or a bitmap update, ADR-0019).
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Largest header: past it without the tracks, the stream is refused.
const MAX_HEADER: usize = 1024;
/// Milliseconds from the Unix epoch to the Matroska one (2001-01-01).
const MATROSKA_EPOCH_MS: u64 = 978_307_200_000;
/// Largest block: a message, its kind and offset, the block header.
const MAX_BLOCK: usize = MAX_MESSAGE + 16;
/// Length of an EGFX PDU header.
const PDU_HEADER: usize = 8;

/// What a recording records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// What the agent relayed of an RDP session (ADR-0023).
    #[default]
    Rdp,
    /// The screen of a VNC session, encoded by the agent (ADR-0029).
    Vnc,
    /// The images and the requests of an isolated browser (ADR-0013).
    Web,
}

impl Profile {
    const fn codec(self) -> &'static str {
        match self {
            Self::Rdp => CODEC_GRAPHICS,
            Self::Vnc => CODEC_SCREEN,
            Self::Web => CODEC_WEB,
        }
    }

    const fn video_codec(self) -> &'static str {
        match self {
            Self::Rdp | Self::Vnc => CODEC_VIDEO,
            Self::Web => CODEC_IMAGES,
        }
    }

    /// Whether a recording of this profile may have a block of this kind.
    const fn has(self, kind: u8) -> bool {
        match self {
            Self::Rdp => matches!(kind, kind::PDU | kind::SPLICED | kind::BITMAP | kind::END),
            Self::Vnc => matches!(kind, kind::SCREEN | kind::END),
            Self::Web => matches!(kind, kind::IMAGE | kind::REQUEST | kind::END),
        }
    }

    const fn names(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Rdp => (b"rdp-graphics", b"rdp-h264"),
            Self::Vnc => (b"vnc-screen", b"vnc-h264"),
            Self::Web => (b"web-requests", b"web-images"),
        }
    }
}

/// What the header of a recording says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// What is recorded.
    pub profile: Profile,
    /// The access session.
    pub session: [u8; 16],
    /// Start, Unix milliseconds (agent clock).
    pub started_ms: u64,
    /// Desktop size at the start.
    pub width: u16,
    /// Desktop size at the start.
    pub height: u16,
}

fn uuid_text(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in id.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

fn master(out: &mut Vec<u8>, id: u32, body: &[u8]) {
    put_bytes(out, id, body);
}

impl Header {
    /// The header bytes: EBML header, segment start, `Info`, `Tracks`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut ebml = Vec::with_capacity(40);
        put_uint(&mut ebml, mkv::EBML_VERSION, 1);
        put_uint(&mut ebml, mkv::EBML_READ_VERSION, 1);
        put_uint(&mut ebml, mkv::EBML_MAX_ID_LENGTH, 4);
        put_uint(&mut ebml, mkv::EBML_MAX_SIZE_LENGTH, 8);
        put_bytes(&mut ebml, mkv::DOC_TYPE, b"matroska");
        put_uint(&mut ebml, mkv::DOC_TYPE_VERSION, 4);
        put_uint(&mut ebml, mkv::DOC_TYPE_READ_VERSION, 2);
        master(out, mkv::EBML, &ebml);
        put_id(out, mkv::SEGMENT);
        out.extend_from_slice(&mkv::UNKNOWN_SIZE);

        let mut info = Vec::with_capacity(96);
        put_bytes(&mut info, mkv::SEGMENT_UUID, &self.session);
        put_uint(&mut info, mkv::TIMESTAMP_SCALE, 1_000_000);
        put_bytes(&mut info, mkv::MUXING_APP, b"ostena");
        put_bytes(&mut info, mkv::WRITING_APP, b"ostena");
        let ns = self
            .started_ms
            .saturating_sub(MATROSKA_EPOCH_MS)
            .saturating_mul(1_000_000);
        put_bytes(&mut info, mkv::DATE_UTC, &ns.to_be_bytes());
        let title = format!("ostena {}", uuid_text(&self.session));
        put_bytes(&mut info, mkv::TITLE, title.as_bytes());
        master(out, mkv::INFO, &info);

        let mut graphics = Vec::with_capacity(48);
        put_uint(&mut graphics, mkv::TRACK_NUMBER, TRACK_GRAPHICS.into());
        put_uint(&mut graphics, mkv::TRACK_UID, TRACK_GRAPHICS.into());
        // Metadata.
        put_uint(&mut graphics, mkv::TRACK_TYPE, 0x21);
        put_uint(&mut graphics, mkv::FLAG_LACING, 0);
        let (graphics_name, video_name) = self.profile.names();
        put_bytes(
            &mut graphics,
            mkv::CODEC_ID,
            self.profile.codec().as_bytes(),
        );
        put_bytes(&mut graphics, mkv::NAME, graphics_name);
        let mut video = Vec::with_capacity(48);
        put_uint(&mut video, mkv::TRACK_NUMBER, TRACK_VIDEO.into());
        put_uint(&mut video, mkv::TRACK_UID, TRACK_VIDEO.into());
        put_uint(&mut video, mkv::TRACK_TYPE, 1);
        put_uint(&mut video, mkv::FLAG_LACING, 0);
        put_bytes(
            &mut video,
            mkv::CODEC_ID,
            self.profile.video_codec().as_bytes(),
        );
        put_bytes(&mut video, mkv::NAME, video_name);
        let mut pixels = Vec::with_capacity(8);
        put_uint(&mut pixels, mkv::PIXEL_WIDTH, self.width.into());
        put_uint(&mut pixels, mkv::PIXEL_HEIGHT, self.height.into());
        master(&mut video, mkv::VIDEO, &pixels);
        let mut tracks = Vec::with_capacity(128);
        master(&mut tracks, mkv::TRACK_ENTRY, &graphics);
        master(&mut tracks, mkv::TRACK_ENTRY, &video);
        master(out, mkv::TRACKS, &tracks);
    }

    /// Reads a header from the values of its elements, then checks that
    /// it encodes to the very bytes read.
    fn decode(raw: &[u8], ebml_end: usize) -> Result<Self, RecorderError> {
        let bad = RecorderError::Malformed("en-tête de l'enregistrement");
        // Segment id and unknown size after the EBML header.
        let segment = ebml_end + 4 + 8;
        let rest = raw.get(segment..).ok_or(bad.clone())?;
        let top = mkv::children(rest)?;
        let [(mkv::INFO, info), (mkv::TRACKS, tracks)] = top.as_slice() else {
            return Err(bad);
        };
        let mut session = None;
        let mut started_ms = None;
        for (id, body) in mkv::children(info)? {
            match id {
                mkv::SEGMENT_UUID => session = <[u8; 16]>::try_from(body).ok(),
                mkv::DATE_UTC => {
                    let ns =
                        u64::from_be_bytes(<[u8; 8]>::try_from(body).map_err(|_| bad.clone())?);
                    if ns % 1_000_000 != 0 {
                        return Err(bad);
                    }
                    started_ms = Some(ns / 1_000_000 + MATROSKA_EPOCH_MS);
                }
                _ => {}
            }
        }
        let mut size = None;
        let mut profile = Profile::Rdp;
        for (id, entry) in mkv::children(tracks)? {
            if id != mkv::TRACK_ENTRY {
                return Err(bad);
            }
            for (id, body) in mkv::children(entry)? {
                if id == mkv::CODEC_ID && body == CODEC_SCREEN.as_bytes() {
                    profile = Profile::Vnc;
                }
                if id == mkv::CODEC_ID && body == CODEC_WEB.as_bytes() {
                    profile = Profile::Web;
                }
                if id == mkv::VIDEO {
                    let mut w = None;
                    let mut h = None;
                    for (id, v) in mkv::children(body)? {
                        let v = u16::try_from(mkv::read_uint(v)?).map_err(|_| bad.clone())?;
                        match id {
                            mkv::PIXEL_WIDTH => w = Some(v),
                            mkv::PIXEL_HEIGHT => h = Some(v),
                            _ => {}
                        }
                    }
                    size = w.zip(h);
                }
            }
        }
        let (Some(session), Some(started_ms), Some((width, height))) = (session, started_ms, size)
        else {
            return Err(bad);
        };
        let header = Self {
            profile,
            session,
            started_ms,
            width,
            height,
        };
        let mut again = Vec::with_capacity(raw.len());
        header.encode(&mut again);
        if again != raw {
            return Err(RecorderError::Malformed("en-tête non canonique"));
        }
        Ok(header)
    }
}

/// Whether an Annex B H.264 stream carries an IDR picture (NAL type 5):
/// the key flag of its video block.
pub fn is_key(h264: &[u8]) -> bool {
    h264.windows(4)
        .any(|w| w[0] == 0 && w[1] == 0 && w[2] == 1 && w[3] & 0x1f == 5)
}

/// Writes a recording, block after block, into the caller's buffer (the
/// agent sends each piece as it comes).
#[derive(Debug)]
pub struct GraphicsWriter {
    cluster: Option<u64>,
    last: u64,
    ended: bool,
}

impl GraphicsWriter {
    /// Starts a recording: its header goes to `out`.
    pub fn new(header: &Header, out: &mut Vec<u8>) -> Self {
        header.encode(out);
        Self {
            cluster: None,
            last: 0,
            ended: false,
        }
    }

    fn block(
        &mut self,
        time_ms: u64,
        track: u8,
        keyframe: bool,
        parts: &[&[u8]],
        out: &mut Vec<u8>,
    ) {
        let t = time_ms.max(self.last);
        self.last = t;
        let start = match self.cluster {
            Some(c) if t - c < CLUSTER_SPAN_MS => c,
            _ => {
                put_id(out, mkv::CLUSTER);
                out.extend_from_slice(&mkv::UNKNOWN_SIZE);
                put_uint(out, mkv::TIMESTAMP, t);
                self.cluster = Some(t);
                t
            }
        };
        // Below CLUSTER_SPAN_MS: fits an i16.
        let rel = u16::try_from(t - start).unwrap_or(0);
        let len: usize = 4 + parts.iter().map(|p| p.len()).sum::<usize>();
        put_id(out, mkv::SIMPLE_BLOCK);
        put_size(out, len as u64);
        out.push(0x80 | track);
        out.extend_from_slice(&rel.to_be_bytes());
        out.push(if keyframe { 0x80 } else { 0 });
        for p in parts {
            out.extend_from_slice(p);
        }
    }

    /// A whole EGFX PDU.
    pub fn pdu(&mut self, time_ms: u64, pdu: &[u8], out: &mut Vec<u8>) {
        self.block(time_ms, TRACK_GRAPHICS, true, &[&[kind::PDU], pdu], out);
    }

    /// An EGFX PDU whose bytes `h264` are its H.264 stream: they go to the
    /// video track. A range that does not leave the PDU header whole, or is
    /// empty, writes the PDU whole.
    pub fn spliced(&mut self, time_ms: u64, pdu: &[u8], h264: Range<usize>, out: &mut Vec<u8>) {
        let (Ok(offset), true) = (
            u32::try_from(h264.start),
            h264.start >= PDU_HEADER && h264.start < h264.end && h264.end <= pdu.len(),
        ) else {
            self.pdu(time_ms, pdu, out);
            return;
        };
        let stream = &pdu[h264.clone()];
        self.block(
            time_ms,
            TRACK_GRAPHICS,
            true,
            &[
                &[kind::SPLICED],
                &offset.to_be_bytes(),
                &pdu[..h264.start],
                &pdu[h264.end..],
            ],
            out,
        );
        self.block(time_ms, TRACK_VIDEO, is_key(stream), &[stream], out);
    }

    /// A picture of a VNC screen of `width` × `height`: an access unit of
    /// [`crate::h264`] (VNC profile).
    pub fn screen(
        &mut self,
        time_ms: u64,
        (width, height): (u16, u16),
        h264: &[u8],
        out: &mut Vec<u8>,
    ) {
        let mut size = [0; 4];
        size[..2].copy_from_slice(&width.to_be_bytes());
        size[2..].copy_from_slice(&height.to_be_bytes());
        self.block(
            time_ms,
            TRACK_GRAPHICS,
            true,
            &[&[kind::SCREEN], &size],
            out,
        );
        self.block(time_ms, TRACK_VIDEO, is_key(h264), &[h264], out);
    }

    /// An image of an isolated browser, a JPEG of `width` × `height` (web
    /// profile).
    pub fn image(
        &mut self,
        time_ms: u64,
        (width, height): (u16, u16),
        jpeg: &[u8],
        out: &mut Vec<u8>,
    ) {
        let [w0, w1] = width.to_be_bytes();
        let [h0, h1] = height.to_be_bytes();
        let size = [kind::IMAGE, w0, w1, h0, h1];
        self.block(time_ms, TRACK_GRAPHICS, true, &[&size], out);
        self.block(time_ms, TRACK_VIDEO, true, &[jpeg], out);
    }

    /// A line of the journal of a web application, without its newline (web
    /// profile).
    pub fn request(&mut self, time_ms: u64, line: &[u8], out: &mut Vec<u8>) {
        self.block(
            time_ms,
            TRACK_GRAPHICS,
            true,
            &[&[kind::REQUEST], line],
            out,
        );
    }

    /// A bitmap update.
    pub fn bitmap(&mut self, time_ms: u64, update: &[u8], out: &mut Vec<u8>) {
        self.block(
            time_ms,
            TRACK_GRAPHICS,
            true,
            &[&[kind::BITMAP], update],
            out,
        );
    }

    /// The end; nothing is written after it.
    pub fn end(&mut self, time_ms: u64, reason: EndReason, out: &mut Vec<u8>) {
        if !self.ended {
            self.ended = true;
            self.block(
                time_ms,
                TRACK_GRAPHICS,
                true,
                &[&[kind::END, reason as u8]],
                out,
            );
        }
    }

    /// Whether the end was written.
    pub fn ended(&self) -> bool {
        self.ended
    }
}

/// Limits of the core on one recording (`REC-E003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest file.
    pub max_bytes: u64,
    /// Longest recording, milliseconds.
    pub max_duration_ms: u64,
}

impl Default for Limits {
    /// 4 GiB, 8 h 10 min (the longest session, plus margin, ADR-0016).
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024 * 1024,
            max_duration_ms: (8 * 3600 + 600) * 1000,
        }
    }
}

/// A message relayed to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// An EGFX PDU, header included, rebuilt when spliced.
    Egfx(Vec<u8>),
    /// A bitmap update.
    Bitmap(Vec<u8>),
    /// A picture of a VNC screen.
    Screen {
        /// Size of the screen.
        width: u16,
        /// Size of the screen.
        height: u16,
        /// Its access unit (Annex B).
        h264: Vec<u8>,
    },
    /// An image of an isolated browser.
    Image {
        /// Size of the image.
        width: u16,
        /// Size of the image.
        height: u16,
        /// The whole image, whose header says this size.
        jpeg: Vec<u8>,
    },
    /// A line of the journal of a web application, without its newline.
    Request(Vec<u8>),
}

/// What a unit of the stream carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// The header.
    Header(Header),
    /// A message, at its time since the start.
    Message {
        /// Milliseconds since the start.
        time_ms: u64,
        /// The message.
        message: Message,
        /// Bytes of it stored on the video track.
        video_bytes: u64,
    },
    /// The end.
    End {
        /// Milliseconds since the start.
        time_ms: u64,
        /// Why.
        reason: EndReason,
    },
}

/// A complete unit of the stream: its bytes as received, and what they say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// The bytes, written to the file as they are.
    pub raw: Vec<u8>,
    /// What they carry.
    pub content: Content,
}

/// What the reader counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Messages.
    pub messages: u64,
    /// Bytes on the video track.
    pub video_bytes: u64,
    /// Time of the last block, milliseconds.
    pub duration_ms: u64,
}

struct Block<'a> {
    track: u8,
    time: u64,
    key: bool,
    payload: &'a [u8],
}

/// Reads a recording strictly, as it comes (see the module documentation).
#[derive(Debug)]
pub struct GraphicsReader {
    limits: Limits,
    buf: Vec<u8>,
    /// Start of the bytes not yet returned in a unit.
    pos: usize,
    received: u64,
    header: bool,
    profile: Profile,
    /// The session that the header names, as the lines of a journal write it.
    session: String,
    /// Size of the last VNC picture.
    screen: Option<(u16, u16)>,
    cluster: Option<u64>,
    /// The cluster just opened has no block yet.
    cluster_empty: bool,
    last: u64,
    ended: bool,
    counts: Counts,
}

impl GraphicsReader {
    /// A reader within `limits`.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
            pos: 0,
            received: 0,
            header: false,
            profile: Profile::Rdp,
            session: String::new(),
            screen: None,
            cluster: None,
            cluster_empty: false,
            last: 0,
            ended: false,
            counts: Counts::default(),
        }
    }

    /// Takes the next bytes of the stream. The bytes already returned in
    /// units are dropped first: fed window after window (the player of
    /// the portal, plan M3, PR 14b), the reader holds what it has not yet
    /// returned, never the whole stream.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.received += bytes.len() as u64;
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes received and not yet in a returned unit.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// What was counted.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Whether the end block was read.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The next complete unit; `Ok(None)` when more bytes are needed.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Malformed`] (`REC-E001`) or
    /// [`RecorderError::Limit`] (`REC-E003`): the stream is refused.
    #[expect(clippy::too_many_lines, reason = "one arm per block kind")]
    pub fn next_unit(&mut self) -> Result<Option<Unit>, RecorderError> {
        if self.received > self.limits.max_bytes {
            return Err(RecorderError::Limit("taille maximale de l'enregistrement"));
        }
        if !self.header {
            return self.read_header();
        }
        if self.ended {
            if self.pending() > 0 {
                return Err(RecorderError::Malformed("octets après la fin"));
            }
            return Ok(None);
        }
        let start = self.pos;
        let mut at = start;
        // A cluster opening, then one block, or two for a spliced PDU.
        let mut cluster = self.cluster;
        let Some((first, after)) = self.block_at(&mut at, &mut cluster)? else {
            return Ok(None);
        };
        let first_payload = first.payload.to_vec();
        let (time, track) = (first.time, first.track);
        if track != TRACK_GRAPHICS {
            return Err(RecorderError::Malformed("bloc vidéo sans sa PDU"));
        }
        let (&k, body) = first_payload
            .split_first()
            .ok_or(RecorderError::Malformed("bloc vide"))?;
        let mut video_bytes = 0;
        if !self.profile.has(k) {
            return Err(RecorderError::Malformed("sorte de bloc d'un autre profil"));
        }
        let mut screen = self.screen;
        let content = match k {
            kind::SCREEN => {
                let [w0, w1, h0, h1] = body else {
                    return Err(RecorderError::Malformed("taille d'écran"));
                };
                let size = (
                    u16::from_be_bytes([*w0, *w1]),
                    u16::from_be_bytes([*h0, *h1]),
                );
                if size.0 == 0 || size.1 == 0 {
                    return Err(RecorderError::Malformed("taille d'écran"));
                }
                let mut cursor = after;
                let Some((video, _)) = self.block_at(&mut cursor, &mut cluster)? else {
                    return Ok(None);
                };
                if video.track != TRACK_VIDEO || video.time != time || video.payload.is_empty() {
                    return Err(RecorderError::Malformed("écran sans son image"));
                }
                if video.key != is_key(video.payload) {
                    return Err(RecorderError::Malformed("drapeau d'image clé"));
                }
                // A new size (or the first picture) starts with a key one.
                if screen != Some(size) && !video.key {
                    return Err(RecorderError::Malformed("nouvel écran sans image clé"));
                }
                screen = Some(size);
                video_bytes = video.payload.len() as u64;
                let h264 = video.payload.to_vec();
                at = cursor;
                Content::Message {
                    time_ms: time,
                    message: Message::Screen {
                        width: size.0,
                        height: size.1,
                        h264,
                    },
                    video_bytes,
                }
            }
            kind::IMAGE => {
                let mut cursor = after;
                let Some((video, _)) = self.block_at(&mut cursor, &mut cluster)? else {
                    return Ok(None);
                };
                if video.track != TRACK_VIDEO || video.time != time || !video.key {
                    return Err(RecorderError::Malformed("taille sans son image"));
                }
                let (width, height) = jpeg::size(video.payload)
                    .filter(|(w, h)| body == [w.to_be_bytes(), h.to_be_bytes()].concat())
                    .ok_or(RecorderError::Malformed("image d'une autre taille"))?;
                video_bytes = video.payload.len() as u64;
                let jpeg = video.payload.to_vec();
                at = cursor;
                Content::Message {
                    time_ms: time,
                    message: Message::Image {
                        width,
                        height,
                        jpeg,
                    },
                    video_bytes,
                }
            }
            kind::REQUEST => {
                if body.len() >= web::MAX_LINE || body.contains(&b'\n') {
                    return Err(RecorderError::Malformed("ligne du journal web"));
                }
                if web::parse_line(body, &self.session)?.end.is_some() {
                    return Err(RecorderError::Malformed("ligne de fin du journal web"));
                }
                Content::Message {
                    time_ms: time,
                    message: Message::Request(body.to_vec()),
                    video_bytes: 0,
                }
            }
            kind::PDU => {
                check_pdu(body)?;
                Content::Message {
                    time_ms: time,
                    message: Message::Egfx(body.to_vec()),
                    video_bytes: 0,
                }
            }
            kind::BITMAP => {
                if body.is_empty() || body.len() > MAX_MESSAGE {
                    return Err(RecorderError::Malformed("mise à jour bitmap hors bornes"));
                }
                Content::Message {
                    time_ms: time,
                    message: Message::Bitmap(body.to_vec()),
                    video_bytes: 0,
                }
            }
            kind::SPLICED => {
                let mut cursor = after;
                let Some((video, _)) = self.block_at(&mut cursor, &mut cluster)? else {
                    return Ok(None);
                };
                if video.track != TRACK_VIDEO || video.time != time || video.payload.is_empty() {
                    return Err(RecorderError::Malformed("PDU découpée sans son flux H.264"));
                }
                if video.key != is_key(video.payload) {
                    return Err(RecorderError::Malformed("drapeau d'image clé"));
                }
                let (offset, rest) = body
                    .split_first_chunk::<4>()
                    .ok_or(RecorderError::Malformed("PDU découpée tronquée"))?;
                let offset = u32::from_be_bytes(*offset) as usize;
                if offset < PDU_HEADER || offset > rest.len() {
                    return Err(RecorderError::Malformed("découpe hors de la PDU"));
                }
                let mut pdu = Vec::with_capacity(rest.len() + video.payload.len());
                pdu.extend_from_slice(&rest[..offset]);
                pdu.extend_from_slice(video.payload);
                pdu.extend_from_slice(&rest[offset..]);
                check_pdu(&pdu)?;
                video_bytes = video.payload.len() as u64;
                at = cursor;
                Content::Message {
                    time_ms: time,
                    message: Message::Egfx(pdu),
                    video_bytes,
                }
            }
            kind::END => {
                let [r] = body else {
                    return Err(RecorderError::Malformed("bloc de fin"));
                };
                let reason =
                    EndReason::from_u8(*r).ok_or(RecorderError::Malformed("raison de fin"))?;
                self.ended = true;
                Content::End {
                    time_ms: time,
                    reason,
                }
            }
            _ => return Err(RecorderError::Malformed("sorte de bloc inconnue")),
        };
        let end = if matches!(k, kind::SPLICED | kind::SCREEN | kind::IMAGE) {
            at
        } else {
            after
        };
        self.commit_blocks(start, end)?;
        self.screen = screen;
        if matches!(content, Content::Message { .. }) {
            self.counts.messages += 1;
            self.counts.video_bytes += video_bytes;
        }
        self.counts.duration_ms = self.last;
        let raw = self.buf[start..end].to_vec();
        self.pos = end;
        Ok(Some(Unit { raw, content }))
    }

    /// Replays the cluster and time rules over the blocks of
    /// `start..end` now that the unit is whole, updating the state.
    fn commit_blocks(&mut self, start: usize, end: usize) -> Result<(), RecorderError> {
        let mut at = start;
        while at < end {
            let (header, n) = self
                .element(at, true)?
                .ok_or(RecorderError::Malformed("unité"))?;
            if header.id == mkv::CLUSTER {
                if self.cluster_empty {
                    return Err(RecorderError::Malformed("cluster vide"));
                }
                let (ts_header, m) = self
                    .element(at + n, false)?
                    .ok_or(RecorderError::Malformed("unité"))?;
                let body = &self.buf[at + n + ts_header.len..at + n + m];
                let ts = mkv::read_uint(body)?;
                if ts < self.last
                    || self
                        .cluster
                        .is_some_and(|c| ts.saturating_sub(c) < CLUSTER_SPAN_MS)
                {
                    return Err(RecorderError::Malformed("cluster hors de son temps"));
                }
                self.cluster = Some(ts);
                self.cluster_empty = true;
                at += n + m;
            } else {
                let payload = &self.buf[at + header.len..at + n];
                let cluster = self
                    .cluster
                    .ok_or(RecorderError::Malformed("bloc hors cluster"))?;
                let rel = u64::from(u16::from_be_bytes([payload[1], payload[2]]));
                let time = cluster + rel;
                if time < self.last || rel >= CLUSTER_SPAN_MS || (self.cluster_empty && rel != 0) {
                    return Err(RecorderError::Malformed("temps de bloc"));
                }
                if time > self.limits.max_duration_ms {
                    return Err(RecorderError::Limit("durée maximale de l'enregistrement"));
                }
                self.last = time;
                self.cluster_empty = false;
                at += n;
            }
        }
        Ok(())
    }

    /// The element header at `at` and its whole length; `None` when more
    /// bytes are needed.
    fn element(
        &self,
        at: usize,
        top: bool,
    ) -> Result<Option<(mkv::ElementHeader, usize)>, RecorderError> {
        let Some(header) = mkv::read_header(&self.buf[at..], top)? else {
            return Ok(None);
        };
        if header.size.is_none() {
            if header.id != mkv::CLUSTER {
                return Err(RecorderError::Malformed(
                    "taille inconnue hors d'un cluster",
                ));
            }
            return Ok(Some((header, header.len)));
        }
        if header.id == mkv::CLUSTER {
            return Err(RecorderError::Malformed("cluster de taille connue"));
        }
        let size = usize::try_from(header.size.unwrap_or(0))
            .ok()
            .filter(|&s| s <= MAX_BLOCK)
            .ok_or(RecorderError::Malformed("bloc trop long"))?;
        if self.buf.len() - at < header.len + size {
            return Ok(None);
        }
        Ok(Some((header, header.len + size)))
    }

    /// The next block from `*at`, after any cluster openings (checked
    /// later by `commit_blocks`), with the end of the block; `None` when
    /// more bytes are needed. Its time is computed from the cluster read
    /// on the way, or the current one.
    fn block_at(
        &self,
        at: &mut usize,
        cluster: &mut Option<u64>,
    ) -> Result<Option<(Block<'_>, usize)>, RecorderError> {
        loop {
            let Some((header, n)) = self.element(*at, true)? else {
                return Ok(None);
            };
            match header.id {
                mkv::CLUSTER => {
                    let Some((ts, m)) = self.element(*at + n, false)? else {
                        return Ok(None);
                    };
                    if ts.id != mkv::TIMESTAMP {
                        return Err(RecorderError::Malformed("cluster sans son temps"));
                    }
                    let body = &self.buf[*at + n + ts.len..*at + n + m];
                    *cluster = Some(mkv::read_uint(body)?);
                    *at += n + m;
                }
                mkv::SIMPLE_BLOCK => {
                    let payload = &self.buf[*at + header.len..*at + n];
                    let [track, r0, r1, flags, rest @ ..] = payload else {
                        return Err(RecorderError::Malformed("bloc tronqué"));
                    };
                    let track = match track {
                        0x81 => TRACK_GRAPHICS,
                        0x82 => TRACK_VIDEO,
                        _ => return Err(RecorderError::Malformed("piste inconnue")),
                    };
                    let key = match flags {
                        0x80 => true,
                        0 if track == TRACK_VIDEO => false,
                        _ => return Err(RecorderError::Malformed("drapeaux de bloc")),
                    };
                    let start = cluster.ok_or(RecorderError::Malformed("bloc hors cluster"))?;
                    let time = start + u64::from(u16::from_be_bytes([*r0, *r1]));
                    *at += n;
                    return Ok(Some((
                        Block {
                            track,
                            time,
                            key,
                            payload: rest,
                        },
                        *at,
                    )));
                }
                _ => return Err(RecorderError::Malformed("élément inattendu")),
            }
        }
    }

    fn read_header(&mut self) -> Result<Option<Unit>, RecorderError> {
        let buf = &self.buf[self.pos..];
        let too_long = buf.len() > MAX_HEADER;
        let need_more = || {
            if too_long {
                Err(RecorderError::Malformed("en-tête trop long"))
            } else {
                Ok(None)
            }
        };
        let Some(ebml) = mkv::read_header(buf, false)? else {
            return need_more();
        };
        if ebml.id != mkv::EBML {
            return Err(RecorderError::Malformed("pas un fichier EBML"));
        }
        let ebml_end = ebml.len + usize::try_from(ebml.size.unwrap_or(0)).unwrap_or(usize::MAX);
        if ebml_end > MAX_HEADER {
            return Err(RecorderError::Malformed("en-tête trop long"));
        }
        let mut at = ebml_end;
        let Some(segment) = buf
            .get(at..)
            .map(|b| mkv::read_header(b, true))
            .transpose()?
            .flatten()
        else {
            return need_more();
        };
        if segment.id != mkv::SEGMENT || segment.size.is_some() {
            return Err(RecorderError::Malformed("segment"));
        }
        at += segment.len;
        for expected in [mkv::INFO, mkv::TRACKS] {
            let Some(h) = buf
                .get(at..)
                .map(|b| mkv::read_header(b, false))
                .transpose()?
                .flatten()
            else {
                return need_more();
            };
            if h.id != expected {
                return Err(RecorderError::Malformed("en-tête de l'enregistrement"));
            }
            at += h.len + usize::try_from(h.size.unwrap_or(0)).unwrap_or(usize::MAX);
            if at > MAX_HEADER {
                return Err(RecorderError::Malformed("en-tête trop long"));
            }
            if at > buf.len() {
                return need_more();
            }
        }
        let raw = buf[..at].to_vec();
        let header = Header::decode(&raw, ebml_end)?;
        self.header = true;
        self.profile = header.profile;
        self.session = uuid_text(&header.session);
        self.pos += at;
        Ok(Some(Unit {
            raw,
            content: Content::Header(header),
        }))
    }

    /// The end of the stream.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Incomplete`] (`REC-E005`) without the end block, or
    /// with bytes of an unfinished unit.
    pub fn finish(&self) -> Result<(), RecorderError> {
        if !self.ended {
            return Err(RecorderError::Incomplete("enregistrement sans bloc de fin"));
        }
        if self.pending() > 0 {
            return Err(RecorderError::Incomplete("bloc inachevé"));
        }
        Ok(())
    }
}

/// An EGFX PDU whose header length is its own length.
fn check_pdu(pdu: &[u8]) -> Result<(), RecorderError> {
    if pdu.len() < PDU_HEADER || pdu.len() > MAX_MESSAGE {
        return Err(RecorderError::Malformed("PDU hors bornes"));
    }
    let len = u32::from_le_bytes([pdu[4], pdu[5], pdu[6], pdu[7]]) as usize;
    if len != pdu.len() {
        return Err(RecorderError::Malformed("longueur de PDU"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
