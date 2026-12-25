//! Typed payloads of v1 and v2, read at fixed offsets without copying.
//!
//! No payload carries a secret or free text (ADR-0006): errors are codes, and
//! user data (keys, clipboard, files) is wrapped in types whose `Debug` does
//! not show it.

use alloc::vec::Vec;
use core::fmt;

use crate::error::{Code, FrameError};
use crate::header::{FrameType, MAX_FRAGMENT, MAX_NOTICE, MAX_SIGN_IN, MAX_TERMINAL_INPUT};

/// Largest terminal side, in characters (as the transcripts, ADR-0016).
pub const MAX_TERMINAL_CELLS: u16 = 10_000;

fn invalid(reason: &'static str) -> FrameError {
    FrameError::new(Code::InvalidField, reason)
}

fn length(reason: &'static str) -> FrameError {
    FrameError::new(Code::Length, reason)
}

/// Opaque user data (screen, clipboard, file). `Debug` shows the length only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Opaque<'a>(&'a [u8]);

impl<'a> Opaque<'a> {
    /// Wraps borrowed bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Length in bytes.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Opaque<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Opaque({} octets)", self.0.len())
    }
}

/// Windows reserved device names, refused with or without extension.
const RESERVED_NAMES: [&str; 28] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// A file name, validated: UTF-8, 1 to 255 bytes, a single path component
/// that is safe on Windows and Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileName<'a>(&'a str);

impl<'a> FileName<'a> {
    /// Validates a name.
    ///
    /// # Errors
    ///
    /// `FRM-E008` for an empty or overlong name, control characters,
    /// separators or characters forbidden on Windows (`<>:"/\|?*`), `.` and
    /// `..`, a trailing dot or space, or a Windows reserved device name
    /// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or
    /// without extension, any case).
    pub fn new(name: &'a str) -> Result<Self, FrameError> {
        if name.is_empty() || name.len() > 255 {
            return Err(invalid("nom de fichier vide ou de plus de 255 octets"));
        }
        if name.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        }) {
            return Err(invalid("caractère interdit dans le nom de fichier"));
        }
        if name == "." || name == ".." || name.ends_with('.') || name.ends_with(' ') {
            return Err(invalid(
                "nom de fichier « . », « .. » ou terminé par un point ou une espace",
            ));
        }
        let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
        if RESERVED_NAMES.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
            return Err(invalid("nom de périphérique réservé de Windows"));
        }
        Ok(Self(name))
    }

    /// The name.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

/// The size of a [`Payload::FileOffer`] whose source does not say it.
pub const UNKNOWN_SIZE: u64 = u64::MAX;

/// The text of a [`Payload::Notice`], validated: one line of UTF-8, 1 to
/// [`MAX_NOTICE`] bytes, no control character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoticeText<'a>(&'a str);

impl<'a> NoticeText<'a> {
    /// Validates a text.
    ///
    /// # Errors
    ///
    /// `FRM-E008` for an empty or overlong text, or a control character.
    pub fn new(text: &'a str) -> Result<Self, FrameError> {
        if text.is_empty() || text.len() > MAX_NOTICE {
            return Err(invalid("message vide ou de plus de 1 Kio"));
        }
        if text.chars().any(char::is_control) {
            return Err(invalid("caractère de contrôle dans un message"));
        }
        Ok(Self(text))
    }

    /// The text.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

/// What goes round a sign-in, validated: 1 to [`MAX_SIGN_IN`] printable
/// ASCII characters, without space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignInText<'a>(&'a str);

impl fmt::Debug for SignInText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignInText({} bytes)", self.0.len())
    }
}

impl<'a> SignInText<'a> {
    /// The address of an identity provider.
    ///
    /// # Errors
    ///
    /// `FRM-E008` for anything but an `https` address.
    pub fn address(text: &'a str) -> Result<Self, FrameError> {
        if !text.starts_with("https://") {
            return Err(invalid("adresse de connexion sans https"));
        }
        Self::answer(text)
    }

    /// The answer of an identity provider.
    ///
    /// # Errors
    ///
    /// `FRM-E008` for an empty or overlong text, or another character.
    pub fn answer(text: &'a str) -> Result<Self, FrameError> {
        if text.is_empty() || text.len() > MAX_SIGN_IN {
            return Err(invalid("connexion vide ou de plus de 8 Kio"));
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid("caractère inattendu dans une connexion"));
        }
        Ok(Self(text))
    }

    /// The text.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

/// How a key is identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// PC scancode (RDP).
    Scancode = 1,
    /// X11 keysym (VNC).
    Keysym = 2,
}

/// A key press or release. `Debug` hides the key: keystrokes may be secrets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyInput {
    /// Scancode or keysym.
    pub code: u32,
    /// Interpretation of `code`.
    pub kind: KeyKind,
    /// Pressed (`true`) or released.
    pub pressed: bool,
    /// Modifier state (bit set, interpreted by the session layer).
    pub modifiers: u16,
}

impl fmt::Debug for KeyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyInput([REDACTED])")
    }
}

/// Pointer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerInput {
    /// Absolute position.
    pub x: u16,
    /// Absolute position.
    pub y: u16,
    /// Pressed buttons (bit 0: left, 1: right, 2: middle, 3–4: extra).
    pub buttons: u8,
    /// Horizontal wheel delta.
    pub wheel_x: i16,
    /// Vertical wheel delta.
    pub wheel_y: i16,
}

/// Touch phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "standard touch phases")]
pub enum TouchPhase {
    Start = 0,
    Move = 1,
    End = 2,
    Cancel = 3,
}

/// A touch point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchInput {
    /// Touch identifier.
    pub id: u16,
    /// Phase.
    pub phase: TouchPhase,
    /// Absolute position.
    pub x: u16,
    /// Absolute position.
    pub y: u16,
    /// Pressure, 0 to 65535.
    pub pressure: u16,
}

/// Display encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "codec names")]
pub enum Codec {
    Raw = 1,
    Png = 2,
    Jpeg = 3,
    H264 = 4,
}

/// Rectangle of a display update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "rectangle coordinates")]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// A display size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    /// Width in pixels, 1 to 16384.
    pub width: u16,
    /// Height in pixels, 1 to 16384.
    pub height: u16,
    /// Scale factor in percent, 50 to 400.
    pub scale_percent: u16,
}

/// Clipboard formats (bit set).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardFormats(u32);

impl ClipboardFormats {
    /// Plain text (UTF-8).
    pub const TEXT: Self = Self(1);
    /// HTML.
    pub const HTML: Self = Self(1 << 1);
    /// PNG image.
    pub const PNG: Self = Self(1 << 2);
    const KNOWN: u32 = 0b111;

    /// Parses a bit set; `None` for unknown bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::KNOWN == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// A single clipboard format, for data frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "see ClipboardFormats")]
pub enum ClipboardFormat {
    Text = 0,
    Html = 1,
    Png = 2,
}

/// What the browser can decode, announced in its `Hello` (v2, ADR-0019
/// section 5): the gateway derives the graphics capabilities it offers the
/// target from it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecoderCapabilities(u32);

impl DecoderCapabilities {
    /// H.264 4:2:0 through `WebCodecs` (RDP `AVC420`).
    pub const AVC420: Self = Self(1);
    /// Two H.264 decoders and the recombination of the chroma planes (RDP
    /// `AVC444` and `AVC444v2`).
    pub const AVC444: Self = Self(1 << 1);
    /// Tile codecs decoded in WebAssembly (RDP Planar, `ClearCodec`, `RemoteFX`,
    /// fills, copies, caches; interleaved RLE bitmaps).
    pub const TILES: Self = Self(1 << 2);
    /// Nothing.
    pub const NONE: Self = Self(0);
    const KNOWN: u32 = 0b111;

    /// Parses a bit set; `None` for unknown bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::KNOWN == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The capabilities in both sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

/// The functions of the right a session serves, announced by the gateway
/// in its `HelloAck` (v2, RDP, ADR-0019 section 11): the browser uses its
/// clipboard only for what they allow. The bits are those of the rights of
/// the grant (ADR-0004).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionFunctions(u32);

impl SessionFunctions {
    /// Clipboard from the browser to the target (grant bit 0).
    pub const CLIPBOARD_TO_TARGET: Self = Self(1);
    /// Clipboard from the target to the browser (grant bit 1).
    pub const CLIPBOARD_FROM_TARGET: Self = Self(1 << 1);
    /// Nothing.
    pub const NONE: Self = Self(0);
    const KNOWN: u32 = 0b11;

    /// Parses a bit set; `None` for unknown bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::KNOWN == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// What a graphics message carries (v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphicsKind {
    /// One or more RDP EGFX PDUs ([MS-RDPEGFX] 2.2.2, each with its
    /// `RDPGFX_HEADER`), decompressed and validated by the agent.
    Egfx = 1,
    /// An RDP bitmap update ([MS-RDPBCGR] 2.2.9.1.1.3.1.2, `TS_BITMAP_DATA`
    /// rectangles), when the target does not use the graphics pipeline.
    Bitmap = 2,
}

/// The acknowledgement of a decoded graphics frame (v2), re-encoded by the
/// agent as the EGFX PDU of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphicsAck {
    /// `RDPGFX_FRAME_ACKNOWLEDGE_PDU` ([MS-RDPEGFX] 2.2.2.13).
    Frame {
        /// Frame identifier of the `StartFrame`.
        frame_id: u32,
        /// `queueDepth`: frames not yet decoded, or `0xFFFFFFFF` to suspend.
        queue_depth: u32,
        /// Frames decoded since the start.
        total_decoded: u32,
    },
    /// `RDPGFX_QOE_FRAME_ACKNOWLEDGE_PDU` ([MS-RDPEGFX] 2.2.2.21).
    Qoe {
        /// Frame identifier.
        frame_id: u32,
        /// `timestamp`, in milliseconds.
        timestamp: u32,
        /// `timeDiffSE`, start to end of the decoding.
        time_diff_se: u16,
        /// `timeDiffEDR`, end of decoding to rendering.
        time_diff_edr: u16,
    },
}

/// The reasons of the `Close` that ends a terminal session (v2), from the
/// gateway: the portal tells the user why.
pub mod close_reason {
    /// Closed by the user or by the target.
    pub const CLOSED: u16 = 1;
    /// The maximum length of the session was reached.
    pub const EXPIRED: u16 = 2;
    /// No input for the idle delay.
    pub const IDLE: u16 = 3;
    /// The login session or the right was revoked.
    pub const REVOKED: u16 = 4;
    /// The agent stopped.
    pub const SHUTDOWN: u16 = 5;
    /// An error, the loss of the transcript among them.
    pub const ERROR: u16 = 6;
    /// A frame was refused.
    pub const REFUSED: u16 = 7;
    /// The target could not be joined.
    pub const UNREACHABLE: u16 = 8;
    /// Cut by a supervisor (ADR-0045).
    pub const CUT: u16 = 9;
}

/// A terminal size, in characters (v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    /// Columns, 1 to [`MAX_TERMINAL_CELLS`].
    pub cols: u16,
    /// Rows, 1 to [`MAX_TERMINAL_CELLS`].
    pub rows: u16,
}

/// Every payload, borrowing the frame buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// Supported versions (bit `v - 1` for version `v`) and capabilities.
    Hello {
        /// Version bit set.
        versions: u32,
        /// Capability bit set: the [`DecoderCapabilities`] bits (v2), 0
        /// from a client of v1 only.
        capabilities: u32,
    },
    /// Chosen version.
    HelloAck {
        /// Version.
        version: u8,
        /// Capability bit set: the [`SessionFunctions`] bits (v2), 0 in v1.
        capabilities: u32,
    },
    /// Orderly close.
    Close {
        /// Reason code.
        reason: u16,
    },
    /// Error code (e.g. an `FRM-E0xx` number), no text.
    Error {
        /// Error code.
        code: u16,
        /// Detail code (e.g. the offending frame type).
        detail: u16,
    },
    /// Keep-alive request.
    Ping {
        /// Opaque token echoed in Pong.
        token: u64,
    },
    /// Keep-alive answer.
    Pong {
        /// Token of the Ping.
        token: u64,
    },
    /// Highest sequence number received without gap.
    Ack {
        /// Sequence number.
        sequence: u64,
    },
    /// Resume: highest sequence number received before the cut.
    Resume {
        /// Sequence number.
        sequence: u64,
    },
    /// Key.
    Key(KeyInput),
    /// Pointer.
    Pointer(PointerInput),
    /// Touch.
    Touch(TouchInput),
    /// Screen update fragment.
    DisplayUpdate {
        /// Encoding.
        codec: Codec,
        /// Updated area.
        rect: Rect,
        /// Encoded data (1 to 16 KiB per fragment).
        data: Opaque<'a>,
    },
    /// Size imposed by the gateway.
    DisplaySize(Size),
    /// Size requested by the browser.
    ResizeRequest(Size),
    /// Graphics message fragment (v2).
    GraphicsPdu {
        /// What the message carries; every fragment repeats it.
        kind: GraphicsKind,
        /// Data (1 to 16 KiB per fragment).
        data: Opaque<'a>,
    },
    /// Acknowledgement of a decoded graphics frame (v2).
    GraphicsAck(GraphicsAck),
    /// Available clipboard formats.
    ClipboardOffer(ClipboardFormats),
    /// Clipboard data fragment (may be empty: empty clipboard).
    ClipboardData {
        /// Format.
        format: ClipboardFormat,
        /// Data (0 to 16 KiB per fragment).
        data: Opaque<'a>,
    },
    /// Clipboard text fragment (v2): UTF-8, checked once the message is
    /// whole (a character may straddle two fragments).
    ClipboardText(Opaque<'a>),
    /// The target waits for files (v4).
    FileRequest {
        /// Number of the request.
        request: u32,
        /// Whether it takes several files.
        multiple: bool,
    },
    /// The answer to a `FileRequest` (v4).
    FileAnswer {
        /// Number of the request.
        request: u32,
        /// How many files follow, one after the other; 0: refused.
        count: u16,
    },
    /// File transfer announcement.
    FileOffer {
        /// Transfer identifier.
        transfer: u32,
        /// Total size in bytes, [`UNKNOWN_SIZE`] when the source does not
        /// say it.
        size: u64,
        /// Validated name.
        name: FileName<'a>,
    },
    /// File data.
    FileChunk {
        /// Transfer identifier.
        transfer: u32,
        /// Offset of `data` in the file.
        offset: u64,
        /// Data (1 to 16 KiB).
        data: Opaque<'a>,
    },
    /// End of file.
    FileEnd {
        /// Transfer identifier.
        transfer: u32,
        /// Digest of the whole file, computed outside this crate.
        digest: [u8; 32],
    },
    /// Transfer cancelled.
    FileCancel {
        /// Transfer identifier.
        transfer: u32,
        /// Reason code.
        reason: u16,
    },
    /// Live audit information shown to the user.
    ObserverPresence {
        /// Number of live observers.
        observers: u16,
        /// The session is recorded.
        recording: bool,
    },
    /// Terminal input (v2): what the user typed or pasted, 1 byte to
    /// 1 KiB per fragment. Not checked as UTF-8: a sequence may span two
    /// fragments, and the target receives it as from an SSH client.
    TerminalInput(Opaque<'a>),
    /// Terminal output (v2): bytes from the target, 1 byte to 16 KiB per
    /// fragment.
    TerminalOutput(Opaque<'a>),
    /// Terminal size asked by the browser (v2).
    TerminalSize(TerminalSize),
    /// Windows identifier of the keyboard layout of the user (v3, RDP;
    /// [MS-RDPBCGR] 2.2.1.3.2 `keyboardLayout`), 0 when unknown. Any value
    /// is well formed here: the gateway keeps only those it knows.
    KeyboardLayout {
        /// The identifier.
        layout: u32,
    },
    /// Message of a supervisor to the user (v4, ADR-0045).
    Notice(NoticeText<'a>),
    /// Where the user signs in (v5).
    SignIn(SignInText<'a>),
    /// What the identity provider answered (v5).
    SignInAnswer(SignInText<'a>),
}

/// Bounds-checked big-endian reader over a payload.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> u8 {
        let v = self.buf[self.pos];
        self.pos += 1;
        v
    }

    fn u16(&mut self) -> u16 {
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        v
    }

    fn u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 4]);
        self.pos += 4;
        u32::from_be_bytes(b)
    }

    fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        u64::from_be_bytes(b)
    }

    fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

/// Fixed part length of each type (the whole payload for fixed types).
const fn fixed_len(t: FrameType) -> usize {
    match t {
        FrameType::Hello
        | FrameType::HelloAck
        | FrameType::Ping
        | FrameType::Pong
        | FrameType::Ack
        | FrameType::Resume
        | FrameType::Key => 8,
        FrameType::GraphicsAck => 16,
        FrameType::Close
        | FrameType::Error
        | FrameType::ClipboardOffer
        | FrameType::ObserverPresence
        | FrameType::TerminalSize
        | FrameType::KeyboardLayout => 4,
        FrameType::Pointer | FrameType::Touch | FrameType::DisplayUpdate => 9,
        FrameType::DisplaySize
        | FrameType::ResizeRequest
        | FrameType::FileCancel
        | FrameType::FileAnswer => 6,
        FrameType::FileRequest => 5,
        FrameType::ClipboardData | FrameType::GraphicsPdu => 1,
        FrameType::TerminalInput
        | FrameType::TerminalOutput
        | FrameType::ClipboardText
        | FrameType::Notice
        | FrameType::SignIn
        | FrameType::SignInAnswer => 0,
        FrameType::FileOffer => 13,
        FrameType::FileChunk => 12,
        FrameType::FileEnd => 36,
    }
}

fn size(r: &mut Reader<'_>) -> Result<Size, FrameError> {
    let s = Size {
        width: r.u16(),
        height: r.u16(),
        scale_percent: r.u16(),
    };
    let ok = (1..=16_384).contains(&s.width)
        && (1..=16_384).contains(&s.height)
        && (50..=400).contains(&s.scale_percent);
    ok.then_some(s)
        .ok_or(invalid("taille d'affichage hors bornes"))
}

impl<'a> Payload<'a> {
    /// The frame type of this payload.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::Hello { .. } => FrameType::Hello,
            Self::HelloAck { .. } => FrameType::HelloAck,
            Self::Close { .. } => FrameType::Close,
            Self::Error { .. } => FrameType::Error,
            Self::Ping { .. } => FrameType::Ping,
            Self::Pong { .. } => FrameType::Pong,
            Self::Ack { .. } => FrameType::Ack,
            Self::Resume { .. } => FrameType::Resume,
            Self::Key(_) => FrameType::Key,
            Self::Pointer(_) => FrameType::Pointer,
            Self::Touch(_) => FrameType::Touch,
            Self::DisplayUpdate { .. } => FrameType::DisplayUpdate,
            Self::DisplaySize(_) => FrameType::DisplaySize,
            Self::ResizeRequest(_) => FrameType::ResizeRequest,
            Self::GraphicsPdu { .. } => FrameType::GraphicsPdu,
            Self::GraphicsAck(_) => FrameType::GraphicsAck,
            Self::ClipboardOffer(_) => FrameType::ClipboardOffer,
            Self::ClipboardData { .. } => FrameType::ClipboardData,
            Self::FileRequest { .. } => FrameType::FileRequest,
            Self::FileAnswer { .. } => FrameType::FileAnswer,
            Self::FileOffer { .. } => FrameType::FileOffer,
            Self::FileChunk { .. } => FrameType::FileChunk,
            Self::FileEnd { .. } => FrameType::FileEnd,
            Self::FileCancel { .. } => FrameType::FileCancel,
            Self::ObserverPresence { .. } => FrameType::ObserverPresence,
            Self::TerminalInput(_) => FrameType::TerminalInput,
            Self::TerminalOutput(_) => FrameType::TerminalOutput,
            Self::TerminalSize(_) => FrameType::TerminalSize,
            Self::KeyboardLayout { .. } => FrameType::KeyboardLayout,
            Self::ClipboardText(_) => FrameType::ClipboardText,
            Self::Notice(_) => FrameType::Notice,
            Self::SignIn(_) => FrameType::SignIn,
            Self::SignInAnswer(_) => FrameType::SignInAnswer,
        }
    }

    /// Parses the payload of a frame of type `t`. `buf` is exactly the
    /// payload (its length was checked against the type maximum).
    ///
    /// # Errors
    ///
    /// `FRM-E006` for a length that does not match the type, `FRM-E007` for a
    /// reserved field not zero, `FRM-E008` for a field out of its domain.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per frame type, read in place"
    )]
    pub fn parse(t: FrameType, buf: &'a [u8]) -> Result<Self, FrameError> {
        let fixed = fixed_len(t);
        let variable = matches!(
            t,
            FrameType::DisplayUpdate
                | FrameType::ClipboardData
                | FrameType::GraphicsPdu
                | FrameType::FileOffer
                | FrameType::FileChunk
                | FrameType::TerminalInput
                | FrameType::TerminalOutput
                | FrameType::ClipboardText
                | FrameType::Notice
                | FrameType::SignIn
                | FrameType::SignInAnswer
        );
        if buf.len() < fixed || (!variable && buf.len() != fixed) {
            return Err(length("longueur de charge utile incorrecte pour le type"));
        }
        let mut r = Reader { buf, pos: 0 };
        let reserved = |ok: bool| {
            if ok {
                Ok(())
            } else {
                Err(FrameError::new(Code::Reserved, "champ réservé non nul"))
            }
        };
        Ok(match t {
            FrameType::Hello => {
                let versions = r.u32();
                let capabilities = r.u32();
                if versions == 0 {
                    return Err(invalid("aucune version annoncée"));
                }
                reserved(DecoderCapabilities::from_bits(capabilities).is_some())?;
                Self::Hello {
                    versions,
                    capabilities,
                }
            }
            FrameType::HelloAck => {
                let version = r.u8();
                reserved(r.u8() == 0 && r.u16() == 0)?;
                let capabilities = r.u32();
                if version == 0 || version > 32 {
                    return Err(invalid("version retenue hors bornes"));
                }
                // The functions of the session exist from v2 on.
                reserved(if version < 2 {
                    capabilities == 0
                } else {
                    SessionFunctions::from_bits(capabilities).is_some()
                })?;
                Self::HelloAck {
                    version,
                    capabilities,
                }
            }
            FrameType::Close => {
                let reason = r.u16();
                reserved(r.u16() == 0)?;
                Self::Close { reason }
            }
            FrameType::Error => Self::Error {
                code: r.u16(),
                detail: r.u16(),
            },
            FrameType::Ping => Self::Ping { token: r.u64() },
            FrameType::Pong => Self::Pong { token: r.u64() },
            FrameType::Ack => Self::Ack { sequence: r.u64() },
            FrameType::Resume => Self::Resume { sequence: r.u64() },
            FrameType::Key => {
                let code = r.u32();
                let kind = match r.u8() {
                    1 => KeyKind::Scancode,
                    2 => KeyKind::Keysym,
                    _ => return Err(invalid("type de touche inconnu")),
                };
                let pressed = match r.u8() {
                    0 => false,
                    1 => true,
                    _ => return Err(invalid("état de touche inconnu")),
                };
                Self::Key(KeyInput {
                    code,
                    kind,
                    pressed,
                    modifiers: r.u16(),
                })
            }
            FrameType::Pointer => {
                let (x, y) = (r.u16(), r.u16());
                let buttons = r.u8();
                if buttons & !0b1_1111 != 0 {
                    return Err(invalid("bouton de pointeur inconnu"));
                }
                #[expect(clippy::cast_possible_wrap, reason = "two's complement on purpose")]
                let (wheel_x, wheel_y) = (r.u16() as i16, r.u16() as i16);
                Self::Pointer(PointerInput {
                    x,
                    y,
                    buttons,
                    wheel_x,
                    wheel_y,
                })
            }
            FrameType::Touch => {
                let id = r.u16();
                let phase = match r.u8() {
                    0 => TouchPhase::Start,
                    1 => TouchPhase::Move,
                    2 => TouchPhase::End,
                    3 => TouchPhase::Cancel,
                    _ => return Err(invalid("phase tactile inconnue")),
                };
                Self::Touch(TouchInput {
                    id,
                    phase,
                    x: r.u16(),
                    y: r.u16(),
                    pressure: r.u16(),
                })
            }
            FrameType::DisplayUpdate => {
                let codec = match r.u8() {
                    1 => Codec::Raw,
                    2 => Codec::Png,
                    3 => Codec::Jpeg,
                    4 => Codec::H264,
                    _ => return Err(invalid("codec d'affichage inconnu")),
                };
                let rect = Rect {
                    x: r.u16(),
                    y: r.u16(),
                    width: r.u16(),
                    height: r.u16(),
                };
                if rect.width == 0 || rect.height == 0 {
                    return Err(invalid("rectangle d'affichage vide"));
                }
                let data = r.rest();
                if data.is_empty() || data.len() > MAX_FRAGMENT {
                    return Err(length("données d'affichage vides ou au-delà de 16 Kio"));
                }
                Self::DisplayUpdate {
                    codec,
                    rect,
                    data: Opaque(data),
                }
            }
            FrameType::DisplaySize => Self::DisplaySize(size(&mut r)?),
            FrameType::ResizeRequest => Self::ResizeRequest(size(&mut r)?),
            FrameType::GraphicsPdu => {
                let kind = match r.u8() {
                    1 => GraphicsKind::Egfx,
                    2 => GraphicsKind::Bitmap,
                    _ => return Err(invalid("type de message graphique inconnu")),
                };
                let data = r.rest();
                if data.is_empty() || data.len() > MAX_FRAGMENT {
                    return Err(length("données graphiques vides ou au-delà de 16 Kio"));
                }
                Self::GraphicsPdu {
                    kind,
                    data: Opaque(data),
                }
            }
            FrameType::GraphicsAck => {
                let kind = r.u8();
                reserved(r.u8() == 0 && r.u16() == 0)?;
                let frame_id = r.u32();
                let (a, b) = (r.u32(), r.u32());
                Self::GraphicsAck(match kind {
                    1 => GraphicsAck::Frame {
                        frame_id,
                        queue_depth: a,
                        total_decoded: b,
                    },
                    2 => GraphicsAck::Qoe {
                        frame_id,
                        timestamp: a,
                        time_diff_se: u16::try_from(b >> 16).unwrap_or(u16::MAX),
                        #[expect(clippy::cast_possible_truncation, reason = "low half")]
                        time_diff_edr: b as u16,
                    },
                    _ => return Err(invalid("type d'acquittement graphique inconnu")),
                })
            }
            FrameType::ClipboardOffer => Self::ClipboardOffer(
                ClipboardFormats::from_bits(r.u32())
                    .ok_or(invalid("format de presse-papiers inconnu"))?,
            ),
            FrameType::ClipboardData => {
                let format = match r.u8() {
                    0 => ClipboardFormat::Text,
                    1 => ClipboardFormat::Html,
                    2 => ClipboardFormat::Png,
                    _ => return Err(invalid("format de presse-papiers inconnu")),
                };
                let data = r.rest();
                if data.len() > MAX_FRAGMENT {
                    return Err(length("données de presse-papiers au-delà de 16 Kio"));
                }
                Self::ClipboardData {
                    format,
                    data: Opaque(data),
                }
            }
            FrameType::FileRequest => {
                let request = r.u32();
                let flags = r.u8();
                reserved(flags & !1 == 0)?;
                Self::FileRequest {
                    request,
                    multiple: flags == 1,
                }
            }
            FrameType::FileAnswer => Self::FileAnswer {
                request: r.u32(),
                count: r.u16(),
            },
            FrameType::FileOffer => {
                let transfer = r.u32();
                let size = r.u64();
                let name_len = usize::from(r.u8());
                let raw = r.rest();
                if name_len == 0 || raw.len() != name_len {
                    return Err(length("longueur du nom de fichier incohérente"));
                }
                let text =
                    core::str::from_utf8(raw).map_err(|_| invalid("nom de fichier non UTF-8"))?;
                Self::FileOffer {
                    transfer,
                    size,
                    name: FileName::new(text)?,
                }
            }
            FrameType::FileChunk => {
                let transfer = r.u32();
                let offset = r.u64();
                let data = r.rest();
                if data.is_empty() || data.len() > MAX_FRAGMENT {
                    return Err(length("morceau de fichier vide ou au-delà de 16 Kio"));
                }
                Self::FileChunk {
                    transfer,
                    offset,
                    data: Opaque(data),
                }
            }
            FrameType::FileEnd => {
                let transfer = r.u32();
                let mut digest = [0u8; 32];
                digest.copy_from_slice(r.rest());
                Self::FileEnd { transfer, digest }
            }
            FrameType::FileCancel => Self::FileCancel {
                transfer: r.u32(),
                reason: r.u16(),
            },
            FrameType::ObserverPresence => {
                let observers = r.u16();
                let flags = r.u8();
                reserved(flags & !1 == 0 && r.u8() == 0)?;
                Self::ObserverPresence {
                    observers,
                    recording: flags & 1 == 1,
                }
            }
            FrameType::TerminalInput => {
                let data = r.rest();
                if data.is_empty() || data.len() > MAX_TERMINAL_INPUT {
                    return Err(length("entrée de terminal vide ou au-delà de 1 Kio"));
                }
                Self::TerminalInput(Opaque(data))
            }
            FrameType::TerminalOutput => {
                let data = r.rest();
                if data.is_empty() || data.len() > MAX_FRAGMENT {
                    return Err(length("sortie de terminal vide ou au-delà de 16 Kio"));
                }
                Self::TerminalOutput(Opaque(data))
            }
            FrameType::TerminalSize => {
                let size = TerminalSize {
                    cols: r.u16(),
                    rows: r.u16(),
                };
                let cells = 1..=MAX_TERMINAL_CELLS;
                if !cells.contains(&size.cols) || !cells.contains(&size.rows) {
                    return Err(invalid("taille de terminal hors bornes"));
                }
                Self::TerminalSize(size)
            }
            FrameType::KeyboardLayout => Self::KeyboardLayout { layout: r.u32() },
            FrameType::Notice => {
                let text =
                    core::str::from_utf8(r.rest()).map_err(|_| invalid("message hors UTF-8"))?;
                Self::Notice(NoticeText::new(text)?)
            }
            FrameType::SignIn | FrameType::SignInAnswer => {
                let text =
                    core::str::from_utf8(r.rest()).map_err(|_| invalid("connexion hors UTF-8"))?;
                if t == FrameType::SignIn {
                    Self::SignIn(SignInText::address(text)?)
                } else {
                    Self::SignInAnswer(SignInText::answer(text)?)
                }
            }
            FrameType::ClipboardText => {
                let data = r.rest();
                if data.len() > MAX_FRAGMENT {
                    return Err(length("texte de presse-papiers au-delà de 16 Kio"));
                }
                Self::ClipboardText(Opaque(data))
            }
        })
    }

    /// Encoded payload length.
    pub fn encoded_len(&self) -> usize {
        let t = self.frame_type();
        fixed_len(t)
            + match self {
                Self::DisplayUpdate { data, .. }
                | Self::GraphicsPdu { data, .. }
                | Self::ClipboardData { data, .. }
                | Self::FileChunk { data, .. }
                | Self::TerminalInput(data)
                | Self::TerminalOutput(data)
                | Self::ClipboardText(data) => data.len(),
                Self::FileOffer { name, .. } => name.as_str().len(),
                Self::Notice(text) => text.as_str().len(),
                Self::SignIn(text) | Self::SignInAnswer(text) => text.as_str().len(),
                _ => 0,
            }
    }

    /// Appends the encoded payload to `out`.
    #[expect(clippy::too_many_lines, reason = "one arm per frame type")]
    pub fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Hello {
                versions,
                capabilities,
            } => {
                out.extend_from_slice(&versions.to_be_bytes());
                out.extend_from_slice(&capabilities.to_be_bytes());
            }
            Self::HelloAck {
                version,
                capabilities,
            } => {
                out.extend_from_slice(&[version, 0, 0, 0]);
                out.extend_from_slice(&capabilities.to_be_bytes());
            }
            Self::Close { reason } => {
                out.extend_from_slice(&reason.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            Self::Error { code, detail } => {
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(&detail.to_be_bytes());
            }
            Self::Ping { token } | Self::Pong { token } => {
                out.extend_from_slice(&token.to_be_bytes());
            }
            Self::Ack { sequence } | Self::Resume { sequence } => {
                out.extend_from_slice(&sequence.to_be_bytes());
            }
            Self::Key(k) => {
                out.extend_from_slice(&k.code.to_be_bytes());
                out.extend_from_slice(&[k.kind as u8, u8::from(k.pressed)]);
                out.extend_from_slice(&k.modifiers.to_be_bytes());
            }
            Self::Pointer(p) => {
                out.extend_from_slice(&p.x.to_be_bytes());
                out.extend_from_slice(&p.y.to_be_bytes());
                out.push(p.buttons);
                out.extend_from_slice(&p.wheel_x.to_be_bytes());
                out.extend_from_slice(&p.wheel_y.to_be_bytes());
            }
            Self::Touch(t) => {
                out.extend_from_slice(&t.id.to_be_bytes());
                out.push(t.phase as u8);
                out.extend_from_slice(&t.x.to_be_bytes());
                out.extend_from_slice(&t.y.to_be_bytes());
                out.extend_from_slice(&t.pressure.to_be_bytes());
            }
            Self::DisplayUpdate { codec, rect, data } => {
                out.push(codec as u8);
                for v in [rect.x, rect.y, rect.width, rect.height] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
                out.extend_from_slice(data.as_bytes());
            }
            Self::DisplaySize(s) | Self::ResizeRequest(s) => {
                for v in [s.width, s.height, s.scale_percent] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            Self::GraphicsPdu { kind, data } => {
                out.push(kind as u8);
                out.extend_from_slice(data.as_bytes());
            }
            Self::GraphicsAck(ack) => {
                let (kind, frame_id, a, b) = match ack {
                    GraphicsAck::Frame {
                        frame_id,
                        queue_depth,
                        total_decoded,
                    } => (1u8, frame_id, queue_depth, total_decoded),
                    GraphicsAck::Qoe {
                        frame_id,
                        timestamp,
                        time_diff_se,
                        time_diff_edr,
                    } => (
                        2,
                        frame_id,
                        timestamp,
                        u32::from(time_diff_se) << 16 | u32::from(time_diff_edr),
                    ),
                };
                out.extend_from_slice(&[kind, 0, 0, 0]);
                for v in [frame_id, a, b] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            Self::ClipboardOffer(f) => out.extend_from_slice(&f.bits().to_be_bytes()),
            Self::ClipboardData { format, data } => {
                out.push(format as u8);
                out.extend_from_slice(data.as_bytes());
            }
            Self::FileRequest { request, multiple } => {
                out.extend_from_slice(&request.to_be_bytes());
                out.push(u8::from(multiple));
            }
            Self::FileAnswer { request, count } => {
                out.extend_from_slice(&request.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
            }
            Self::FileOffer {
                transfer,
                size,
                name,
            } => {
                out.extend_from_slice(&transfer.to_be_bytes());
                out.extend_from_slice(&size.to_be_bytes());
                // FileName guarantees 1 to 255 bytes.
                out.push(u8::try_from(name.as_str().len()).unwrap_or(u8::MAX));
                out.extend_from_slice(name.as_str().as_bytes());
            }
            Self::FileChunk {
                transfer,
                offset,
                data,
            } => {
                out.extend_from_slice(&transfer.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(data.as_bytes());
            }
            Self::FileEnd { transfer, digest } => {
                out.extend_from_slice(&transfer.to_be_bytes());
                out.extend_from_slice(&digest);
            }
            Self::FileCancel { transfer, reason } => {
                out.extend_from_slice(&transfer.to_be_bytes());
                out.extend_from_slice(&reason.to_be_bytes());
            }
            Self::ObserverPresence {
                observers,
                recording,
            } => {
                out.extend_from_slice(&observers.to_be_bytes());
                out.extend_from_slice(&[u8::from(recording), 0]);
            }
            Self::TerminalInput(data) | Self::TerminalOutput(data) | Self::ClipboardText(data) => {
                out.extend_from_slice(data.as_bytes());
            }
            Self::TerminalSize(size) => {
                out.extend_from_slice(&size.cols.to_be_bytes());
                out.extend_from_slice(&size.rows.to_be_bytes());
            }
            Self::KeyboardLayout { layout } => out.extend_from_slice(&layout.to_be_bytes()),
            Self::Notice(text) => out.extend_from_slice(text.as_str().as_bytes()),
            Self::SignIn(text) | Self::SignInAnswer(text) => {
                out.extend_from_slice(text.as_str().as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn file_names() {
        for ok in [
            "rapport.pdf",
            "a",
            "Ünïcødé.txt",
            "CONFIG.SYS",
            "COM10",
            "console.log",
            ".bashrc",
            "a b.txt",
        ] {
            assert!(FileName::new(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(256);
        for bad in [
            "",
            ".",
            "..",
            "a.",
            "a ",
            "a/b",
            "a\\b",
            "c:x",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "a\u{0}b",
            "a\nb",
            "CON",
            "con",
            "Nul.txt",
            "aux.tar.gz",
            "COM1",
            "com9.log",
            "LPT3",
            "lpt1.txt",
            "COM\u{b9}",
            "CON .txt",
            long.as_str(),
        ] {
            let e = FileName::new(bad).unwrap_err();
            assert_eq!(e.code, Code::InvalidField, "{bad:?}");
        }
    }

    #[test]
    fn user_data_is_not_shown_by_debug() {
        let key = KeyInput {
            code: 0x1e,
            kind: KeyKind::Scancode,
            pressed: true,
            modifiers: 0,
        };
        assert_eq!(format!("{key:?}"), "KeyInput([REDACTED])");
        let data = Opaque::new(b"hunter2");
        assert_eq!(format!("{data:?}"), "Opaque(7 octets)");
        let typed = Payload::TerminalInput(Opaque::new(b"hunter2"));
        assert_eq!(format!("{typed:?}"), "TerminalInput(Opaque(7 octets))");
    }

    #[test]
    fn clipboard_text_and_session_functions() {
        // Text up to 16 KiB per fragment, empty admitted (empty clipboard).
        let text = Payload::parse(FrameType::ClipboardText, "é😀".as_bytes()).unwrap();
        assert_eq!(text, Payload::ClipboardText(Opaque::new("é😀".as_bytes())));
        assert!(Payload::parse(FrameType::ClipboardText, &[]).is_ok());
        assert!(
            Payload::parse(
                FrameType::ClipboardText,
                &alloc::vec![b'a'; MAX_FRAGMENT + 1]
            )
            .is_err()
        );
        let typed = Payload::ClipboardText(Opaque::new(b"P@ssw0rd"));
        assert_eq!(format!("{typed:?}"), "ClipboardText(Opaque(8 octets))");
        // HelloAck: the functions from v2 on, never an unknown bit, 0 in v1.
        let ack = |version: u8, capabilities: u32| {
            let mut b = alloc::vec![version, 0, 0, 0];
            b.extend_from_slice(&capabilities.to_be_bytes());
            Payload::parse(FrameType::HelloAck, &b).map(|p| match p {
                Payload::HelloAck {
                    version,
                    capabilities,
                } => (version, capabilities),
                _ => (0, 0),
            })
        };
        let both =
            SessionFunctions::CLIPBOARD_TO_TARGET.union(SessionFunctions::CLIPBOARD_FROM_TARGET);
        assert_eq!(ack(2, both.bits()).unwrap(), (2, 3));
        assert_eq!(ack(2, 4).unwrap_err().code, Code::Reserved);
        assert_eq!(ack(1, 1).unwrap_err().code, Code::Reserved);
        assert!(ack(1, 0).is_ok());
        assert!(both.contains(SessionFunctions::CLIPBOARD_FROM_TARGET));
        assert!(!SessionFunctions::NONE.contains(SessionFunctions::CLIPBOARD_TO_TARGET));
    }

    #[test]
    fn keyboard_layout_payload() {
        for layout in [0, 0x0000_040c, 0x0002_0409, u32::MAX] {
            let b = layout.to_be_bytes();
            let parsed = Payload::parse(FrameType::KeyboardLayout, &b).unwrap();
            assert_eq!(parsed, Payload::KeyboardLayout { layout });
            let mut out = Vec::new();
            parsed.write(&mut out);
            assert_eq!(out, b);
        }
        for bad in [&[0u8, 4, 0x0c][..], &[0, 0, 4, 0x0c, 0]] {
            let e = Payload::parse(FrameType::KeyboardLayout, bad).unwrap_err();
            assert_eq!(e.code, Code::Length);
        }
    }

    #[test]
    fn a_notice_is_one_line_of_text() {
        let text = "Coupure à 18 h, merci d'enregistrer.";
        let parsed = Payload::parse(FrameType::Notice, text.as_bytes()).unwrap();
        assert_eq!(parsed, Payload::Notice(NoticeText::new(text).unwrap()));
        let mut out = Vec::new();
        parsed.write(&mut out);
        assert_eq!(out, text.as_bytes());
        for bad in [&b"a\nb"[..], b"a\x1b[2Jb", b"\xff\xfe", b"\xc2\x9b2J"] {
            let e = Payload::parse(FrameType::Notice, bad).unwrap_err();
            assert_eq!(e.code, Code::InvalidField, "{bad:?}");
        }
        assert!(NoticeText::new("").is_err());
        assert!(NoticeText::new(&"a".repeat(MAX_NOTICE)).is_ok());
        assert!(NoticeText::new(&"a".repeat(MAX_NOTICE + 1)).is_err());
    }

    #[test]
    fn a_sign_in_is_an_https_address_and_its_answer() {
        let address = "https://login.example/authorize?state=a";
        let parsed = Payload::parse(FrameType::SignIn, address.as_bytes()).unwrap();
        assert_eq!(parsed.frame_type(), FrameType::SignIn);
        let mut out = Vec::new();
        parsed.write(&mut out);
        assert_eq!(out, address.as_bytes());
        for bad in ["", "http://login.example/", "javascript:alert(1)"] {
            assert!(SignInText::address(bad).is_err(), "{bad}");
        }
        let answer = Payload::parse(FrameType::SignInAnswer, b"code=c&state=a").unwrap();
        // The code never reaches a log.
        assert!(!alloc::format!("{answer:?}").contains("code="));
        for bad in [&b"a b"[..], b"a\n", b"\xff", "\u{e9}".as_bytes()] {
            let e = Payload::parse(FrameType::SignInAnswer, bad).unwrap_err();
            assert_eq!(e.code, Code::InvalidField, "{bad:?}");
        }
        assert!(SignInText::answer(&"a".repeat(MAX_SIGN_IN)).is_ok());
        assert!(SignInText::answer(&"a".repeat(MAX_SIGN_IN + 1)).is_err());
    }

    #[test]
    fn terminal_payloads() {
        fn ok(t: FrameType, b: &[u8]) -> Payload<'_> {
            Payload::parse(t, b).unwrap()
        }
        assert_eq!(
            ok(FrameType::TerminalSize, &[0, 80, 0, 24]),
            Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 })
        );
        assert_eq!(
            ok(FrameType::TerminalSize, &[0x27, 0x10, 0, 1]),
            Payload::TerminalSize(TerminalSize {
                cols: 10_000,
                rows: 1
            })
        );
        for bad in [[0, 0, 0, 24], [0, 80, 0, 0], [0x27, 0x11, 0, 24]] {
            let e = Payload::parse(FrameType::TerminalSize, &bad).unwrap_err();
            assert_eq!(e.code, Code::InvalidField);
        }
        assert_eq!(
            Payload::parse(FrameType::TerminalSize, &[0, 80, 0])
                .unwrap_err()
                .code,
            Code::Length
        );
        let input = [b'a'; MAX_TERMINAL_INPUT];
        assert!(Payload::parse(FrameType::TerminalInput, &input).is_ok());
        let output = [b'a'; MAX_FRAGMENT];
        assert!(Payload::parse(FrameType::TerminalOutput, &output).is_ok());
        for t in [FrameType::TerminalInput, FrameType::TerminalOutput] {
            assert_eq!(Payload::parse(t, &[]).unwrap_err().code, Code::Length);
        }
        let mut out = Vec::new();
        Payload::TerminalSize(TerminalSize {
            cols: 132,
            rows: 43,
        })
        .write(&mut out);
        assert_eq!(out, [0, 132, 0, 43]);
    }
}
