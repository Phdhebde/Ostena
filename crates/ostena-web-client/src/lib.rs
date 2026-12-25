//! Protocol core of the browser client (ADR-0020, § 4): the encoding,
//! decoding, version negotiation, sequence checks and priority scheduling of
//! `ostena-frame`, compiled to WebAssembly for the portal. The same code as
//! on the gateway, so the two ends cannot diverge (ADR-0006).
//!
//! [`Session`] is plain Rust, tested natively; [`Client`] is its binding to
//! JavaScript through wasm-bindgen (no `js-sys`, no `web-sys`). The portal
//! owns the WebSocket: it hands every received message to
//! [`Client::receive`], and sends what [`Client::next_frame`] gives while
//! `WebSocket.bufferedAmount` is below its threshold, so that a frame handed
//! to the browser can never be overtaken (inputs before display).
//!
//! The SSH terminal (v2 of `ostena-frame`): [`Session::input`] queues what
//! the user typed or pasted, cut into fragments of 1 KiB at most so that a
//! keystroke never waits behind a long paste; [`Session::resize`] queues
//! the size of the terminal (the latest replaces a queued one); the output
//! of the target comes back as [`Received::data`].
//!
//! The clipboard of an RDP session (v2, ADR-0019 § 11): text only, and only
//! in the directions the `HelloAck` announces ([`Session::functions`]),
//! which are those of the right. [`Session::clipboard_text`] queues what the
//! user pastes towards the target; [`Session::take_clipboard`] gives the
//! text copied on the target. The gateway checks again: the browser is not
//! trusted with the right.
//!
//! A session resumed on another connection (ADR-0041, section 9): the frames
//! sent are kept until the agent acknowledges them, within
//! [`ostena_frame::resume::BROWSER_WINDOW`]; past it, what the user types
//! waits. [`Session::resume`] opens the new connection, then the frames the
//! agent missed leave again as they were: it applies none twice.

#![forbid(unsafe_code)]

use ostena_frame::payload::{
    Codec, FileName, MAX_TERMINAL_CELLS, Opaque, SignInText, Size, TerminalSize, UNKNOWN_SIZE,
};
use ostena_frame::resume::{self, Acks, BROWSER_WINDOW, Window};
use ostena_frame::{
    Class, Code, Direction, Flags, FrameError, FrameType, Limits, MAX_FRAGMENT, MAX_TERMINAL_INPUT,
    Outgoing, Payload, Receiver, SUPPORTED_VERSIONS, Scheduler, Sender, SessionFunctions,
    decode_message,
};

/// The first version with the terminal frames.
pub const TERMINAL_VERSION: u8 = 2;

/// Longest input accepted at once (a paste): 64 KiB, 64 fragments.
pub const MAX_INPUT: usize = 64 * 1024;

/// Longest clipboard text, in UTF-8 bytes, either way: the highest bound
/// the agent accepts (`[rdp] clipboard_max_size`, 256 KiB at most); the
/// agent applies its own, lower or equal.
pub const MAX_CLIPBOARD: usize = 256 * 1024;
use wasm_bindgen::prelude::wasm_bindgen;

pub mod rdp;
pub mod replay;

/// The browser end of one gateway session.
#[derive(Debug)]
pub struct Session {
    scheduler: Scheduler,
    sender: Sender,
    receiver: Receiver,
    /// Graphics fragments being joined, then the last complete message.
    graphics: Vec<u8>,
    graphics_done: Option<(u8, Vec<u8>)>,
    /// The functions of the session, from the `HelloAck` (v2).
    functions: SessionFunctions,
    /// Clipboard fragments being joined, then the last complete text.
    clipboard: Vec<u8>,
    clipboard_done: Option<String>,
    /// The file that arrives, and its bytes so far.
    arriving: Option<(u32, u64)>,
    /// Whether the agent holds the session across connections: its first
    /// frame after the `HelloAck` is then an `Ack`. `None` before it.
    resumable: Option<bool>,
    /// The frames sent, until acknowledged; unused if not resumable.
    window: Window,
    acks: Acks,
    /// A new connection waits for the `Resume` of the agent.
    joining: bool,
}

/// Largest whole image (as the agent's bound).
const MAX_IMAGE: usize = 16 * 1024 * 1024;
/// Kind of a whole JPEG image, after those of the graphics messages.
const IMAGE: u8 = 3;

/// Largest graphics message joined from fragments (as the agent's bound).
pub const MAX_GRAPHICS: usize = 4 * 1024 * 1024;

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// What a received frame was, for the portal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Received {
    /// The frame type code.
    pub frame_type: u8,
    /// The token of a `Pong`, 0 otherwise.
    pub token: u64,
    /// The reason of a `Close` or of a `FileCancel`, the code of an `Error`,
    /// 1 for a `FileRequest` of several files, 0 otherwise.
    pub code: u16,
    /// The bytes of a terminal output or of a file, the name of a file
    /// offered, the digest of one that ends, empty otherwise.
    pub data: Vec<u8>,
    /// The size of a `DisplaySize` (width, height), `(0, 0)` otherwise:
    /// the screen a VNC target imposes (ADR-0029, section 9).
    pub size: (u16, u16),
    /// The number of a file, or of a request of files, 0 otherwise.
    pub transfer: u32,
    /// The size of a `FileOffer`, `None` if its source does not say it.
    pub length: Option<u64>,
}

impl Session {
    /// A session before negotiation.
    pub fn new() -> Self {
        Self {
            scheduler: Scheduler::new(Limits::default()),
            sender: Sender::new(Direction::ToGateway),
            receiver: Receiver::new(),
            graphics: Vec::new(),
            graphics_done: None,
            functions: SessionFunctions::NONE,
            clipboard: Vec::new(),
            clipboard_done: None,
            arriving: None,
            resumable: None,
            window: Window::default(),
            acks: Acks::default(),
            joining: false,
        }
    }

    /// Whether the session can go on over another connection.
    pub fn resumable(&self) -> bool {
        self.resumable == Some(true)
    }

    /// The first message of a new connection, in place of the lost one.
    /// Nothing else leaves until the agent answered.
    ///
    /// # Errors
    ///
    /// The session is not resumable (`FRM-E013`).
    pub fn resume(&mut self) -> Result<Vec<u8>, FrameError> {
        let highest = self.receiver.next_sequence().checked_sub(1);
        let (true, Some(version), Some(highest)) =
            (self.resumable(), self.receiver.version(), highest)
        else {
            return Err(FrameError {
                code: Code::NotNegotiated,
                reason: "session sans reprise",
            });
        };
        self.joining = true;
        resume::resume_frame(Direction::ToGateway, version, highest)
    }

    /// Queues the acknowledgement of what was received, if one waits: to
    /// call a moment after a frame.
    ///
    /// # Errors
    ///
    /// None once the version is negotiated.
    pub fn acknowledge(&mut self) -> Result<(), FrameError> {
        if !self.resumable() || self.joining || !self.acks.pending() {
            return Ok(());
        }
        self.queue_ack()
    }

    /// Ahead of the window: an `Ack` is what lets the agent go on.
    fn queue_ack(&mut self) -> Result<(), FrameError> {
        let Some(sequence) = self.receiver.next_sequence().checked_sub(1) else {
            return Ok(());
        };
        let ack = Payload::Ack { sequence };
        let frame = Outgoing::new(&ack, Direction::ToGateway, 0, Flags::NONE)?;
        let mut out = Vec::with_capacity(frame.wire_len());
        self.sender.encode(&frame, &mut out)?;
        self.window.push(out);
        self.acks.sent();
        Ok(())
    }

    /// What a frame says of the resumption, once accepted.
    fn follow(&mut self, frame_type: FrameType, len: usize) -> Result<(), FrameError> {
        if self.resumable.is_none() && frame_type != FrameType::HelloAck {
            let held = frame_type == FrameType::Ack;
            self.resumable = Some(held);
            if !held {
                self.window = Window::default();
            }
        }
        if self.acks.received(frame_type, len) && self.resumable() {
            self.queue_ack()?;
        }
        Ok(())
    }

    fn push(&mut self, payload: &Payload<'_>) -> Result<(), FrameError> {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE)?;
        self.scheduler.push(frame)
    }

    /// Queues the `Hello`: every version this client supports.
    ///
    /// # Errors
    ///
    /// The scheduler is full (`FRM-E012`).
    pub fn hello(&mut self) -> Result<(), FrameError> {
        self.push(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: 0,
        })
    }

    /// Queues a `Ping` with `token`, once the version is negotiated (a
    /// frame popped before it could not be sent).
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); the scheduler is full
    /// (`FRM-E012`).
    pub fn ping(&mut self, token: u64) -> Result<(), FrameError> {
        if self.receiver.version().is_none() {
            return Err(FrameError {
                code: Code::NotNegotiated,
                reason: "Ping avant la négociation",
            });
        }
        self.push(&Payload::Ping { token })
    }

    fn terminal(&self, what: &'static str) -> Result<(), FrameError> {
        match self.receiver.version() {
            None => Err(FrameError {
                code: Code::NotNegotiated,
                reason: what,
            }),
            Some(v) if v < TERMINAL_VERSION => Err(FrameError {
                code: Code::Version,
                reason: "terminal absent de la version négociée",
            }),
            Some(_) => Ok(()),
        }
    }

    /// Queues what the user typed or pasted, in fragments of 1 KiB at most
    /// (an empty input queues nothing).
    ///
    /// # Errors
    ///
    /// Before the negotiation (`FRM-E013`), on a v1 session (`FRM-E003`),
    /// over [`MAX_INPUT`] (`FRM-E006`); the scheduler is full (`FRM-E012`).
    pub fn input(&mut self, data: &[u8]) -> Result<(), FrameError> {
        self.terminal("entrée de terminal avant la négociation")?;
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > MAX_INPUT {
            return Err(FrameError {
                code: Code::Length,
                reason: "entrée de terminal au-delà de 64 Kio",
            });
        }
        let parts = Outgoing::fragments(
            &Payload::TerminalInput(Opaque::new(data)),
            Direction::ToGateway,
            0,
            MAX_TERMINAL_INPUT,
        )?;
        for part in parts {
            self.scheduler.push(part)?;
        }
        Ok(())
    }

    /// Queues the size of the terminal, in characters.
    ///
    /// # Errors
    ///
    /// Before the negotiation (`FRM-E013`), on a v1 session (`FRM-E003`),
    /// a size out of 1 to 10 000 (`FRM-E008`).
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), FrameError> {
        self.terminal("taille de terminal avant la négociation")?;
        let cells = 1..=MAX_TERMINAL_CELLS;
        if !cells.contains(&cols) || !cells.contains(&rows) {
            return Err(FrameError {
                code: Code::InvalidField,
                reason: "taille de terminal hors bornes",
            });
        }
        self.push(&Payload::TerminalSize(TerminalSize { cols, rows }))
    }

    /// Queues the size of the page for the isolated browser of a web
    /// application (ADR-0013), in pixels: the gateway answers with images of
    /// that size, within its bounds.
    ///
    /// # Errors
    ///
    /// Before the negotiation (`FRM-E013`); a null size (`FRM-E008`).
    pub fn display_size(&mut self, width: u16, height: u16) -> Result<(), FrameError> {
        self.push(&Payload::ResizeRequest(Size {
            width,
            height,
            scale_percent: 100,
        }))
    }

    /// Queues an orderly close with `reason`.
    ///
    /// # Errors
    ///
    /// The scheduler is full (`FRM-E012`).
    pub fn close(&mut self, reason: u16) -> Result<(), FrameError> {
        self.push(&Payload::Close { reason })
    }

    /// The next frame to send, highest priority first, with its sequence
    /// number; `None` when nothing waits, when too much is unacknowledged,
    /// or before the agent answered on a new connection.
    ///
    /// # Errors
    ///
    /// A frame other than `Hello` before the negotiation (`FRM-E013`).
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if self.joining {
            return Ok(None);
        }
        if let Some(frame) = self.window.pop() {
            return Ok(Some(frame.to_vec()));
        }
        if self.resumable() && self.window.bytes() >= BROWSER_WINDOW {
            return Ok(None);
        }
        let Some(frame) = self.scheduler.pop() else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(frame.wire_len());
        self.sender.encode(&frame, &mut out)?;
        if self.resumable == Some(false) {
            return Ok(Some(out));
        }
        self.window.push(out);
        Ok(self.window.pop().map(<[u8]>::to_vec))
    }

    /// Checks one message from the gateway: one whole frame, in order, of
    /// the negotiated version. The `HelloAck` sets the version.
    ///
    /// # Errors
    ///
    /// The frame is refused: the session must be closed.
    pub fn receive(&mut self, message: &[u8]) -> Result<Received, FrameError> {
        if self.joining {
            let (version, highest) = resume::read_resume(message, Direction::ToBrowser)?;
            if Some(version) != self.receiver.version() {
                return Err(FrameError {
                    code: Code::Version,
                    reason: "version différente de la version négociée",
                });
            }
            self.window.resume(highest)?;
            self.joining = false;
            return Ok(Received {
                frame_type: FrameType::Resume as u8,
                ..Received::default()
            });
        }
        let frame = decode_message(message, Direction::ToBrowser)?;
        self.receiver.accept(&frame)?;
        self.follow(frame.header.frame_type, message.len())?;
        if let Some(version) = self.receiver.version() {
            self.sender.set_version(version);
        }
        let mut received = Received {
            frame_type: frame.header.frame_type as u8,
            ..Received::default()
        };
        match frame.payload {
            Payload::HelloAck { capabilities, .. } => {
                // Checked by the decoder: known bits in v2, 0 in v1.
                self.functions =
                    SessionFunctions::from_bits(capabilities).unwrap_or(SessionFunctions::NONE);
            }
            Payload::ClipboardText(data) => {
                self.clipboard_fragment(data.as_bytes(), frame.header.flags.more())?;
            }
            Payload::Ack { sequence } if self.resumable() => self.window.acknowledge(sequence)?,
            Payload::Resume { .. } => {
                return Err(FrameError {
                    code: Code::Sequence,
                    reason: "reprise inattendue",
                });
            }
            Payload::Pong { token } => received.token = token,
            Payload::Close { reason } => received.code = reason,
            Payload::ObserverPresence { observers, .. } => received.code = observers,
            Payload::Error { code, .. } => received.code = code,
            Payload::TerminalOutput(data) => received.data = data.as_bytes().to_vec(),
            Payload::Notice(text) => received.data = text.as_str().as_bytes().to_vec(),
            Payload::SignIn(address) => received.data = address.as_str().as_bytes().to_vec(),
            Payload::DisplaySize(size) => received.size = (size.width, size.height),
            Payload::GraphicsPdu { kind, data } => {
                self.graphics_fragment(kind as u8, data.as_bytes(), frame.header.flags.more())?;
            }
            Payload::DisplayUpdate {
                codec: Codec::Jpeg,
                data,
                ..
            } => {
                self.graphics_fragment(IMAGE, data.as_bytes(), frame.header.flags.more())?;
            }
            payload => self.file(&payload, &mut received)?,
        }
        Ok(received)
    }

    /// A frame of a file, whose bytes come in order.
    fn file(&mut self, payload: &Payload<'_>, received: &mut Received) -> Result<(), FrameError> {
        match *payload {
            Payload::FileRequest { request, multiple } => {
                received.transfer = request;
                received.code = multiple.into();
            }
            Payload::FileOffer {
                transfer,
                size,
                name,
            } => {
                self.arriving = Some((transfer, 0));
                received.transfer = transfer;
                received.length = (size != UNKNOWN_SIZE).then_some(size);
                received.data = name.as_str().as_bytes().to_vec();
            }
            Payload::FileChunk {
                transfer,
                offset,
                data,
            } => {
                if self.arriving != Some((transfer, offset)) {
                    return Err(FrameError {
                        code: Code::InvalidField,
                        reason: "morceau de fichier inattendu",
                    });
                }
                let data = data.as_bytes();
                self.arriving = Some((transfer, offset + data.len() as u64));
                received.transfer = transfer;
                received.data = data.to_vec();
            }
            Payload::FileEnd { transfer, digest } => {
                if self.arriving.take().is_none_or(|(of, _)| of != transfer) {
                    return Err(FrameError {
                        code: Code::InvalidField,
                        reason: "fin d'un fichier inconnu",
                    });
                }
                received.transfer = transfer;
                received.data = digest.to_vec();
            }
            Payload::FileCancel { transfer, reason } => {
                received.transfer = transfer;
                received.code = reason;
            }
            _ => {}
        }
        Ok(())
    }

    /// The negotiated version, 0 before the `HelloAck`.
    pub fn version(&self) -> u8 {
        self.receiver.version().unwrap_or(0)
    }

    /// The functions the gateway announced in its `HelloAck` (those of
    /// the right), none before it or in v1.
    pub fn functions(&self) -> SessionFunctions {
        self.functions
    }

    fn graphics_fragment(&mut self, kind: u8, data: &[u8], more: bool) -> Result<(), FrameError> {
        let max = if kind == IMAGE {
            MAX_IMAGE
        } else {
            MAX_GRAPHICS
        };
        if self.graphics.len() + data.len() > max {
            return Err(FrameError {
                code: Code::Length,
                reason: "message graphique trop long",
            });
        }
        self.graphics.extend_from_slice(data);
        if !more {
            self.graphics_done = Some((kind, std::mem::take(&mut self.graphics)));
        }
        Ok(())
    }

    fn clipboard_fragment(&mut self, data: &[u8], more: bool) -> Result<(), FrameError> {
        if !self
            .functions
            .contains(SessionFunctions::CLIPBOARD_FROM_TARGET)
        {
            return Err(FrameError {
                code: Code::InvalidField,
                reason: "presse-papiers depuis la cible non annoncé",
            });
        }
        if self.clipboard.len() + data.len() > MAX_CLIPBOARD {
            return Err(FrameError {
                code: Code::Length,
                reason: "texte du presse-papiers trop long",
            });
        }
        self.clipboard.extend_from_slice(data);
        if more {
            return Ok(());
        }
        match String::from_utf8(std::mem::take(&mut self.clipboard)) {
            Ok(text) => {
                self.clipboard_done = Some(text);
                Ok(())
            }
            Err(_) => Err(FrameError {
                code: Code::InvalidField,
                reason: "texte du presse-papiers non UTF-8",
            }),
        }
    }

    /// Queues the text the user pastes towards the target, in fragments
    /// (an empty text queues nothing).
    ///
    /// # Errors
    ///
    /// Before the negotiation (`FRM-E013`), on a v1 session (`FRM-E003`),
    /// without the function in the `HelloAck` (`FRM-E008`), over
    /// [`MAX_CLIPBOARD`] (`FRM-E006`); the scheduler is full (`FRM-E012`).
    pub fn clipboard_text(&mut self, text: &str) -> Result<(), FrameError> {
        self.terminal("presse-papiers avant la négociation")?;
        if !self
            .functions
            .contains(SessionFunctions::CLIPBOARD_TO_TARGET)
        {
            return Err(FrameError {
                code: Code::InvalidField,
                reason: "presse-papiers vers la cible non autorisé",
            });
        }
        if text.is_empty() {
            return Ok(());
        }
        if text.len() > MAX_CLIPBOARD {
            return Err(FrameError {
                code: Code::Length,
                reason: "texte du presse-papiers au-delà de 256 Kio",
            });
        }
        let parts = Outgoing::fragments(
            &Payload::ClipboardText(Opaque::new(text.as_bytes())),
            Direction::ToGateway,
            0,
            MAX_FRAGMENT,
        )?;
        for part in parts {
            self.scheduler.push(part)?;
        }
        Ok(())
    }

    /// Whether what was pasted still waits to leave: a key sent before it
    /// would paste the text before.
    pub fn is_pasting(&self) -> bool {
        self.scheduler.is_waiting(Class::Clipboard)
    }

    /// Whether frames of files still wait to leave: the page adds no more
    /// until then.
    pub fn is_sending_files(&self) -> bool {
        self.scheduler.is_waiting(Class::File)
    }

    /// Queues the answer to a request of files: their number, 0 for none.
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); the scheduler is full
    /// (`FRM-E012`).
    pub fn answer_files(&mut self, request: u32, count: u16) -> Result<(), FrameError> {
        self.negotiated("fichiers avant la négociation")?;
        self.push(&Payload::FileAnswer { request, count })
    }

    /// Queues the announcement of a file.
    ///
    /// # Errors
    ///
    /// As [`Session::answer_files`]; the name is not one of a file
    /// (`FRM-E008`).
    pub fn offer_file(&mut self, transfer: u32, size: u64, name: &str) -> Result<(), FrameError> {
        self.negotiated("fichiers avant la négociation")?;
        self.push(&Payload::FileOffer {
            transfer,
            size,
            name: FileName::new(name)?,
        })
    }

    /// Queues bytes of a file, cut in frames.
    ///
    /// # Errors
    ///
    /// As [`Session::answer_files`].
    pub fn file_bytes(
        &mut self,
        transfer: u32,
        mut offset: u64,
        data: &[u8],
    ) -> Result<(), FrameError> {
        self.negotiated("fichiers avant la négociation")?;
        for data in data.chunks(MAX_FRAGMENT) {
            self.push(&Payload::FileChunk {
                transfer,
                offset,
                data: Opaque::new(data),
            })?;
            offset += data.len() as u64;
        }
        Ok(())
    }

    /// Queues the end of a file, with its SHA-256.
    ///
    /// # Errors
    ///
    /// As [`Session::answer_files`]; the digest has another length
    /// (`FRM-E006`).
    pub fn end_file(&mut self, transfer: u32, digest: &[u8]) -> Result<(), FrameError> {
        self.negotiated("fichiers avant la négociation")?;
        let digest = digest.try_into().map_err(|_| FrameError {
            code: Code::Length,
            reason: "empreinte SHA-256 attendue",
        })?;
        self.push(&Payload::FileEnd { transfer, digest })
    }

    /// Queues the abandon of a file.
    ///
    /// # Errors
    ///
    /// As [`Session::answer_files`].
    pub fn cancel_file(&mut self, transfer: u32, reason: u16) -> Result<(), FrameError> {
        self.negotiated("fichiers avant la négociation")?;
        self.push(&Payload::FileCancel { transfer, reason })
    }

    /// The last text copied on the target, once.
    pub fn take_clipboard(&mut self) -> Option<String> {
        self.clipboard_done.take()
    }

    /// Queues the `Hello` of an RDP session: every version, and what this
    /// browser decodes (bits of [`ostena_frame::DecoderCapabilities`]).
    ///
    /// # Errors
    ///
    /// The scheduler is full (`FRM-E012`).
    pub fn hello_graphics(&mut self, capabilities: u32) -> Result<(), FrameError> {
        self.push(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities,
        })
    }

    /// Queues the keyboard layout of the user (Windows identifier, 0 when
    /// unknown), which the agent waits for before it joins the target. A
    /// gateway that negotiated an older version than 3 does not know it:
    /// nothing is queued, the target keeps its own layout.
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); the scheduler is full
    /// (`FRM-E012`).
    pub fn keyboard_layout(&mut self, layout: u32) -> Result<(), FrameError> {
        self.negotiated("disposition du clavier avant la négociation")?;
        if self.version() < FrameType::KeyboardLayout.since() {
            return Ok(());
        }
        self.push(&Payload::KeyboardLayout { layout })
    }

    /// Queues what the provider answered to the sign-in the gateway asked
    /// for (ADR-0049, section 3): the fields of the address it sent back.
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); an answer the frame does not
    /// carry; the scheduler is full (`FRM-E012`).
    pub fn sign_in_answer(&mut self, answer: &str) -> Result<(), FrameError> {
        self.negotiated("réponse de connexion avant la négociation")?;
        self.push(&Payload::SignInAnswer(SignInText::answer(answer)?))
    }

    /// Queues the acknowledgement of graphics frame `frame_id`, decoded
    /// and drawn (the target paces itself on it).
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); the scheduler is full
    /// (`FRM-E012`).
    pub fn ack_frame(&mut self, frame_id: u32, total_decoded: u32) -> Result<(), FrameError> {
        if self.receiver.version().is_none() {
            return Err(FrameError {
                code: Code::NotNegotiated,
                reason: "acquittement avant la négociation",
            });
        }
        self.push(&Payload::GraphicsAck(ostena_frame::GraphicsAck::Frame {
            frame_id,
            queue_depth: 0,
            total_decoded,
        }))
    }

    /// The last complete graphics message (kind, data), once.
    pub fn take_graphics(&mut self) -> Option<(u8, Vec<u8>)> {
        self.graphics_done.take()
    }

    /// Queues a key of an RDP session: a PC scancode (`0xE0` or `0xE1` in
    /// the high byte for the extended keys), pressed or released. Inputs
    /// go ahead of everything else (ADR-0006).
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`); the scheduler is full
    /// (`FRM-E012`).
    pub fn key(&mut self, scancode: u32, pressed: bool) -> Result<(), FrameError> {
        self.negotiated("touche avant la négociation")?;
        self.push(&Payload::Key(ostena_frame::payload::KeyInput {
            code: scancode,
            kind: ostena_frame::payload::KeyKind::Scancode,
            pressed,
            modifiers: 0,
        }))
    }

    /// Queues a key of a VNC session (ADR-0029, section 9): an X keysym,
    /// pressed or released. Inputs go ahead of everything else.
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`), a keysym of more than 29 bits
    /// (`FRM-E008`); the scheduler is full (`FRM-E012`).
    pub fn keysym(&mut self, keysym: u32, pressed: bool) -> Result<(), FrameError> {
        self.negotiated("touche avant la négociation")?;
        if keysym >> 29 != 0 {
            return Err(FrameError {
                code: Code::InvalidField,
                reason: "keysym hors bornes",
            });
        }
        self.push(&Payload::Key(ostena_frame::payload::KeyInput {
            code: keysym,
            kind: ostena_frame::payload::KeyKind::Keysym,
            pressed,
            modifiers: 0,
        }))
    }

    /// Queues the state of the pointer of an RDP session: its position on
    /// the desktop, the buttons held (bit 0 left, 1 right, 2 middle) and
    /// the wheel turns.
    ///
    /// # Errors
    ///
    /// Before the `HelloAck` (`FRM-E013`), an unknown button
    /// (`FRM-E008`); the scheduler is full (`FRM-E012`).
    pub fn pointer(
        &mut self,
        x: u16,
        y: u16,
        buttons: u8,
        wheel_x: i16,
        wheel_y: i16,
    ) -> Result<(), FrameError> {
        self.negotiated("pointeur avant la négociation")?;
        if buttons & !0b1_1111 != 0 {
            return Err(FrameError {
                code: Code::InvalidField,
                reason: "bouton de pointeur inconnu",
            });
        }
        self.push(&Payload::Pointer(ostena_frame::payload::PointerInput {
            x,
            y,
            buttons,
            wheel_x,
            wheel_y,
        }))
    }

    fn negotiated(&self, reason: &'static str) -> Result<(), FrameError> {
        if self.receiver.version().is_none() {
            return Err(FrameError {
                code: Code::NotNegotiated,
                reason,
            });
        }
        Ok(())
    }
}

/// The highest version of `ostena-frame` this client speaks.
#[wasm_bindgen(js_name = frameVersion)]
pub fn frame_version() -> u8 {
    ostena_frame::CURRENT_VERSION
}

/// The code of the `Pong` frame type, to recognise it in JavaScript.
#[wasm_bindgen(js_name = pongType)]
pub fn pong_type() -> u8 {
    FrameType::Pong as u8
}

/// The code of the `Resume` frame type: the agent took the session up on
/// the new connection.
#[wasm_bindgen(js_name = resumeType)]
pub fn resume_type() -> u8 {
    FrameType::Resume as u8
}

/// The code of the `TerminalOutput` frame type.
#[wasm_bindgen(js_name = terminalOutputType)]
pub fn terminal_output_type() -> u8 {
    FrameType::TerminalOutput as u8
}

/// The code of the `Notice` frame type (v4): a message of a supervisor.
#[wasm_bindgen(js_name = noticeType)]
pub fn notice_type() -> u8 {
    FrameType::Notice as u8
}

/// The code of the `SignIn` frame type (v5): where the user signs in before
/// the target is joined.
#[wasm_bindgen(js_name = signInType)]
pub fn sign_in_type() -> u8 {
    FrameType::SignIn as u8
}

/// The code of the `ObserverPresence` frame type.
#[wasm_bindgen(js_name = observerPresenceType)]
pub fn observer_presence_type() -> u8 {
    FrameType::ObserverPresence as u8
}

/// The code of the `Close` frame type.
#[wasm_bindgen(js_name = closeType)]
pub fn close_type() -> u8 {
    FrameType::Close as u8
}

/// The code of the `Error` frame type.
#[wasm_bindgen(js_name = errorType)]
pub fn error_type() -> u8 {
    FrameType::Error as u8
}

/// The code of the `ClipboardText` frame type.
#[wasm_bindgen(js_name = clipboardTextType)]
pub fn clipboard_text_type() -> u8 {
    FrameType::ClipboardText as u8
}

/// The bit of [`Client::functions`] for the clipboard towards the target.
#[wasm_bindgen(js_name = clipboardToTarget)]
pub fn clipboard_to_target() -> u32 {
    SessionFunctions::CLIPBOARD_TO_TARGET.bits()
}

/// The bit of [`Client::functions`] for the clipboard from the target.
#[wasm_bindgen(js_name = clipboardFromTarget)]
pub fn clipboard_from_target() -> u32 {
    SessionFunctions::CLIPBOARD_FROM_TARGET.bits()
}

/// The type code of `DisplaySize` (the screen of a VNC target).
#[wasm_bindgen(js_name = displaySizeType)]
pub fn display_size_type() -> u8 {
    FrameType::DisplaySize as u8
}

/// The code of the `FileRequest` frame type.
#[wasm_bindgen(js_name = fileRequestType)]
pub fn file_request_type() -> u8 {
    FrameType::FileRequest as u8
}

/// The code of the `FileOffer` frame type.
#[wasm_bindgen(js_name = fileOfferType)]
pub fn file_offer_type() -> u8 {
    FrameType::FileOffer as u8
}

/// The code of the `FileChunk` frame type.
#[wasm_bindgen(js_name = fileChunkType)]
pub fn file_chunk_type() -> u8 {
    FrameType::FileChunk as u8
}

/// The code of the `FileEnd` frame type.
#[wasm_bindgen(js_name = fileEndType)]
pub fn file_end_type() -> u8 {
    FrameType::FileEnd as u8
}

/// The code of the `FileCancel` frame type.
#[wasm_bindgen(js_name = fileCancelType)]
pub fn file_cancel_type() -> u8 {
    FrameType::FileCancel as u8
}

/// The code of the `HelloAck` frame type.
#[wasm_bindgen(js_name = helloAckType)]
pub fn hello_ack_type() -> u8 {
    FrameType::HelloAck as u8
}

/// The binding of [`Session`] to JavaScript. Methods that can fail return
/// the stable code of the refusal (`FRM-E0xx`) as their error.
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct Client {
    session: Session,
    last: Received,
}

fn code(e: FrameError) -> String {
    let code: Code = e.code;
    code.as_str().to_owned()
}

#[wasm_bindgen]
impl Client {
    /// A client before negotiation.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues the `Hello`.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn hello(&mut self) -> Result<(), String> {
        self.session.hello().map_err(code)
    }

    /// Whether the session can go on over another connection.
    pub fn resumable(&self) -> bool {
        self.session.resumable()
    }

    /// The first message of a new connection.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn resume(&mut self) -> Result<Vec<u8>, String> {
        self.session.resume().map_err(code)
    }

    /// Queues the acknowledgement of what was received, if one waits.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn acknowledge(&mut self) -> Result<(), String> {
        self.session.acknowledge().map_err(code)
    }

    /// Queues a `Ping`.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn ping(&mut self, token: u64) -> Result<(), String> {
        self.session.ping(token).map_err(code)
    }

    /// Queues what the user typed or pasted.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn input(&mut self, data: &[u8]) -> Result<(), String> {
        self.session.input(data).map_err(code)
    }

    /// Queues the size of the terminal.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        self.session.resize(cols, rows).map_err(code)
    }

    /// Queues the size of the page, for an isolated browser.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = displaySize)]
    pub fn display_size(&mut self, width: u16, height: u16) -> Result<(), String> {
        self.session.display_size(width, height).map_err(code)
    }

    /// Queues an orderly close.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn close(&mut self, reason: u16) -> Result<(), String> {
        self.session.close(reason).map_err(code)
    }

    /// The next frame to send, or `undefined`.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = nextFrame)]
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        self.session.next_frame().map_err(code)
    }

    /// Checks a message from the gateway; returns its frame type code.
    ///
    /// # Errors
    ///
    /// The refusal code: the portal closes the session.
    pub fn receive(&mut self, message: &[u8]) -> Result<u8, String> {
        self.last = self.session.receive(message).map_err(code)?;
        Ok(self.last.frame_type)
    }

    /// The token of the last frame received if a `Pong`, 0 otherwise.
    #[wasm_bindgen(js_name = lastToken)]
    pub fn last_token(&self) -> u64 {
        self.last.token
    }

    /// The reason of the last frame received if a `Close`, its code if an
    /// `Error`, the number of supervisors who watch the session if an
    /// `ObserverPresence`, 0 otherwise.
    #[wasm_bindgen(js_name = lastCode)]
    pub fn last_code(&self) -> u16 {
        self.last.code
    }

    /// The size of the last frame received if a `DisplaySize`, as
    /// `width << 16 | height`; 0 otherwise.
    #[wasm_bindgen(js_name = lastSize)]
    pub fn last_size(&self) -> u32 {
        (u32::from(self.last.size.0) << 16) | u32::from(self.last.size.1)
    }

    /// The terminal output, or the text of a `Notice` (UTF-8, one line), of
    /// the last frame received (taken: a second
    /// call returns nothing).
    #[wasm_bindgen(js_name = takeData)]
    pub fn take_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.last.data)
    }

    /// The negotiated version, 0 before the `HelloAck`.
    pub fn version(&self) -> u8 {
        self.session.version()
    }

    /// Queues the `Hello` of an RDP session with the decoder capabilities.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = helloGraphics)]
    pub fn hello_graphics(&mut self, capabilities: u32) -> Result<(), String> {
        self.session.hello_graphics(capabilities).map_err(code)
    }

    /// Queues the keyboard layout of the user, right after the `HelloAck`.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = keyboardLayout)]
    pub fn keyboard_layout(&mut self, layout: u32) -> Result<(), String> {
        self.session.keyboard_layout(layout).map_err(code)
    }

    /// Queues what the provider answered to a sign-in.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = signInAnswer)]
    pub fn sign_in_answer(&mut self, answer: &str) -> Result<(), String> {
        self.session.sign_in_answer(answer).map_err(code)
    }

    /// Queues the acknowledgement of a graphics frame drawn.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = ackFrame)]
    pub fn ack_frame(&mut self, frame_id: u32, total_decoded: u32) -> Result<(), String> {
        self.session
            .ack_frame(frame_id, total_decoded)
            .map_err(code)
    }

    /// The kind of the last complete graphics message (1: EGFX, 2:
    /// bitmap, 3: whole JPEG image), 0 when none waits; [`Client::take_graphics`] gives it.
    #[wasm_bindgen(js_name = graphicsKind)]
    pub fn graphics_kind(&self) -> u8 {
        self.session.graphics_done.as_ref().map_or(0, |(k, _)| *k)
    }

    /// The functions announced by the gateway (bits of
    /// [`clipboard_to_target`] and [`clipboard_from_target`]).
    pub fn functions(&self) -> u32 {
        self.session.functions().bits()
    }

    /// Queues the text pasted towards the target.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = clipboardText)]
    pub fn clipboard_text(&mut self, text: &str) -> Result<(), String> {
        self.session.clipboard_text(text).map_err(code)
    }

    /// Whether what was pasted still waits to leave.
    #[wasm_bindgen(js_name = isPasting)]
    pub fn is_pasting(&self) -> bool {
        self.session.is_pasting()
    }

    /// Whether frames of files still wait to leave.
    #[wasm_bindgen(js_name = isSendingFiles)]
    pub fn is_sending_files(&self) -> bool {
        self.session.is_sending_files()
    }

    /// The number of the file, or of the request of files, of the last
    /// frame received; 0 otherwise.
    #[wasm_bindgen(js_name = lastTransfer)]
    pub fn last_transfer(&self) -> u32 {
        self.last.transfer
    }

    /// The size of the last frame received if a `FileOffer` that says it.
    #[wasm_bindgen(js_name = lastLength)]
    #[expect(clippy::cast_precision_loss, reason = "shown to the user")]
    pub fn last_length(&self) -> Option<f64> {
        self.last.length.map(|length| length as f64)
    }

    /// Queues the answer to a request of files.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = answerFiles)]
    pub fn answer_files(&mut self, request: u32, count: u16) -> Result<(), String> {
        self.session.answer_files(request, count).map_err(code)
    }

    /// Queues the announcement of a file.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = offerFile)]
    pub fn offer_file(&mut self, transfer: u32, size: u64, name: &str) -> Result<(), String> {
        self.session.offer_file(transfer, size, name).map_err(code)
    }

    /// Queues bytes of a file.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = fileBytes)]
    pub fn file_bytes(&mut self, transfer: u32, offset: u64, data: &[u8]) -> Result<(), String> {
        self.session
            .file_bytes(transfer, offset, data)
            .map_err(code)
    }

    /// Queues the end of a file, with its SHA-256.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = endFile)]
    pub fn end_file(&mut self, transfer: u32, digest: &[u8]) -> Result<(), String> {
        self.session.end_file(transfer, digest).map_err(code)
    }

    /// Queues the abandon of a file.
    ///
    /// # Errors
    ///
    /// The refusal code.
    #[wasm_bindgen(js_name = cancelFile)]
    pub fn cancel_file(&mut self, transfer: u32, reason: u16) -> Result<(), String> {
        self.session.cancel_file(transfer, reason).map_err(code)
    }

    /// The last text copied on the target, or `undefined`.
    #[wasm_bindgen(js_name = takeClipboard)]
    pub fn take_clipboard(&mut self) -> Option<String> {
        self.session.take_clipboard()
    }

    /// The last complete graphics message, or `undefined`.
    #[wasm_bindgen(js_name = takeGraphics)]
    pub fn take_graphics(&mut self) -> Option<Vec<u8>> {
        self.session.take_graphics().map(|(_, data)| data)
    }

    /// Queues a key of an RDP session (PC scancode, `0xE0xx` extended).
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn key(&mut self, scancode: u32, pressed: bool) -> Result<(), String> {
        self.session.key(scancode, pressed).map_err(code)
    }

    /// Queues a key of a VNC session (X keysym).
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn keysym(&mut self, keysym: u32, pressed: bool) -> Result<(), String> {
        self.session.keysym(keysym, pressed).map_err(code)
    }

    /// Queues the pointer state of an RDP or VNC session.
    ///
    /// # Errors
    ///
    /// The refusal code.
    pub fn pointer(
        &mut self,
        x: u16,
        y: u16,
        buttons: u8,
        wheel_x: i16,
        wheel_y: i16,
    ) -> Result<(), String> {
        self.session
            .pointer(x, y, buttons, wheel_x, wheel_y)
            .map_err(code)
    }
}

/// The screen of an RDP session painted with bitmaps (tile fallback).
#[wasm_bindgen]
#[derive(Debug)]
pub struct RdpScreen {
    screen: rdp::Screen,
}

#[wasm_bindgen]
impl RdpScreen {
    /// A black screen of `width` × `height`.
    #[wasm_bindgen(constructor)]
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            screen: rdp::Screen::new(width, height),
        }
    }

    /// Applies a bitmap update; returns the number of rectangles drawn.
    ///
    /// # Errors
    ///
    /// The update is refused: the portal closes the session.
    pub fn apply(&mut self, update: &[u8]) -> Result<u32, String> {
        self.screen
            .apply_update(update)
            .map(|d| u32::try_from(d.len()).unwrap_or(u32::MAX))
            .map_err(|e| format!("{e:?}"))
    }

    /// The rectangle to draw since the last call, `[x, y, width, height]`;
    /// empty if nothing changed.
    #[wasm_bindgen(js_name = takeChanged)]
    pub fn take_changed(&mut self) -> Vec<u16> {
        self.screen
            .take_changed()
            .map(|c| vec![c.x, c.y, c.width, c.height])
            .unwrap_or_default()
    }

    /// The RGBA pixels of a rectangle, top-down, for an `ImageData`.
    ///
    /// # Errors
    ///
    /// Rectangle out of the screen.
    pub fn region(&self, x: u16, y: u16, width: u16, height: u16) -> Result<Vec<u8>, String> {
        self.screen
            .region(rdp::Dirty {
                x,
                y,
                width,
                height,
            })
            .map_err(|e| format!("{e:?}"))
    }
}

/// The surfaces of an RDP session painted with tiles (EGFX without
/// H.264, ADR-0019 section 5): the portal hands each graphics message
/// over, draws the rectangles [`EgfxScreen::take_changed`] gives, and
/// writes its H.264 pictures back with [`EgfxScreen::blit`].
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct EgfxScreen {
    graphics: rdp::egfx::Graphics,
}

#[wasm_bindgen]
impl EgfxScreen {
    /// No surface, an empty cache.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies EGFX PDUs, concatenated (H.264 bitmaps are skipped).
    ///
    /// # Errors
    ///
    /// A PDU is refused: the portal closes the session.
    pub fn apply(&mut self, pdus: &[u8]) -> Result<(), String> {
        self.graphics.apply(pdus).map_err(|e| format!("{e:?}"))
    }

    /// The rectangles to draw since the last call, seven numbers each:
    /// surface, x, y, width, height in the surface, then the origin of the
    /// surface in the output.
    #[wasm_bindgen(js_name = takeChanged)]
    pub fn take_changed(&mut self) -> Vec<u32> {
        self.graphics
            .take_changed()
            .iter()
            .flat_map(|c| {
                [
                    c.surface, c.x, c.y, c.width, c.height, c.origin.0, c.origin.1,
                ]
                .map(u32::from)
            })
            .collect()
    }

    /// The RGBA pixels of a rectangle of a surface, for an `ImageData`.
    ///
    /// # Errors
    ///
    /// Unknown surface or rectangle out of it.
    pub fn region(
        &self,
        surface: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<Vec<u8>, String> {
        self.graphics
            .region(surface, x, y, width, height)
            .map_err(|e| format!("{e:?}"))
    }

    /// Writes an H.264 picture the portal drew back into its surface.
    ///
    /// # Errors
    ///
    /// Unknown surface, rectangle out of it, or pixels of another size.
    pub fn blit(
        &mut self,
        surface: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        rgba: &[u8],
    ) -> Result<(), String> {
        self.graphics
            .blit(surface, x, y, width, height, rgba)
            .map_err(|e| format!("{e:?}"))
    }

    /// The origin of a surface in the output, `[x, y]`; empty if the
    /// surface is not mapped.
    pub fn origin(&self, surface: u16) -> Vec<u32> {
        self.graphics
            .origin(surface)
            .map(|(x, y)| vec![u32::from(x), u32::from(y)])
            .unwrap_or_default()
    }

    /// Bitmaps skipped (`RemoteFX`: not decoded).
    pub fn skipped(&self) -> u32 {
        self.graphics.skipped()
    }
}

#[cfg(test)]
mod tests;
