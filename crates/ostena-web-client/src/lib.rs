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

#![forbid(unsafe_code)]

use ostena_frame::payload::{MAX_TERMINAL_CELLS, Opaque, TerminalSize};
use ostena_frame::{
    Code, Direction, Flags, FrameError, FrameType, Limits, MAX_TERMINAL_INPUT, Outgoing, Payload,
    Receiver, SUPPORTED_VERSIONS, Scheduler, Sender, decode_message,
};

/// The first version with the terminal frames.
pub const TERMINAL_VERSION: u8 = 2;

/// Longest input accepted at once (a paste): 64 KiB, 64 fragments.
pub const MAX_INPUT: usize = 64 * 1024;
use wasm_bindgen::prelude::wasm_bindgen;

/// The browser end of one gateway session.
#[derive(Debug)]
pub struct Session {
    scheduler: Scheduler,
    sender: Sender,
    receiver: Receiver,
}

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
    /// The reason of a `Close`, the code of an `Error`, 0 otherwise.
    pub code: u16,
    /// The bytes of a terminal output, empty otherwise.
    pub data: Vec<u8>,
}

impl Session {
    /// A session before negotiation.
    pub fn new() -> Self {
        Self {
            scheduler: Scheduler::new(Limits::default()),
            sender: Sender::new(Direction::ToGateway),
            receiver: Receiver::new(),
        }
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

    /// Queues an orderly close with `reason`.
    ///
    /// # Errors
    ///
    /// The scheduler is full (`FRM-E012`).
    pub fn close(&mut self, reason: u16) -> Result<(), FrameError> {
        self.push(&Payload::Close { reason })
    }

    /// The next frame to send, highest priority first, with its sequence
    /// number; `None` when nothing waits.
    ///
    /// # Errors
    ///
    /// A frame other than `Hello` before the negotiation (`FRM-E013`).
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let Some(frame) = self.scheduler.pop() else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(frame.wire_len());
        self.sender.encode(&frame, &mut out)?;
        Ok(Some(out))
    }

    /// Checks one message from the gateway: one whole frame, in order, of
    /// the negotiated version. The `HelloAck` sets the version.
    ///
    /// # Errors
    ///
    /// The frame is refused: the session must be closed.
    pub fn receive(&mut self, message: &[u8]) -> Result<Received, FrameError> {
        let frame = decode_message(message, Direction::ToBrowser)?;
        self.receiver.accept(&frame)?;
        if let Some(version) = self.receiver.version() {
            self.sender.set_version(version);
        }
        let mut received = Received {
            frame_type: frame.header.frame_type as u8,
            ..Received::default()
        };
        match frame.payload {
            Payload::Pong { token } => received.token = token,
            Payload::Close { reason } => received.code = reason,
            Payload::Error { code, .. } => received.code = code,
            Payload::TerminalOutput(data) => received.data = data.as_bytes().to_vec(),
            _ => {}
        }
        Ok(received)
    }

    /// The negotiated version, 0 before the `HelloAck`.
    pub fn version(&self) -> u8 {
        self.receiver.version().unwrap_or(0)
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

/// The code of the `TerminalOutput` frame type.
#[wasm_bindgen(js_name = terminalOutputType)]
pub fn terminal_output_type() -> u8 {
    FrameType::TerminalOutput as u8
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
    /// `Error`, 0 otherwise.
    #[wasm_bindgen(js_name = lastCode)]
    pub fn last_code(&self) -> u16 {
        self.last.code
    }

    /// The terminal output of the last frame received (taken: a second
    /// call returns nothing).
    #[wasm_bindgen(js_name = takeData)]
    pub fn take_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.last.data)
    }

    /// The negotiated version, 0 before the `HelloAck`.
    pub fn version(&self) -> u8 {
        self.session.version()
    }
}

#[cfg(test)]
mod tests;
