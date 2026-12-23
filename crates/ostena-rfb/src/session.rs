//! A session after the handshake: the client format and encodings are
//! sent, then the server messages are read and decoded one event at a
//! time, while inputs may be sent at any moment from another task.

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::RfbError;
use crate::framebuffer::{Framebuffer, Limits, Rect};
use crate::handshake::{Established, RfbStream, Security, ServerInit, Version};
use crate::messages::{ANNOUNCED, Decoder, Event, Progress, client};

/// Smallest read from the target.
const READ_CHUNK: usize = 16 * 1024;

struct Inbound<S> {
    reader: ReadHalf<RfbStream<S>>,
    decoder: Decoder,
    buf: Vec<u8>,
    start: usize,
}

/// An open session with a target.
pub struct Session<S> {
    inbound: Mutex<Inbound<S>>,
    writer: Mutex<WriteHalf<RfbStream<S>>>,
    closed: AtomicBool,
    version: Version,
    security: Security,
    init: ServerInit,
}

impl<S> std::fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("version", &self.version)
            .field("security", &self.security)
            .field("init", &self.init)
            .finish_non_exhaustive()
    }
}

impl<S> Session<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Starts the session: the client pixel format, the encodings, and a
    /// request for the whole screen.
    ///
    /// # Errors
    ///
    /// [`RfbError::Bounds`] for a screen above `limits`, or the I/O error
    /// of a write.
    pub async fn start(established: Established<S>, limits: Limits) -> Result<Self, RfbError> {
        let Established {
            stream,
            version,
            security,
            init,
        } = established;
        let decoder = Decoder::new(init.width, init.height, limits)?;
        let (reader, mut writer) = tokio::io::split(stream);
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&client::set_pixel_format());
        out.extend_from_slice(&client::set_encodings());
        out.extend_from_slice(&client::update_request(
            false,
            &Rect {
                x: 0,
                y: 0,
                width: init.width,
                height: init.height,
            },
        ));
        writer.write_all(&out).await.map_err(|e| RfbError::io(&e))?;
        writer.flush().await.map_err(|e| RfbError::io(&e))?;
        Ok(Self {
            inbound: Mutex::new(Inbound {
                reader,
                decoder,
                buf: Vec::with_capacity(READ_CHUNK),
                start: 0,
            }),
            writer: Mutex::new(writer),
            closed: AtomicBool::new(false),
            version,
            security,
            init,
        })
    }

    /// The version agreed.
    pub fn version(&self) -> Version {
        self.version
    }

    /// The security used.
    pub fn security(&self) -> Security {
        self.security
    }

    /// The server initialisation.
    pub fn init(&self) -> &ServerInit {
        &self.init
    }

    /// Reads the next event; after the end of an update, asks for the next
    /// one (incremental).
    ///
    /// # Errors
    ///
    /// The [`RfbError`] of a refused message or of the connection; the
    /// session is then closed.
    pub async fn next_event(&self) -> Result<Event, RfbError> {
        let result = self.next_event_inner().await;
        if result.is_err() {
            self.closed.store(true, Ordering::Release);
        }
        result
    }

    async fn next_event_inner(&self) -> Result<Event, RfbError> {
        let mut guard = self.inbound.lock().await;
        let inbound = &mut *guard;
        let event = loop {
            match inbound.decoder.decode(&inbound.buf[inbound.start..])? {
                Progress::Event(n, event) => {
                    inbound.start += n;
                    if inbound.start == inbound.buf.len() {
                        inbound.buf.clear();
                        inbound.start = 0;
                    }
                    break event;
                }
                Progress::More(n) => {
                    if inbound.start > 0 {
                        inbound.buf.drain(..inbound.start);
                        inbound.start = 0;
                    }
                    let wanted = inbound.buf.len() + n;
                    inbound.buf.reserve(n.max(READ_CHUNK));
                    while inbound.buf.len() < wanted {
                        let read = inbound
                            .reader
                            .read_buf(&mut inbound.buf)
                            .await
                            .map_err(|e| RfbError::io(&e))?;
                        if read == 0 {
                            return Err(RfbError::Unreachable(
                                "connexion fermée par la cible".into(),
                            ));
                        }
                    }
                }
            }
        };
        if event == Event::UpdateEnd {
            let fb = inbound.decoder.framebuffer();
            let whole = Rect {
                x: 0,
                y: 0,
                width: fb.width(),
                height: fb.height(),
            };
            drop(guard);
            self.send(&client::update_request(true, &whole)).await?;
        }
        Ok(event)
    }

    /// Runs `f` on the framebuffer (waits for a pending read).
    pub async fn with_framebuffer<T>(&self, f: impl FnOnce(&Framebuffer) -> T) -> T {
        f(self.inbound.lock().await.decoder.framebuffer())
    }

    async fn send(&self, data: &[u8]) -> Result<(), RfbError> {
        let mut writer = self.writer.lock().await;
        writer.write_all(data).await.map_err(|e| RfbError::io(&e))?;
        writer.flush().await.map_err(|e| RfbError::io(&e))
    }

    /// Sends a key (X keysym).
    ///
    /// # Errors
    ///
    /// The I/O error of the write.
    pub async fn key(&self, down: bool, keysym: u32) -> Result<(), RfbError> {
        self.send(&client::key(down, keysym)).await
    }

    /// Sends the pointer position and buttons.
    ///
    /// # Errors
    ///
    /// The I/O error of the write.
    pub async fn pointer(&self, buttons: u8, x: u16, y: u16) -> Result<(), RfbError> {
        self.send(&client::pointer(buttons, x, y)).await
    }

    /// Sends a text to the clipboard of the target (Latin-1).
    ///
    /// # Errors
    ///
    /// [`RfbError::Params`] above the bound, or the I/O error of the
    /// write.
    pub async fn cut_text(&self, text: &[u8]) -> Result<(), RfbError> {
        let msg = client::cut_text(text)
            .ok_or_else(|| RfbError::Params("presse-papiers au-delà de la borne".into()))?;
        self.send(&msg).await
    }

    /// Announces `encodings` instead of the default list, in that order
    /// of preference (a subset of [`ANNOUNCED`]: what the decoder knows).
    ///
    /// # Errors
    ///
    /// [`RfbError::Params`] for an encoding outside [`ANNOUNCED`], or the
    /// I/O error of the write.
    pub async fn set_encodings(&self, encodings: &[i32]) -> Result<(), RfbError> {
        if encodings.len() > ANNOUNCED.len() || encodings.iter().any(|e| !ANNOUNCED.contains(e)) {
            return Err(RfbError::Params("encodage non pris en charge".into()));
        }
        self.send(&client::set_encodings_of(encodings)).await
    }

    /// Asks for an update of `rect`.
    ///
    /// # Errors
    ///
    /// The I/O error of the write.
    pub async fn request_update(&self, incremental: bool, rect: &Rect) -> Result<(), RfbError> {
        self.send(&client::update_request(incremental, rect)).await
    }

    /// Closes the connection to the target.
    pub async fn shutdown(&self) {
        let mut writer = self.writer.lock().await;
        let _ = writer.shutdown().await;
        self.closed.store(true, Ordering::Release);
    }

    /// Whether the session is closed (by us, the target or an error).
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}
