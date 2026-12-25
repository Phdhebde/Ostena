//! Chrome `DevTools` Protocol over the pipe of the browser: JSON messages
//! ended by a zero byte.
//!
//! The browser reads hostile pages: what it says is bounded and checked
//! like any input of the network. Fuzzed (`webproxy_cdp`).

use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest message of the browser: a whole image of 4096 × 4096 pixels.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// One message of the browser.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// Something happened.
    Event {
        /// `Domain.name`.
        method: String,
        /// The tab, absent for the browser itself.
        session: Option<String>,
        /// Its parameters.
        params: Value,
    },
    /// The answer to a command; its error is not told apart from an empty
    /// result by the callers.
    Answer {
        /// Number of the command.
        id: u64,
        /// The result, null for an error.
        result: Value,
    },
}

/// Reads one message, without its zero byte.
///
/// # Errors
///
/// What is not a message of the protocol.
pub fn parse(bytes: &[u8]) -> io::Result<Message> {
    let wrong = || io::Error::new(io::ErrorKind::InvalidData, "message du navigateur");
    let mut value: Value = serde_json::from_slice(bytes).map_err(|_| wrong())?;
    let mut take = |name: &str| value.get_mut(name).map(Value::take);
    if let Some(id) = take("id") {
        return Ok(Message::Answer {
            id: id.as_u64().ok_or_else(wrong)?,
            result: take("result").unwrap_or(Value::Null),
        });
    }
    let (Some(Value::String(method)), params) = (take("method"), take("params")) else {
        return Err(wrong());
    };
    let session = match take("sessionId") {
        Some(Value::String(session)) => Some(session),
        None => None,
        Some(_) => return Err(wrong()),
    };
    Ok(Message::Event {
        method,
        session,
        params: params.unwrap_or(Value::Null),
    })
}

/// The reading side.
#[derive(Debug)]
pub struct Events<R> {
    reader: R,
    buf: Vec<u8>,
    /// Bytes of `buf` already known to hold no zero.
    seen: usize,
}

impl<R: AsyncRead + Unpin> Events<R> {
    /// The messages that `reader` carries.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(64 * 1024),
            seen: 0,
        }
    }

    /// The next message; `None` at the end. Safe to cancel: what was read
    /// stays for the next call.
    ///
    /// # Errors
    ///
    /// A message above [`MAX_MESSAGE`] or malformed, or a stream that fails.
    pub async fn next(&mut self) -> io::Result<Option<Message>> {
        loop {
            if let Some(at) = self.buf[self.seen..].iter().position(|b| *b == 0) {
                let end = self.seen + at;
                let message = (end > 0).then(|| parse(&self.buf[..end]));
                self.buf.drain(..=end);
                self.seen = 0;
                match message {
                    Some(message) => return message.map(Some),
                    // An empty message separates.
                    None => continue,
                }
            }
            self.seen = self.buf.len();
            if self.buf.len() > MAX_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message du navigateur trop long",
                ));
            }
            if self.reader.read_buf(&mut self.buf).await? == 0 {
                return Ok(None);
            }
        }
    }
}

/// The writing side.
#[derive(Debug)]
pub struct Commands<W> {
    writer: W,
    next: u64,
}

impl<W: AsyncWrite + Unpin> Commands<W> {
    /// Commands written to `writer`.
    pub fn new(writer: W) -> Self {
        Self { writer, next: 1 }
    }

    /// Sends one command to the browser, or to one tab; gives its number.
    ///
    /// # Errors
    ///
    /// A stream that fails.
    pub async fn send(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> io::Result<u64> {
        let id = self.next;
        self.next += 1;
        let mut command = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            command["sessionId"] = session.into();
        }
        let mut bytes = serde_json::to_vec(&command)?;
        bytes.push(0);
        self.writer.write_all(&bytes).await?;
        self.writer.flush().await?;
        Ok(id)
    }
}

/// The image of a `Page.screencastFrame`, whose header says a size within
/// `width` × `height`: the workstation decodes what the browser made.
pub fn image(data: &str, width: u16, height: u16) -> Option<(Vec<u8>, u16, u16)> {
    let bytes = STANDARD.decode(data).ok()?;
    let (w, h) = jpeg_size(&bytes)?;
    ((1..=width).contains(&w) && (1..=height).contains(&h)).then_some((bytes, w, h))
}

/// Size in the frame header of a JPEG (ITU-T T.81, annex B), baseline or
/// progressive with 8 bits per sample.
pub fn jpeg_size(bytes: &[u8]) -> Option<(u16, u16)> {
    let mut rest = bytes.strip_prefix(&[0xff, 0xd8])?;
    loop {
        let &[0xff, marker, high, low, ..] = rest else {
            return None;
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        let segment = rest.get(4..2 + length)?;
        match marker {
            0xc0..=0xc2 => {
                let &[8, h1, h0, w1, w0, ..] = segment else {
                    return None;
                };
                let size = (u16::from_be_bytes([w1, w0]), u16::from_be_bytes([h1, h0]));
                // A height of 0 leaves it to a later segment: not used here.
                return (size.0 > 0 && size.1 > 0).then_some(size);
            }
            // Tables, comments and application data come before.
            0xc4 | 0xdb | 0xdd | 0xe0..=0xef | 0xfe => rest = &rest[2 + length..],
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// A JPEG up to its frame header.
    pub(crate) fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8, 0xff, 0xe0, 0, 4, 1, 2, 0xff, 0xc0, 0, 11, 8];
        out.extend(height.to_be_bytes());
        out.extend(width.to_be_bytes());
        out.extend([1, 1, 0x11, 0]);
        out
    }

    #[test]
    fn the_size_of_an_image_is_read_and_bounded() {
        assert_eq!(jpeg_size(&jpeg(800, 600)), Some((800, 600)));
        let text = STANDARD.encode(jpeg(800, 600));
        assert!(image(&text, 800, 600).is_some());
        assert!(image(&text, 799, 600).is_none());
        assert!(image(&text, 800, 599).is_none());
        assert!(image(&STANDARD.encode(jpeg(0, 600)), 800, 600).is_none());
        assert!(image("not base64", 800, 600).is_none());
        for cut in 0..jpeg(1, 1).len() - 4 {
            assert_eq!(jpeg_size(&jpeg(1, 1)[..cut]), None, "{cut}");
        }
        assert_eq!(jpeg_size(&jpeg(0, 600)), None);
        assert_eq!(jpeg_size(&jpeg(800, 0)), None);
        assert_eq!(jpeg_size(b"\x89PNG\r\n\x1a\n"), None);
    }

    #[tokio::test]
    async fn messages_are_cut_at_the_zero_bytes() {
        let bytes = b"\0{\"id\":3,\"result\":{\"a\":1}}\0\0{\"method\":\"A.b\",\"sessionId\":\"S\"}\0{\"id\":4";
        let mut events = Events::new(bytes.as_slice());
        assert_eq!(
            events.next().await.unwrap(),
            Some(Message::Answer {
                id: 3,
                result: json!({ "a": 1 })
            })
        );
        assert_eq!(
            events.next().await.unwrap(),
            Some(Message::Event {
                method: "A.b".into(),
                session: Some("S".into()),
                params: Value::Null
            })
        );
        // Cut in the middle of a message: the end.
        assert_eq!(events.next().await.unwrap(), None);
        for wrong in ["{}", "[]", "1", "{\"id\":-1}", "{\"method\":1}", "{"] {
            assert!(parse(wrong.as_bytes()).is_err(), "{wrong}");
        }
        let endless = vec![b' '; MAX_MESSAGE + 2];
        assert!(Events::new(endless.as_slice()).next().await.is_err());
    }

    #[tokio::test]
    async fn commands_are_numbered() {
        let mut out = Vec::new();
        let mut commands = Commands::new(&mut out);
        assert_eq!(commands.send(None, "A.b", json!({})).await.unwrap(), 1);
        assert_eq!(
            commands
                .send(Some("S"), "C.d", json!({ "x": "\0" }))
                .await
                .unwrap(),
            2
        );
        let sent: Vec<&[u8]> = out.split(|b| *b == 0).collect();
        assert_eq!(sent.len(), 3, "a zero in a text is escaped");
        let second: Value = serde_json::from_slice(sent[1]).unwrap();
        assert_eq!(second["sessionId"], "S");
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = parse(&bytes);
            let _ = jpeg_size(&bytes);
        }
    }
}
