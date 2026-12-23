//! The body of the IN channel of the HTTP transport: chunked
//! (RFC 9112, § 7.1) or of a declared length. The decoder is incremental:
//! it reads what it is given and keeps its state between reads.

use crate::TsgError;
use crate::http::Body;

/// Longest chunk size line (size and extensions), CRLF excluded.
pub const MAX_SIZE_LINE: usize = 64;
/// Most bytes of trailer fields after the last chunk.
pub const MAX_TRAILERS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Reading the size line.
    Size,
    /// Reading chunk data, this many bytes left.
    Data(u64),
    /// The CRLF after the data: `true` once the CR is read.
    DataEnd(bool),
    /// After the last chunk: the trailer lines, until an empty one.
    Trailers,
    /// The body is complete.
    Done,
}

/// An incremental decoder of the IN channel body.
#[derive(Debug, Clone)]
pub struct BodyDecoder {
    chunked: bool,
    state: State,
    line: Vec<u8>,
    trailers: usize,
}

impl BodyDecoder {
    /// A decoder for `body`.
    pub fn new(body: Body) -> Self {
        let (chunked, state) = match body {
            Body::Chunked => (true, State::Size),
            Body::Length(0) => (false, State::Done),
            Body::Length(n) => (false, State::Data(n)),
        };
        Self {
            chunked,
            state,
            line: Vec::new(),
            trailers: 0,
        }
    }

    /// Whether the body is complete: the client ended its channel.
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Decodes `input`, appending the data to `out`.
    ///
    /// # Errors
    ///
    /// `TSG-E001`: invalid size line or chunk end, trailers too long, or
    /// bytes after the end of the body.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), TsgError> {
        let mut at = 0;
        while at < input.len() {
            match self.state {
                State::Done => return Err(TsgError::http("octets après la fin du corps")),
                State::Data(left) => {
                    let n = usize::try_from(left)
                        .unwrap_or(usize::MAX)
                        .min(input.len() - at);
                    out.extend_from_slice(&input[at..at + n]);
                    at += n;
                    let left = left - n as u64;
                    self.state = match (left, self.chunked) {
                        (0, true) => State::DataEnd(false),
                        (0, false) => State::Done,
                        (left, _) => State::Data(left),
                    };
                }
                State::DataEnd(cr) => {
                    let b = input[at];
                    at += 1;
                    self.state = match (cr, b) {
                        (false, b'\r') => State::DataEnd(true),
                        (true, b'\n') => State::Size,
                        _ => return Err(TsgError::http("fin de bloc sans CRLF")),
                    };
                }
                State::Size | State::Trailers => {
                    let b = input[at];
                    at += 1;
                    if b != b'\n' {
                        self.line.push(b);
                        let limit = if self.state == State::Size {
                            MAX_SIZE_LINE + 1
                        } else {
                            MAX_TRAILERS
                        };
                        if self.line.len() > limit || self.trailers + self.line.len() > MAX_TRAILERS
                        {
                            return Err(TsgError::http("ligne de bloc trop longue"));
                        }
                        continue;
                    }
                    let Some(line) = self.line.strip_suffix(b"\r") else {
                        return Err(TsgError::http("fin de ligne sans CR"));
                    };
                    self.state = if self.state == State::Size {
                        match size(line)? {
                            0 => State::Trailers,
                            n => State::Data(n),
                        }
                    } else if line.is_empty() {
                        State::Done
                    } else {
                        self.trailers += line.len() + 2;
                        State::Trailers
                    };
                    self.line.clear();
                }
            }
        }
        Ok(())
    }
}

/// The size of a chunk size line: hexadecimal, at most 8 digits, then
/// optional extensions (ignored).
fn size(line: &[u8]) -> Result<u64, TsgError> {
    let digits = line
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(line.len());
    let rest = &line[digits..];
    if digits == 0 || digits > 8 || !(rest.is_empty() || rest.first() == Some(&b';')) {
        return Err(TsgError::http("taille de bloc invalide"));
    }
    if rest.iter().any(|b| *b < 0x20 && *b != b'\t') {
        return Err(TsgError::http("extension de bloc invalide"));
    }
    let mut n = 0u64;
    for b in &line[..digits] {
        // A hexadecimal digit (checked above).
        let d = char::from(*b).to_digit(16).unwrap_or(0);
        n = n * 16 + u64::from(d);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn all(body: Body, input: &[u8]) -> Result<(Vec<u8>, bool), TsgError> {
        let mut d = BodyDecoder::new(body);
        let mut out = Vec::new();
        d.decode(input, &mut out)?;
        Ok((out, d.done()))
    }

    #[test]
    fn chunked_bodies() {
        assert_eq!(
            all(Body::Chunked, b"5\r\nhello\r\n1;x=y\r\n!\r\n0\r\n\r\n").unwrap(),
            (b"hello!".to_vec(), true)
        );
        assert_eq!(
            all(Body::Chunked, b"A\r\n0123456789\r\n").unwrap(),
            (b"0123456789".to_vec(), false)
        );
        assert_eq!(
            all(Body::Chunked, b"0\r\nX-T: 1\r\n\r\n").unwrap(),
            (vec![], true)
        );
        for bad in [
            b"5\nhello\r\n".as_slice(),
            b"g\r\n",
            b"123456789\r\n",
            b"5\r\nhelloX",
            b"5 \r\n",
            b"0\r\n\r\nmore",
            b"\r\n",
        ] {
            assert!(all(Body::Chunked, bad).is_err(), "{bad:?}");
        }
        let long = [b"1;".as_slice(), &[b'a'; MAX_SIZE_LINE]].concat();
        assert!(all(Body::Chunked, &long).is_err());
    }

    #[test]
    fn length_bodies() {
        assert_eq!(
            all(Body::Length(3), b"abc").unwrap(),
            (b"abc".to_vec(), true)
        );
        assert_eq!(
            all(Body::Length(4), b"abc").unwrap(),
            (b"abc".to_vec(), false)
        );
        assert!(all(Body::Length(2), b"abc").is_err());
        assert!(all(Body::Length(0), b"a").is_err());
        assert!(BodyDecoder::new(Body::Length(0)).done());
    }

    fn chunk(data: &[u8], sizes: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = data;
        let mut i = 0;
        while !rest.is_empty() {
            let n = sizes[i % sizes.len()].clamp(1, rest.len());
            out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
            out.extend_from_slice(&rest[..n]);
            out.extend_from_slice(b"\r\n");
            rest = &rest[n..];
            i += 1;
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    proptest! {
        #[test]
        fn any_chunking_and_any_cut_give_the_data(
            data in proptest::collection::vec(any::<u8>(), 0..2048),
            sizes in proptest::collection::vec(1usize..600, 1..8),
            cut in 1usize..64,
        ) {
            let encoded = chunk(&data, &sizes);
            let mut d = BodyDecoder::new(Body::Chunked);
            let mut out = Vec::new();
            for piece in encoded.chunks(cut) {
                d.decode(piece, &mut out).unwrap();
            }
            prop_assert!(d.done());
            prop_assert_eq!(out, data);
        }

        #[test]
        fn arbitrary_input_never_panics(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut out = Vec::new();
            let _ = BodyDecoder::new(Body::Chunked).decode(&input, &mut out);
            prop_assert!(out.len() <= input.len());
        }
    }
}
