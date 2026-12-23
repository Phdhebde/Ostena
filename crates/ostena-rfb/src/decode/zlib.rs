//! The persistent zlib streams of ZRLE (one) and Tight (four): each chunk
//! continues the stream of the previous ones, and is inflated whole into a
//! buffer whose size is bounded before any byte is written.

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::RfbError;

/// Output added per round, at most.
const STEP: usize = 64 * 1024;

/// One zlib stream, created at its first use.
#[derive(Default)]
pub(crate) struct ZlibStream {
    state: Option<Box<InflateState>>,
}

impl std::fmt::Debug for ZlibStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZlibStream")
            .field("started", &self.state.is_some())
            .finish()
    }
}

impl ZlibStream {
    /// Forgets the stream: the next chunk starts a new one (Tight reset).
    pub(crate) fn reset(&mut self) {
        if let Some(state) = &mut self.state {
            state.reset(DataFormat::Zlib);
        }
    }

    /// Inflates `input`, which must be consumed whole, into `out`
    /// (cleared first), never beyond `cap` bytes.
    pub(crate) fn inflate(
        &mut self,
        mut input: &[u8],
        out: &mut Vec<u8>,
        cap: usize,
    ) -> Result<(), RfbError> {
        out.clear();
        let state = self
            .state
            .get_or_insert_with(|| InflateState::new_boxed(DataFormat::Zlib));
        loop {
            let start = out.len();
            // One byte beyond the cap, to tell an overflow from a full
            // buffer.
            let room = (cap + 1 - start).min(STEP);
            out.resize(start + room, 0);
            let result = inflate(state, input, &mut out[start..], MZFlush::Sync);
            out.truncate(start + result.bytes_written);
            input = &input[result.bytes_consumed..];
            if out.len() > cap {
                return Err(RfbError::protocol("données zlib au-delà de la borne"));
            }
            match result.status {
                Ok(MZStatus::StreamEnd) => {
                    return if input.is_empty() {
                        Ok(())
                    } else {
                        Err(RfbError::protocol("données après la fin du flux zlib"))
                    };
                }
                Err(MZError::Buf) if result.bytes_consumed == 0 && result.bytes_written == 0 => {
                    return if input.is_empty() {
                        Ok(())
                    } else {
                        Err(RfbError::protocol("flux zlib bloqué"))
                    };
                }
                Ok(MZStatus::Ok) | Err(MZError::Buf) => {}
                _ => return Err(RfbError::protocol("flux zlib invalide")),
            }
            if input.is_empty() && result.bytes_written < room {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A zlib stream in stored blocks, cut at each chunk with an empty
    /// stored block (as a sync flush does): what a server sends.
    pub(crate) fn stored_stream(chunks: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut c = Vec::new();
            if i == 0 {
                c.extend_from_slice(&[0x78, 0x01]);
            }
            for piece in chunk.chunks(65535) {
                c.push(0);
                let n = u16::try_from(piece.len()).unwrap();
                c.extend_from_slice(&n.to_le_bytes());
                c.extend_from_slice(&(!n).to_le_bytes());
                c.extend_from_slice(piece);
            }
            // Sync flush marker: an empty stored block.
            c.extend_from_slice(&[0, 0, 0, 0xff, 0xff]);
            out.push(c);
        }
        out
    }

    #[test]
    fn persistent_stream_across_chunks() {
        let big = vec![7u8; 100_000];
        let chunks = stored_stream(&[b"hello", &big, b""]);
        let mut z = ZlibStream::default();
        let mut out = Vec::new();
        z.inflate(&chunks[0], &mut out, 5).unwrap();
        assert_eq!(out, b"hello");
        z.inflate(&chunks[1], &mut out, 100_000).unwrap();
        assert_eq!(out, big);
        z.inflate(&chunks[2], &mut out, 0).unwrap();
        assert_eq!(out, b"");
    }

    #[test]
    fn bound_and_garbage() {
        let chunks = stored_stream(&[b"hello"]);
        let mut z = ZlibStream::default();
        let mut out = Vec::new();
        assert!(z.inflate(&chunks[0], &mut out, 4).is_err());
        let mut z = ZlibStream::default();
        assert!(z.inflate(&[0xff; 32], &mut out, 1000).is_err());
        // After a reset, a new zlib header is expected.
        let mut z = ZlibStream::default();
        z.inflate(&chunks[0], &mut out, 5).unwrap();
        z.reset();
        z.inflate(&chunks[0], &mut out, 5).unwrap();
        assert_eq!(out, b"hello");
    }
}
