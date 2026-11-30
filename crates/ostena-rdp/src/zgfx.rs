//! ZGFX (RDP8 bulk) decompression of the graphics pipeline ([MS-RDPEGFX]
//! 2.2.5 and 3.1.9.1), bounded: the output of one message never exceeds the
//! limit given by the caller, checked before each copy (ADR-0019 section 5:
//! 4 MiB per PDU after decompression).
//!
//! The decompressor of `ironrdp-graphics` admits 64 MiB per segment and
//! 256 MiB per message, a budget made for a client that decodes; the agent
//! only relays, so it keeps its own, with the same token table (the one of
//! the specification). The history is the 2.5 MB ring the specification
//! fixes, allocated once per session.

/// Size of the history ring ([MS-RDPEGFX] 3.1.9.1.1).
pub const HISTORY_SIZE: usize = 2_500_000;

const SINGLE: u8 = 0xE0;
const MULTIPART: u8 = 0xE1;
/// `PACKET_COMPR_TYPE_RDP8`, low nibble of the bulk header.
const RDP8: u8 = 0x04;
/// `PACKET_COMPRESSED`.
const COMPRESSED: u8 = 0x20;
/// Longest prefix of ones accepted in a match length (2^31 bytes: far above
/// any limit, refused by it before any copy).
const MAX_LENGTH_PREFIX: u32 = 30;

/// Why a message cannot be decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZgfxError {
    /// The segmented data is malformed (descriptor, header, lengths).
    #[error("données segmentées ZGFX invalides : {0}")]
    Malformed(&'static str),
    /// The bit stream is truncated or uses no known token.
    #[error("flux ZGFX invalide : {0}")]
    Stream(&'static str),
    /// The output would exceed the limit.
    #[error("message ZGFX au-delà de {0} octets après décompression")]
    TooLarge(usize),
}

/// The history ring.
struct History {
    ring: Vec<u8>,
    pos: usize,
    /// Bytes written so far, saturated at the ring size.
    filled: usize,
}

impl History {
    fn push(&mut self, byte: u8) {
        self.ring[self.pos] = byte;
        self.pos += 1;
        if self.pos == self.ring.len() {
            self.pos = 0;
        }
        if self.filled < self.ring.len() {
            self.filled += 1;
        }
    }
}

/// Decompression state of one channel: the history lives as long as the
/// channel.
pub struct Zgfx {
    history: History,
}

impl std::fmt::Debug for Zgfx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zgfx")
            .field("filled", &self.history.filled)
            .finish_non_exhaustive()
    }
}

impl Default for Zgfx {
    fn default() -> Self {
        Self::new()
    }
}

/// MSB-first bit reader over one compressed segment.
struct Bits<'a> {
    data: &'a [u8],
    /// Position, in bits.
    pos: usize,
    /// Number of usable bits.
    end: usize,
}

impl Bits<'_> {
    fn remaining(&self) -> usize {
        self.end - self.pos
    }

    fn bit(&self, at: usize) -> u32 {
        u32::from(self.data[at / 8] >> (7 - at % 8) & 1)
    }

    /// Reads `n` bits (at most 32).
    fn read(&mut self, n: usize) -> Result<u32, ZgfxError> {
        if n > self.remaining() {
            return Err(ZgfxError::Stream("flux tronqué"));
        }
        let mut v = 0u32;
        for i in 0..n {
            v = v << 1 | self.bit(self.pos + i);
        }
        self.pos += n;
        Ok(v)
    }

    /// The next `n` bits without consuming them, padded with zeros past
    /// the end.
    fn peek(&self, n: usize) -> u32 {
        let mut v = 0u32;
        for i in 0..n {
            let at = self.pos + i;
            v = v << 1 | if at < self.end { self.bit(at) } else { 0 };
        }
        v
    }
}

/// What a token means.
#[derive(Clone, Copy)]
enum Token {
    Literal(u8),
    /// A match: bits of the distance value and its base.
    Match(u8, u32),
}

/// The token table of [MS-RDPEGFX] 3.1.9.1.2: prefix bits, prefix length,
/// meaning. The null literal (prefix `0`, then 8 bits) is handled apart.
#[expect(
    clippy::unreadable_literal,
    reason = "prefixes as the specification writes them"
)]
const TOKENS: [(u16, u8, Token); 39] = [
    (0b11000, 5, Token::Literal(0x00)),
    (0b11001, 5, Token::Literal(0x01)),
    (0b110100, 6, Token::Literal(0x02)),
    (0b110101, 6, Token::Literal(0x03)),
    (0b110110, 6, Token::Literal(0xff)),
    (0b1101110, 7, Token::Literal(0x04)),
    (0b1101111, 7, Token::Literal(0x05)),
    (0b1110000, 7, Token::Literal(0x06)),
    (0b1110001, 7, Token::Literal(0x07)),
    (0b1110010, 7, Token::Literal(0x08)),
    (0b1110011, 7, Token::Literal(0x09)),
    (0b1110100, 7, Token::Literal(0x0a)),
    (0b1110101, 7, Token::Literal(0x0b)),
    (0b1110110, 7, Token::Literal(0x3a)),
    (0b1110111, 7, Token::Literal(0x3b)),
    (0b1111000, 7, Token::Literal(0x3c)),
    (0b1111001, 7, Token::Literal(0x3d)),
    (0b1111010, 7, Token::Literal(0x3e)),
    (0b1111011, 7, Token::Literal(0x3f)),
    (0b1111100, 7, Token::Literal(0x40)),
    (0b1111101, 7, Token::Literal(0x80)),
    (0b11111100, 8, Token::Literal(0x0c)),
    (0b11111101, 8, Token::Literal(0x38)),
    (0b11111110, 8, Token::Literal(0x39)),
    (0b11111111, 8, Token::Literal(0x66)),
    (0b10001, 5, Token::Match(5, 0)),
    (0b10010, 5, Token::Match(7, 32)),
    (0b10011, 5, Token::Match(9, 160)),
    (0b10100, 5, Token::Match(10, 672)),
    (0b10101, 5, Token::Match(12, 1_696)),
    (0b101100, 6, Token::Match(14, 5_792)),
    (0b101101, 6, Token::Match(15, 22_176)),
    (0b1011100, 7, Token::Match(18, 54_944)),
    (0b1011101, 7, Token::Match(20, 317_088)),
    (0b10111100, 8, Token::Match(20, 1_365_664)),
    (0b10111101, 8, Token::Match(21, 2_414_240)),
    (0b101111100, 9, Token::Match(22, 4_511_392)),
    (0b101111101, 9, Token::Match(23, 8_705_696)),
    (0b101111110, 9, Token::Match(24, 17_094_304)),
];

impl Zgfx {
    /// A decompressor with an empty history.
    pub fn new() -> Self {
        Self {
            history: History {
                ring: vec![0; HISTORY_SIZE],
                pos: 0,
                filled: 0,
            },
        }
    }

    /// Decompresses one `RDP_SEGMENTED_DATA` message into `out` (cleared
    /// first), at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// [`ZgfxError`]; the history is then out of step with the sender's, and
    /// the channel must be closed.
    pub fn decompress(
        &mut self,
        input: &[u8],
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ZgfxError> {
        out.clear();
        let (&descriptor, rest) = input
            .split_first()
            .ok_or(ZgfxError::Malformed("message vide"))?;
        match descriptor {
            SINGLE => self.segment(rest, limit, out),
            MULTIPART => {
                let head = rest
                    .get(..6)
                    .ok_or(ZgfxError::Malformed("en-tête multipartie tronqué"))?;
                let count = u16::from_le_bytes([head[0], head[1]]);
                let total =
                    usize::try_from(u32::from_le_bytes([head[2], head[3], head[4], head[5]]))
                        .map_err(|_| ZgfxError::TooLarge(limit))?;
                if total > limit {
                    return Err(ZgfxError::TooLarge(limit));
                }
                if count == 0 {
                    return Err(ZgfxError::Malformed("aucun segment"));
                }
                let mut rest = &rest[6..];
                for _ in 0..count {
                    let size = rest
                        .get(..4)
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .ok_or(ZgfxError::Malformed("taille de segment tronquée"))?;
                    let size = usize::try_from(size)
                        .map_err(|_| ZgfxError::Malformed("taille de segment"))?;
                    let segment = rest
                        .get(4..4 + size)
                        .ok_or(ZgfxError::Malformed("segment tronqué"))?;
                    self.segment(segment, total, out)?;
                    rest = &rest[4 + size..];
                }
                if !rest.is_empty() {
                    return Err(ZgfxError::Malformed("octets après le dernier segment"));
                }
                if out.len() != total {
                    return Err(ZgfxError::Malformed(
                        "taille décompressée différente de la taille annoncée",
                    ));
                }
                Ok(())
            }
            _ => Err(ZgfxError::Malformed("descripteur inconnu")),
        }
    }

    /// One `RDP8_BULK_ENCODED_DATA`: its header, then raw or compressed
    /// data, appended to `out` within `limit`.
    fn segment(&mut self, bulk: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), ZgfxError> {
        let (&header, data) = bulk
            .split_first()
            .ok_or(ZgfxError::Malformed("segment sans en-tête"))?;
        if header & 0x0f != RDP8 || header & !(0x0f | COMPRESSED) != 0 {
            return Err(ZgfxError::Malformed("en-tête de segment inconnu"));
        }
        if header & COMPRESSED == 0 {
            if out.len() + data.len() > limit {
                return Err(ZgfxError::TooLarge(limit));
            }
            for &b in data {
                self.history.push(b);
            }
            out.extend_from_slice(data);
            return Ok(());
        }
        let Some((&last, _)) = data.split_last() else {
            return Ok(());
        };
        // The low three bits of the last byte count the unused bits of the
        // byte before it.
        let unused = usize::from(last & 0x07);
        let end = (data.len() - 1)
            .checked_mul(8)
            .and_then(|n| n.checked_sub(unused))
            .ok_or(ZgfxError::Stream("nombre de bits inutilisés"))?;
        let mut bits = Bits { data, pos: 0, end };
        while bits.remaining() > 0 {
            if bits.peek(1) == 0 {
                bits.read(1)?;
                let b = u8::try_from(bits.read(8)?).unwrap_or(0);
                self.emit(b, limit, out)?;
                continue;
            }
            let peek = bits.peek(9);
            let (len, token) = TOKENS
                .iter()
                .find(|(prefix, len, _)| peek >> (9 - u32::from(*len)) == u32::from(*prefix))
                .map(|(_, len, token)| (usize::from(*len), *token))
                .ok_or(ZgfxError::Stream("jeton inconnu"))?;
            if len > bits.remaining() {
                return Err(ZgfxError::Stream("jeton tronqué"));
            }
            bits.pos += len;
            match token {
                Token::Literal(b) => self.emit(b, limit, out)?,
                Token::Match(value_bits, base) => {
                    let distance = base + bits.read(usize::from(value_bits))?;
                    if distance == 0 {
                        self.unencoded(&mut bits, limit, out)?;
                    } else {
                        self.copy(&mut bits, distance, limit, out)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn emit(&mut self, b: u8, limit: usize, out: &mut Vec<u8>) -> Result<(), ZgfxError> {
        if out.len() >= limit {
            return Err(ZgfxError::TooLarge(limit));
        }
        self.history.push(b);
        out.push(b);
        Ok(())
    }

    /// A run of raw bytes: 15 bits of length, then the bytes from the next
    /// byte boundary.
    fn unencoded(
        &mut self,
        bits: &mut Bits<'_>,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ZgfxError> {
        let length = bits.read(15)? as usize;
        if out.len() + length > limit {
            return Err(ZgfxError::TooLarge(limit));
        }
        let pad = (8 - bits.pos % 8) % 8;
        bits.read(pad)?;
        if length * 8 > bits.remaining() {
            return Err(ZgfxError::Stream("octets bruts tronqués"));
        }
        let start = bits.pos / 8;
        for &b in &bits.data[start..start + length] {
            self.history.push(b);
            out.push(b);
        }
        bits.pos += length * 8;
        Ok(())
    }

    /// A copy from the history: the length, then `length` bytes from
    /// `distance` bytes back (the source may overlap what is copied).
    fn copy(
        &mut self,
        bits: &mut Bits<'_>,
        distance: u32,
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ZgfxError> {
        let mut ones = 0u32;
        while bits.read(1)? == 1 {
            ones += 1;
            if ones > MAX_LENGTH_PREFIX {
                return Err(ZgfxError::Stream("longueur de copie hors bornes"));
            }
        }
        let length = if ones == 0 {
            3
        } else {
            let n = ones + 1;
            (1usize << n) + bits.read(n as usize)? as usize
        };
        if out.len() + length > limit {
            return Err(ZgfxError::TooLarge(limit));
        }
        let distance = distance as usize;
        if distance > self.history.filled {
            return Err(ZgfxError::Stream("distance au-delà de l'historique"));
        }
        let size = self.history.ring.len();
        let mut from = (self.history.pos + size - distance) % size;
        for _ in 0..length {
            let b = self.history.ring[from];
            from += 1;
            if from == size {
                from = 0;
            }
            self.history.push(b);
            out.push(b);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_graphics::zgfx::{Compressor, wrap_compressed};
    use proptest::prelude::*;

    const LIMIT: usize = 4 * 1024 * 1024;

    #[test]
    fn uncompressed_single_and_multipart() {
        let mut z = Zgfx::new();
        let mut out = Vec::new();
        z.decompress(&[SINGLE, RDP8, 1, 2, 3], LIMIT, &mut out)
            .unwrap();
        assert_eq!(out, [1, 2, 3]);
        let mut multi = vec![MULTIPART, 2, 0, 5, 0, 0, 0];
        for seg in [&[RDP8, 9, 8][..], &[RDP8, 7, 6, 5]] {
            multi.extend_from_slice(&u32::try_from(seg.len()).unwrap().to_le_bytes());
            multi.extend_from_slice(seg);
        }
        z.decompress(&multi, LIMIT, &mut out).unwrap();
        assert_eq!(out, [9, 8, 7, 6, 5]);
        // The declared total is checked against the limit before anything.
        assert_eq!(
            z.decompress(&multi, 4, &mut out),
            Err(ZgfxError::TooLarge(4))
        );
        for bad in [
            &[][..],
            &[0xE2, RDP8],
            &[SINGLE],
            &[SINGLE, 0x03, 1],
            &[MULTIPART, 1, 0, 1, 0, 0, 0, 9, 0, 0, 0, RDP8],
            &[MULTIPART, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(z.decompress(bad, LIMIT, &mut out).is_err(), "{bad:?}");
        }
    }

    /// Our decompressor reads what the compressor of `ironrdp-graphics`
    /// writes, history carried from one message to the next.
    #[test]
    fn reads_the_reference_compressor() {
        let mut c = Compressor::new();
        let mut z = Zgfx::new();
        let mut out = Vec::new();
        let messages: Vec<Vec<u8>> = vec![
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec(),
            (0..4000u32).map(|i| (i * 7 % 251) as u8).collect(),
            b"the quick brown fox jumps over the lazy dog; the quick brown fox".to_vec(),
            vec![0xff; 100_000],
        ];
        for m in &messages {
            let compressed = c.compress(m).unwrap();
            z.decompress(&wrap_compressed(&compressed), LIMIT, &mut out)
                .unwrap();
            assert_eq!(&out, m);
        }
    }

    #[test]
    fn a_long_match_is_refused_before_the_copy() {
        let mut c = Compressor::new();
        let mut z = Zgfx::new();
        let mut out = Vec::new();
        let compressed = wrap_compressed(&c.compress(&vec![0u8; 1 << 20]).unwrap());
        assert!(compressed.len() < 1 << 16);
        assert_eq!(
            z.decompress(&compressed, 1 << 16, &mut out),
            Err(ZgfxError::TooLarge(1 << 16))
        );
        assert!(out.len() <= 1 << 16);
    }

    #[test]
    fn distance_beyond_the_history_is_refused() {
        // Match token 10001, distance 1 (5 bits), length prefix 0 (3 bytes),
        // with nothing in the history.
        let mut z = Zgfx::new();
        let mut out = Vec::new();
        // 10001 00001 0 -> 11 bits, padded: 1000_1000 | 010x_xxxx, 5 unused.
        let input = [SINGLE, RDP8 | COMPRESSED, 0b1000_1000, 0b0100_0000, 5];
        assert_eq!(
            z.decompress(&input, LIMIT, &mut out),
            Err(ZgfxError::Stream("distance au-delà de l'historique"))
        );
    }

    proptest! {
        #[test]
        fn prop_round_trip(data in proptest::collection::vec(any::<u8>(), 0..3000)) {
            let mut c = Compressor::new();
            let mut z = Zgfx::new();
            let mut out = Vec::new();
            let compressed = c.compress(&data).unwrap();
            z.decompress(&wrap_compressed(&compressed), LIMIT, &mut out).unwrap();
            prop_assert_eq!(out, data);
        }

        #[test]
        fn prop_never_panics_and_respects_the_limit(
            data in proptest::collection::vec(any::<u8>(), 0..600),
            limit in 0usize..5000,
        ) {
            let mut z = Zgfx::new();
            let mut out = Vec::new();
            let _ = z.decompress(&data, limit, &mut out);
            prop_assert!(out.len() <= limit);
        }
    }
}
