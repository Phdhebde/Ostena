//! Big-endian reading of RFB messages from a buffer that may hold only
//! part of a message, and the fixed pixel format the client asks for.

use crate::RfbError;

/// Why a read stopped: not enough bytes yet, or a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Short {
    /// At least this many more bytes are needed.
    More(usize),
    /// The input is refused.
    Error(RfbError),
}

impl From<RfbError> for Short {
    fn from(e: RfbError) -> Self {
        Self::Error(e)
    }
}

/// A cursor over a buffer.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    /// Bytes consumed so far.
    pub(crate) fn position(&self) -> usize {
        self.at
    }

    /// Bytes left.
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Short> {
        if self.remaining() < n {
            return Err(Short::More(n - self.remaining()));
        }
        let out = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<(), Short> {
        self.bytes(n).map(|_| ())
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Short> {
        Ok(self.bytes(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Short> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Short> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn i32(&mut self) -> Result<i32, Short> {
        let b = self.bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// A pixel format (RFC 6143, § 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    /// Bits per pixel: 8, 16 or 32.
    pub bits_per_pixel: u8,
    /// Useful bits.
    pub depth: u8,
    /// Multi-byte pixels in big-endian order.
    pub big_endian: bool,
    /// True colour (else a colour map).
    pub true_colour: bool,
    /// Maximum of red.
    pub red_max: u16,
    /// Maximum of green.
    pub green_max: u16,
    /// Maximum of blue.
    pub blue_max: u16,
    /// Shift of red.
    pub red_shift: u8,
    /// Shift of green.
    pub green_shift: u8,
    /// Shift of blue.
    pub blue_shift: u8,
}

/// Length of a pixel format on the wire.
pub(crate) const PIXEL_FORMAT_LEN: usize = 16;

impl PixelFormat {
    /// The only format the client works in: 32 bits per pixel, depth 24,
    /// little-endian, true colour, 8 bits per component, `0x00RRGGBB`.
    /// Every decoder relies on it: pixels are 4 bytes on the wire, and the
    /// compressed pixels of ZRLE and Tight 3 bytes.
    pub const CLIENT: Self = Self {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    /// Reads a pixel format (any values: the server's own format is only
    /// informative, the client imposes [`Self::CLIENT`]).
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Short> {
        let b = r.bytes(PIXEL_FORMAT_LEN)?;
        Ok(Self {
            bits_per_pixel: b[0],
            depth: b[1],
            big_endian: b[2] != 0,
            true_colour: b[3] != 0,
            red_max: u16::from_be_bytes([b[4], b[5]]),
            green_max: u16::from_be_bytes([b[6], b[7]]),
            blue_max: u16::from_be_bytes([b[8], b[9]]),
            red_shift: b[10],
            green_shift: b[11],
            blue_shift: b[12],
        })
    }

    /// The wire form.
    pub fn encode(&self) -> [u8; PIXEL_FORMAT_LEN] {
        let [rm0, rm1] = self.red_max.to_be_bytes();
        let [gm0, gm1] = self.green_max.to_be_bytes();
        let [bm0, bm1] = self.blue_max.to_be_bytes();
        [
            self.bits_per_pixel,
            self.depth,
            u8::from(self.big_endian),
            u8::from(self.true_colour),
            rm0,
            rm1,
            gm0,
            gm1,
            bm0,
            bm1,
            self.red_shift,
            self.green_shift,
            self.blue_shift,
            0,
            0,
            0,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_asks_for_what_is_missing() {
        let mut r = Reader::new(&[0, 1, 2]);
        assert_eq!(r.u16(), Ok(1));
        assert_eq!(r.u32(), Err(Short::More(3)));
        assert_eq!(r.u8(), Ok(2));
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.position(), 3);
    }

    #[test]
    fn pixel_format_round_trip() {
        let wire = PixelFormat::CLIENT.encode();
        assert_eq!(
            PixelFormat::read(&mut Reader::new(&wire)),
            Ok(PixelFormat::CLIENT)
        );
        assert_eq!(&wire[..4], &[32, 24, 0, 1]);
    }
}
