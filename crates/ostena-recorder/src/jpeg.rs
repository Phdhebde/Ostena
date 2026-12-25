//! The size of a JPEG, from its header: the images of an isolated browser
//! (ADR-0013) are checked before a workstation decodes them, never decoded
//! here.

/// Size in the frame header of a JPEG (ITU-T T.81, annex B), baseline or
/// progressive with 8 bits per sample.
pub fn size(bytes: &[u8]) -> Option<(u16, u16)> {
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
    fn the_size_is_read_from_the_frame_header() {
        assert_eq!(size(&jpeg(800, 600)), Some((800, 600)));
        for cut in 0..jpeg(1, 1).len() - 4 {
            assert_eq!(size(&jpeg(1, 1)[..cut]), None, "{cut}");
        }
        assert_eq!(size(&jpeg(0, 600)), None);
        assert_eq!(size(&jpeg(800, 0)), None);
        assert_eq!(size(b"\x89PNG\r\n\x1a\n"), None);
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = size(&bytes);
        }
    }
}
