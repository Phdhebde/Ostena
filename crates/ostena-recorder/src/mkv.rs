//! The few pieces of Matroska (EBML, RFC 8794, and the Matroska element
//! table, RFC 9559) that the recording of an RDP session needs
//! (ADR-0023): writing elements, and reading them back strictly.
//!
//! **Canonical form**: every element size is written on the fewest bytes
//! its value takes, every unsigned integer on the fewest bytes (at least
//! one); the only unknown sizes are those of the segment and of the
//! clusters, written live. The reader refuses any other form, so that a
//! file has one encoding only.

use crate::error::RecorderError;

/// `EBML`.
pub const EBML: u32 = 0x1A45_DFA3;
/// `EBMLVersion`.
pub const EBML_VERSION: u32 = 0x4286;
/// `EBMLReadVersion`.
pub const EBML_READ_VERSION: u32 = 0x42F7;
/// `EBMLMaxIDLength`.
pub const EBML_MAX_ID_LENGTH: u32 = 0x42F2;
/// `EBMLMaxSizeLength`.
pub const EBML_MAX_SIZE_LENGTH: u32 = 0x42F3;
/// `DocType`.
pub const DOC_TYPE: u32 = 0x4282;
/// `DocTypeVersion`.
pub const DOC_TYPE_VERSION: u32 = 0x4287;
/// `DocTypeReadVersion`.
pub const DOC_TYPE_READ_VERSION: u32 = 0x4285;
/// `Segment`.
pub const SEGMENT: u32 = 0x1853_8067;
/// `Info`.
pub const INFO: u32 = 0x1549_A966;
/// `SegmentUUID`.
pub const SEGMENT_UUID: u32 = 0x73A4;
/// `TimestampScale`.
pub const TIMESTAMP_SCALE: u32 = 0x2A_D7B1;
/// `MuxingApp`.
pub const MUXING_APP: u32 = 0x4D80;
/// `WritingApp`.
pub const WRITING_APP: u32 = 0x5741;
/// `DateUTC`.
pub const DATE_UTC: u32 = 0x4461;
/// `Title`.
pub const TITLE: u32 = 0x7BA9;
/// `Tracks`.
pub const TRACKS: u32 = 0x1654_AE6B;
/// `TrackEntry`.
pub const TRACK_ENTRY: u32 = 0xAE;
/// `TrackNumber`.
pub const TRACK_NUMBER: u32 = 0xD7;
/// `TrackUID`.
pub const TRACK_UID: u32 = 0x73C5;
/// `TrackType`.
pub const TRACK_TYPE: u32 = 0x83;
/// `FlagLacing`.
pub const FLAG_LACING: u32 = 0x9C;
/// `CodecID`.
pub const CODEC_ID: u32 = 0x86;
/// `Name`.
pub const NAME: u32 = 0x536E;
/// `Video`.
pub const VIDEO: u32 = 0xE0;
/// `PixelWidth`.
pub const PIXEL_WIDTH: u32 = 0xB0;
/// `PixelHeight`.
pub const PIXEL_HEIGHT: u32 = 0xBA;
/// `Cluster`.
pub const CLUSTER: u32 = 0x1F43_B675;
/// `Timestamp` (of a cluster).
pub const TIMESTAMP: u32 = 0xE7;
/// `SimpleBlock`.
pub const SIMPLE_BLOCK: u32 = 0xA3;

/// The unknown size, on 8 bytes: an element written live.
pub const UNKNOWN_SIZE: [u8; 8] = [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// Largest size a vint of 8 bytes carries (all ones is the unknown size).
const MAX_SIZE: u64 = (1 << 56) - 2;

/// Writes an element identifier (its bytes carry their own length marker).
pub fn put_id(out: &mut Vec<u8>, id: u32) {
    let bytes = id.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(3);
    out.extend_from_slice(&bytes[skip..]);
}

/// Writes an element size on the fewest bytes.
pub fn put_size(out: &mut Vec<u8>, size: u64) {
    let size = size.min(MAX_SIZE);
    let mut len = 1;
    // All ones on `len` bytes is reserved (unknown size).
    while len < 8 && size >= (1u64 << (7 * len)) - 1 {
        len += 1;
    }
    let marked = size | (1u64 << (7 * len));
    out.extend_from_slice(&marked.to_be_bytes()[8 - len..]);
}

/// The bytes of an unsigned integer: the fewest, at least one.
fn uint_bytes(v: u64) -> ([u8; 8], usize) {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    (bytes, skip)
}

/// Writes an unsigned integer element.
pub fn put_uint(out: &mut Vec<u8>, id: u32, v: u64) {
    let (bytes, skip) = uint_bytes(v);
    put_bytes(out, id, &bytes[skip..]);
}

/// Writes a binary or string element.
pub fn put_bytes(out: &mut Vec<u8>, id: u32, body: &[u8]) {
    put_id(out, id);
    put_size(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// An element header read from a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElementHeader {
    /// Identifier, with its length marker.
    pub id: u32,
    /// Size of the body; `None`: unknown.
    pub size: Option<u64>,
    /// Bytes of the identifier and the size.
    pub len: usize,
}

/// Reads the header of the element at the start of `buf`; `Ok(None)` when
/// more bytes are needed.
///
/// # Errors
///
/// [`RecorderError::Malformed`] for an invalid identifier, a size not on
/// its fewest bytes, or an unknown size where `unknown_allowed` is false.
pub fn read_header(
    buf: &[u8],
    unknown_allowed: bool,
) -> Result<Option<ElementHeader>, RecorderError> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let id_len = first.leading_zeros() as usize + 1;
    if id_len > 4 {
        return Err(RecorderError::Malformed("identifiant d'élément invalide"));
    }
    let Some(id_bytes) = buf.get(..id_len) else {
        return Ok(None);
    };
    let id = id_bytes
        .iter()
        .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    let Some(&size_first) = buf.get(id_len) else {
        return Ok(None);
    };
    let size_len = size_first.leading_zeros() as usize + 1;
    if size_len > 8 {
        return Err(RecorderError::Malformed("taille d'élément invalide"));
    }
    let Some(size_bytes) = buf.get(id_len..id_len + size_len) else {
        return Ok(None);
    };
    let len = id_len + size_len;
    if size_bytes == UNKNOWN_SIZE {
        if !unknown_allowed {
            return Err(RecorderError::Malformed("taille inconnue hors du direct"));
        }
        return Ok(Some(ElementHeader {
            id,
            size: None,
            len,
        }));
    }
    let marker = 1u64 << (7 * size_len);
    let raw = size_bytes
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let size = raw & (marker - 1);
    let mut canonical = Vec::with_capacity(8);
    put_size(&mut canonical, size);
    if canonical != size_bytes {
        return Err(RecorderError::Malformed("taille d'élément non canonique"));
    }
    Ok(Some(ElementHeader {
        id,
        size: Some(size),
        len,
    }))
}

/// Reads the body of an unsigned integer element, which must be canonical.
///
/// # Errors
///
/// [`RecorderError::Malformed`] if empty, longer than 8 bytes or with a
/// leading zero.
pub fn read_uint(body: &[u8]) -> Result<u64, RecorderError> {
    if body.is_empty() || body.len() > 8 || (body.len() > 1 && body[0] == 0) {
        return Err(RecorderError::Malformed("entier non canonique"));
    }
    Ok(body.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

/// The children of a master element body, in order: `(id, body)`.
///
/// # Errors
///
/// [`RecorderError::Malformed`] if a child overruns the body.
pub fn children(mut body: &[u8]) -> Result<Vec<(u32, &[u8])>, RecorderError> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let header =
            read_header(body, false)?.ok_or(RecorderError::Malformed("élément tronqué"))?;
        let size = usize::try_from(header.size.unwrap_or(u64::MAX))
            .map_err(|_| RecorderError::Malformed("élément trop long"))?;
        let end = header
            .len
            .checked_add(size)
            .filter(|&e| e <= body.len())
            .ok_or(RecorderError::Malformed("élément tronqué"))?;
        out.push((header.id, &body[header.len..end]));
        body = &body[end..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sizes_take_the_fewest_bytes() {
        let size = |v| {
            let mut out = Vec::new();
            put_size(&mut out, v);
            out
        };
        assert_eq!(size(0), [0x80]);
        assert_eq!(size(126), [0xFE]);
        // 127 on one byte would be the unknown size.
        assert_eq!(size(127), [0x40, 0x7F]);
        assert_eq!(size(16_382), [0x7F, 0xFE]);
        assert_eq!(size(16_383), [0x20, 0x3F, 0xFF]);
        let mut id = Vec::new();
        put_id(&mut id, CLUSTER);
        put_id(&mut id, SIMPLE_BLOCK);
        assert_eq!(id, [0x1F, 0x43, 0xB6, 0x75, 0xA3]);
    }

    #[test]
    fn non_canonical_forms_are_refused() {
        // Size 1 written on two bytes.
        assert!(read_header(&[0xA3, 0x40, 0x01], false).is_err());
        assert!(
            read_header(
                &[0xA3, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
                false
            )
            .is_err()
        );
        assert!(
            read_header(
                &[0xA3, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
                true
            )
            .unwrap()
            .unwrap()
            .size
            .is_none()
        );
        assert!(read_header(&[0x00], false).is_err());
        assert!(read_header(&[0xA3, 0x00], false).is_err());
        assert_eq!(read_header(&[0x1F, 0x43], false), Ok(None));
        assert!(read_uint(&[0, 1]).is_err());
        assert!(read_uint(&[]).is_err());
        assert_eq!(read_uint(&[0]), Ok(0));
    }

    proptest! {
        #[test]
        fn prop_sizes_round_trip(size in 0u64..MAX_SIZE) {
            let mut out = Vec::new();
            put_size(&mut out, 0xA3);
            out.clear();
            put_id(&mut out, SIMPLE_BLOCK);
            put_size(&mut out, size);
            let header = read_header(&out, false).unwrap().unwrap();
            prop_assert_eq!(header.size, Some(size));
            prop_assert_eq!(header.len, out.len());
        }

        #[test]
        fn prop_uints_round_trip(v in any::<u64>()) {
            let mut out = Vec::new();
            put_uint(&mut out, TIMESTAMP, v);
            let header = read_header(&out, false).unwrap().unwrap();
            prop_assert_eq!(read_uint(&out[header.len..]), Ok(v));
        }

        #[test]
        fn prop_headers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..16)) {
            let _ = read_header(&bytes, true);
        }
    }
}
