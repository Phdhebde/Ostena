//! A minimal CBOR decoder (RFC 8949) for the WebAuthn structures: the
//! attestation object, the COSE keys (RFC 9053) and the extension outputs
//! of the authenticator data.
//!
//! Strict and bounded: definite lengths only, no tag, no floating-point
//! number, no simple value but `false`, `true` and `null`; a map key
//! present twice is refused (two readers keeping different duplicates
//! would see two different keys); at most [`MAX_DEPTH`] levels and
//! [`MAX_ITEMS`] items in all. Lengths are checked against the input before
//! anything is allocated.

/// Deepest nesting of arrays and maps.
pub const MAX_DEPTH: usize = 8;
/// Most data items in one input.
pub const MAX_ITEMS: usize = 512;

/// Why a CBOR input is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CborError {
    /// The input ends inside an item.
    #[error("CBOR tronqué")]
    Truncated,
    /// An encoding this decoder does not accept (indefinite length, tag,
    /// float, other simple value, reserved value).
    #[error("CBOR : codage non admis")]
    Unsupported,
    /// A text string that is not UTF-8.
    #[error("CBOR : texte non UTF-8")]
    Utf8,
    /// A map key present twice.
    #[error("CBOR : clé en double")]
    DuplicateKey,
    /// Too deep or too many items.
    #[error("CBOR : trop d'éléments ou trop imbriqué")]
    TooLarge,
    /// Bytes after the item.
    #[error("CBOR : octets en trop")]
    Trailing,
}

/// A CBOR data item, borrowing the strings of the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// An unsigned integer (major type 0).
    Unsigned(u64),
    /// A negative integer `-1 - n` (major type 1), holding `n`.
    Negative(u64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An array.
    Array(Vec<Value<'a>>),
    /// A map, in the order of the input.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

impl<'a> Value<'a> {
    /// The integer, if it fits an `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(n) => i64::try_from(*n).ok(),
            Self::Negative(n) => i64::try_from(*n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    /// The byte string.
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The text string.
    pub fn as_text(&self) -> Option<&'a str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The entries of a map.
    pub fn as_map(&self) -> Option<&[(Value<'a>, Value<'a>)]> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The value of the map entry whose key is the integer `key`.
    pub fn get_int(&self, key: i64) -> Option<&Value<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_i64() == Some(key))
            .map(|(_, v)| v)
    }

    /// The value of the map entry whose key is the text `key`.
    pub fn get_text(&self, key: &str) -> Option<&Value<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }
}

/// Decodes `data` as exactly one data item.
///
/// # Errors
///
/// [`CborError`], [`CborError::Trailing`] for bytes after the item.
pub fn parse(data: &[u8]) -> Result<Value<'_>, CborError> {
    let (value, used) = parse_prefix(data)?;
    if used == data.len() {
        Ok(value)
    } else {
        Err(CborError::Trailing)
    }
}

/// Decodes the data item at the start of `data`: the item and the number
/// of bytes it takes (the COSE key of the authenticator data is followed
/// by the extension outputs).
///
/// # Errors
///
/// [`CborError`].
pub fn parse_prefix(data: &[u8]) -> Result<(Value<'_>, usize), CborError> {
    let mut reader = Reader {
        data,
        at: 0,
        items: 0,
    };
    let value = reader.item(0)?;
    Ok((value, reader.at))
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.data.get(self.at).ok_or(CborError::Truncated)?;
        self.at += 1;
        Ok(b)
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], CborError> {
        let len = usize::try_from(len).map_err(|_| CborError::Truncated)?;
        let end = self.at.checked_add(len).ok_or(CborError::Truncated)?;
        let slice = self.data.get(self.at..end).ok_or(CborError::Truncated)?;
        self.at = end;
        Ok(slice)
    }

    /// The argument of an initial byte whose additional information is
    /// `info`.
    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let size = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            // 28 to 30 reserved, 31 indefinite length.
            _ => return Err(CborError::Unsupported),
        };
        let bytes = self.take(size)?;
        Ok(bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
    }

    /// A container of `count` entries, each of `per` items, must fit the
    /// rest of the input (one byte per item at least) and the item budget.
    fn reserve(&mut self, count: u64, per: u64) -> Result<usize, CborError> {
        let needed = count.checked_mul(per).ok_or(CborError::TooLarge)?;
        let left = (self.data.len() - self.at) as u64;
        if needed > left {
            return Err(CborError::Truncated);
        }
        let needed = usize::try_from(needed).map_err(|_| CborError::TooLarge)?;
        if self.items.saturating_add(needed) > MAX_ITEMS {
            return Err(CborError::TooLarge);
        }
        usize::try_from(count).map_err(|_| CborError::TooLarge)
    }

    fn item(&mut self, depth: usize) -> Result<Value<'a>, CborError> {
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(CborError::TooLarge);
        }
        let initial = self.byte()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        match major {
            0 => Ok(Value::Unsigned(self.argument(info)?)),
            1 => Ok(Value::Negative(self.argument(info)?)),
            2 => {
                let len = self.argument(info)?;
                Ok(Value::Bytes(self.take(len)?))
            }
            3 => {
                let len = self.argument(info)?;
                let bytes = self.take(len)?;
                std::str::from_utf8(bytes)
                    .map(Value::Text)
                    .map_err(|_| CborError::Utf8)
            }
            4 | 5 => {
                if depth >= MAX_DEPTH {
                    return Err(CborError::TooLarge);
                }
                let count = self.argument(info)?;
                if major == 4 {
                    let count = self.reserve(count, 1)?;
                    let mut out = Vec::with_capacity(count);
                    for _ in 0..count {
                        out.push(self.item(depth + 1)?);
                    }
                    Ok(Value::Array(out))
                } else {
                    let count = self.reserve(count, 2)?;
                    let mut out: Vec<(Value<'a>, Value<'a>)> = Vec::with_capacity(count);
                    for _ in 0..count {
                        let key = self.item(depth + 1)?;
                        if out.iter().any(|(k, _)| *k == key) {
                            return Err(CborError::DuplicateKey);
                        }
                        let value = self.item(depth + 1)?;
                        out.push((key, value));
                    }
                    Ok(Value::Map(out))
                }
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(CborError::Unsupported),
            },
            // Major type 6: tags.
            _ => Err(CborError::Unsupported),
        }
    }
}

/// CBOR encoding for the tests (and the software authenticator of the
/// tests of the core).
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::Value;

    #[expect(clippy::cast_possible_truncation, reason = "each arm bounds n")]
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let major = major << 5;
        match n {
            0..=23 => out.push(major | n as u8),
            24..=0xff => out.extend_from_slice(&[major | 0x18, n as u8]),
            0x100..=0xffff => {
                out.push(major | 0x19);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(major | 0x1a);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
            _ => {
                out.push(major | 0x1b);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    /// Encodes `value`, shortest heads, entries in the given order.
    pub fn encode(value: &Value<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(&mut out, value);
        out
    }

    fn encode_into(out: &mut Vec<u8>, value: &Value<'_>) {
        match value {
            Value::Unsigned(n) => head(out, 0, *n),
            Value::Negative(n) => head(out, 1, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Value::Array(items) => {
                head(out, 4, items.len() as u64);
                for item in items {
                    encode_into(out, item);
                }
            }
            Value::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    encode_into(out, k);
                    encode_into(out, v);
                }
            }
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Null => out.push(0xf6),
        }
    }

    /// An integer item.
    pub fn int(n: i64) -> Value<'static> {
        if n >= 0 {
            Value::Unsigned(n.unsigned_abs())
        } else {
            Value::Negative((-1 - n).unsigned_abs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{encode, int};
    use super::*;

    #[test]
    fn items_are_decoded() {
        // RFC 8949, appendix A.
        assert_eq!(parse(&[0x00]).unwrap(), Value::Unsigned(0));
        assert_eq!(parse(&[0x18, 0x64]).unwrap(), Value::Unsigned(100));
        assert_eq!(
            parse(&[0x1b, 0, 0, 0, 0xe8, 0xd4, 0xa5, 0x10, 0]).unwrap(),
            Value::Unsigned(1_000_000_000_000)
        );
        assert_eq!(parse(&[0x20]).unwrap().as_i64(), Some(-1));
        assert_eq!(parse(&[0x39, 0x01, 0x00]).unwrap().as_i64(), Some(-257));
        assert_eq!(parse(&[0x43, 1, 2, 3]).unwrap(), Value::Bytes(&[1, 2, 3]));
        assert_eq!(parse(&[0x62, b'f', b'm']).unwrap(), Value::Text("fm"));
        assert_eq!(
            parse(&[0x82, 0x01, 0xf6]).unwrap(),
            Value::Array(vec![Value::Unsigned(1), Value::Null])
        );
        let map = parse(&[0xa2, 0x01, 0x02, 0x61, b'a', 0xf5]).unwrap();
        assert_eq!(map.get_int(1), Some(&Value::Unsigned(2)));
        assert_eq!(map.get_text("a"), Some(&Value::Bool(true)));
        assert_eq!(map.get_int(2), None);
        assert_eq!(
            parse(&[0x3b, 0xff, 0, 0, 0, 0, 0, 0, 0]).unwrap().as_i64(),
            None
        );
    }

    #[test]
    fn strictness() {
        for (bytes, error) in [
            (&[0x5f, 0x41, 0x00, 0xff][..], CborError::Unsupported), // indefinite
            (&[0xc2, 0x40], CborError::Unsupported),                 // tag
            (&[0xf9, 0x3c, 0x00], CborError::Unsupported),           // half float
            (&[0xf7], CborError::Unsupported),                       // undefined
            (&[0x1c], CborError::Unsupported),                       // reserved
            (&[0xa2, 0x01, 0x00, 0x01, 0x01], CborError::DuplicateKey),
            (&[0x62, 0xff, 0xfe], CborError::Utf8),
            (&[0x43, 1, 2], CborError::Truncated),
            (
                &[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                CborError::TooLarge,
            ),
            (&[0x9a, 0xff, 0xff, 0xff, 0xff], CborError::Truncated),
            (&[0x00, 0x00], CborError::Trailing),
            (&[], CborError::Truncated),
        ] {
            assert_eq!(parse(bytes), Err(error), "{bytes:02x?}");
        }
        let deep = [vec![0x81; MAX_DEPTH + 1], vec![0x00]].concat();
        assert_eq!(parse(&deep), Err(CborError::TooLarge));
        let ok = [vec![0x81; MAX_DEPTH], vec![0x00]].concat();
        assert!(parse(&ok).is_ok());
        let mut many = vec![0x99, 0x02, 0x00];
        many.extend(std::iter::repeat_n(0x00, 512));
        assert_eq!(parse(&many), Err(CborError::TooLarge));
        assert_eq!(
            parse_prefix(&[0x01, 0xff]).unwrap(),
            (Value::Unsigned(1), 1)
        );
    }

    #[test]
    fn encoding_round_trips() {
        let value = Value::Map(vec![
            (int(1), int(2)),
            (int(-257), Value::Bytes(&[0; 300])),
            (
                Value::Text("t"),
                Value::Array(vec![int(70_000), int(-5_000_000_000)]),
            ),
        ]);
        assert_eq!(parse(&encode(&value)).unwrap(), value);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256)) {
            let _ = parse(&data);
        }
    }
}
