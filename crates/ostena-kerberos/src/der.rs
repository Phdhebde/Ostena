//! A strict DER subset: one-byte tags (tag numbers below 31), definite
//! lengths in minimal form on at most four bytes, no indefinite form.
//! Readers never recurse on their own: the shape of each message is fixed
//! by its decoder, so the depth is bounded by the code.

use crate::KerberosError;

type Result<T> = std::result::Result<T, KerberosError>;

/// `SEQUENCE`.
pub(crate) const SEQUENCE: u8 = 0x30;
/// `INTEGER`.
pub(crate) const INTEGER: u8 = 0x02;
/// `BIT STRING`.
pub(crate) const BIT_STRING: u8 = 0x03;
/// `OCTET STRING`.
pub(crate) const OCTET_STRING: u8 = 0x04;
/// `OBJECT IDENTIFIER`.
pub(crate) const OID: u8 = 0x06;
/// `ENUMERATED`.
pub(crate) const ENUMERATED: u8 = 0x0A;
/// `GeneralizedTime`.
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
/// `GeneralString` (`KerberosString`).
pub(crate) const GENERAL_STRING: u8 = 0x1B;

/// Context-specific constructed tag `[n]`.
pub(crate) const fn ctx(n: u8) -> u8 {
    0xA0 | n
}

/// Application constructed tag `[APPLICATION n]`.
pub(crate) const fn app(n: u8) -> u8 {
    0x60 | n
}

/// A cursor over DER values.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Der<'a> {
    data: &'a [u8],
}

impl<'a> Der<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// What is left to read.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data
    }

    /// The next value: its tag and its content.
    pub(crate) fn tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let malformed = || KerberosError::Malformed("encodage DER invalide");
        let (&tag, rest) = self.data.split_first().ok_or_else(malformed)?;
        if tag & 0x1F == 0x1F {
            return Err(malformed());
        }
        let (&first, mut rest) = rest.split_first().ok_or_else(malformed)?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
                return Err(malformed());
            }
            let mut len = 0usize;
            for b in &rest[..n] {
                len = (len << 8) | usize::from(*b);
            }
            rest = &rest[n..];
            // Minimal form: a long form only for 128 and more.
            if len < 0x80 {
                return Err(malformed());
            }
            len
        };
        if rest.len() < len {
            return Err(malformed());
        }
        let (content, rest) = rest.split_at(len);
        self.data = rest;
        Ok((tag, content))
    }

    /// The next value, which must carry `tag`.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        match self.tlv()? {
            (t, content) if t == tag => Ok(content),
            _ => Err(KerberosError::Malformed("étiquette inattendue")),
        }
    }

    /// Nothing may follow.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(KerberosError::Malformed("octets en trop"))
        }
    }
}

/// The only value of `data`, which must carry `tag`.
pub(crate) fn single(data: &[u8], tag: u8) -> Result<&[u8]> {
    let mut d = Der::new(data);
    let content = d.expect(tag)?;
    d.finish()?;
    Ok(content)
}

/// The fields `[0]` to `[N-1]` of a `SEQUENCE` content, each an explicit
/// context tag, in increasing order; any other tag is refused.
pub(crate) fn fields<const N: usize>(content: &[u8]) -> Result<[Option<&[u8]>; N]> {
    let mut d = Der::new(content);
    let mut out = [None; N];
    let mut next = 0usize;
    while !d.is_empty() {
        let (tag, value) = d.tlv()?;
        let n = usize::from(tag & 0x1F);
        if tag & 0xE0 != 0xA0 || n < next || n >= N {
            return Err(KerberosError::Malformed("champ inattendu"));
        }
        out[n] = Some(value);
        next = n + 1;
    }
    Ok(out)
}

/// A mandatory field.
pub(crate) fn required<'a>(field: Option<&'a [u8]>, what: &'static str) -> Result<&'a [u8]> {
    field.ok_or(KerberosError::Malformed(what))
}

/// An `INTEGER` of at most eight bytes, in minimal form.
pub(crate) fn integer(data: &[u8]) -> Result<i64> {
    let content = single(data, INTEGER)?;
    let malformed = || KerberosError::Malformed("entier invalide");
    if content.is_empty() || content.len() > 8 {
        return Err(malformed());
    }
    if content.len() > 1
        && ((content[0] == 0 && content[1] & 0x80 == 0)
            || (content[0] == 0xFF && content[1] & 0x80 != 0))
    {
        return Err(malformed());
    }
    let mut value: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for b in content {
        value = (value << 8) | i64::from(*b);
    }
    Ok(value)
}

/// An `Int32`.
pub(crate) fn int32(data: &[u8]) -> Result<i32> {
    i32::try_from(integer(data)?).map_err(|_| KerberosError::Malformed("entier hors bornes"))
}

/// A `UInt32`.
pub(crate) fn uint32(data: &[u8]) -> Result<u32> {
    u32::try_from(integer(data)?).map_err(|_| KerberosError::Malformed("entier hors bornes"))
}

/// An `OCTET STRING`.
pub(crate) fn octets(data: &[u8]) -> Result<&[u8]> {
    single(data, OCTET_STRING)
}

/// A `KerberosString`: printable ASCII, 1 to 255 bytes.
pub(crate) fn kerberos_string(data: &[u8]) -> Result<String> {
    let content = single(data, GENERAL_STRING)?;
    if content.is_empty()
        || content.len() > 255
        || !content.iter().all(|b| (0x20..0x7F).contains(b))
    {
        return Err(KerberosError::Malformed("nom Kerberos invalide"));
    }
    Ok(content.iter().map(|b| char::from(*b)).collect())
}

/// A 32-bit `BIT STRING` (Kerberos flags and options), bit 0 first.
pub(crate) fn flags(data: &[u8]) -> Result<u32> {
    let content = single(data, BIT_STRING)?;
    let malformed = || KerberosError::Malformed("drapeaux invalides");
    let (&unused, bits) = content.split_first().ok_or_else(malformed)?;
    if unused > 7 || bits.is_empty() && unused != 0 || bits.len() > 8 {
        return Err(malformed());
    }
    let mut out = [0u8; 4];
    for (i, b) in bits.iter().take(4).enumerate() {
        out[i] = *b;
    }
    Ok(u32::from_be_bytes(out))
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A `KerberosTime`: `YYYYMMDDHHMMSSZ`, as seconds since the epoch.
pub(crate) fn time(data: &[u8]) -> Result<u64> {
    let content = single(data, GENERALIZED_TIME)?;
    let malformed = || KerberosError::Malformed("date invalide");
    if content.len() != 15 || content[14] != b'Z' || !content[..14].iter().all(u8::is_ascii_digit) {
        return Err(malformed());
    }
    let n = |from: usize, to: usize| {
        content[from..to]
            .iter()
            .fold(0i64, |acc, c| acc * 10 + i64::from(c - b'0'))
    };
    let (year, month, day) = (n(0, 4), n(4, 6), n(6, 8));
    let (hour, minute, second) = (n(8, 10), n(10, 12), n(12, 14));
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(malformed());
    }
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(secs).map_err(|_| malformed())
}

// ------------------------------------------------------------------ writer

/// A value: tag, minimal length, content.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(4 - skip).unwrap_or(4));
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// The concatenation of `parts` under `tag`.
pub(crate) fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}

/// An `INTEGER`.
pub(crate) fn write_integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (a, b) = (bytes[start], bytes[start + 1]);
        if (a == 0 && b & 0x80 == 0) || (a == 0xFF && b & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    tlv(INTEGER, &bytes[start..])
}

/// A `KerberosTime`.
pub(crate) fn write_time(secs: u64) -> Vec<u8> {
    let secs = i64::try_from(secs).unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days (inverse of `days_from_civil`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let text = format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    tlv(GENERALIZED_TIME, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn lengths_must_be_minimal_and_definite() {
        assert!(Der::new(&[0x04, 0x80]).tlv().is_err());
        assert!(Der::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).tlv().is_err());
        assert!(Der::new(&[0x04, 0x82, 0x00, 0x80]).tlv().is_err());
        assert!(Der::new(&[0x04, 0x85, 1, 0, 0, 0, 0]).tlv().is_err());
        assert!(Der::new(&[0x1F, 0x01, 0x00]).tlv().is_err());
        assert!(Der::new(&[0x04, 0x02, 0x00]).tlv().is_err());
        let long = tlv(OCTET_STRING, &[7u8; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(octets(&long).unwrap(), &[7u8; 300]);
    }

    #[test]
    fn integers_are_minimal() {
        assert!(integer(&[0x02, 0x02, 0x00, 0x01]).is_err());
        assert!(integer(&[0x02, 0x02, 0xFF, 0x80]).is_err());
        assert!(integer(&[0x02, 0x00]).is_err());
        assert_eq!(integer(&[0x02, 0x02, 0x00, 0x80]).unwrap(), 128);
        assert_eq!(integer(&[0x02, 0x01, 0xEC]).unwrap(), -20);
    }

    #[test]
    fn times_are_strict() {
        assert_eq!(time(&write_time(0)).unwrap(), 0);
        assert_eq!(
            time(&tlv(GENERALIZED_TIME, b"20261130120000Z")).unwrap(),
            1_796_040_000
        );
        for bad in [
            &b"20261130120000"[..],
            b"20261130120000.5Z",
            b"20261330120000Z",
            b"2026113012000aZ",
        ] {
            assert!(time(&tlv(GENERALIZED_TIME, bad)).is_err());
        }
    }

    #[test]
    fn fields_are_ordered_and_bounded() {
        let a = tlv(ctx(0), &write_integer(5));
        let b = tlv(ctx(2), &write_integer(6));
        let ok = [a.clone(), b.clone()].concat();
        let f = fields::<3>(&ok).unwrap();
        assert!(f[1].is_none());
        assert_eq!(integer(f[2].unwrap()).unwrap(), 6);
        assert!(fields::<3>(&[b.clone(), a.clone()].concat()).is_err());
        assert!(fields::<2>(&ok).is_err());
        assert!(fields::<3>(&[a.clone(), a].concat()).is_err());
    }

    proptest! {
        #[test]
        fn integers_round_trip(v in any::<i64>()) {
            prop_assert_eq!(integer(&write_integer(v)).unwrap(), v);
        }

        #[test]
        fn times_round_trip(t in 0u64..253_402_300_799) {
            prop_assert_eq!(time(&write_time(t)).unwrap(), t);
        }

        #[test]
        fn the_reader_never_panics(data in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut d = Der::new(&data);
            while d.tlv().is_ok() {}
        }
    }
}
