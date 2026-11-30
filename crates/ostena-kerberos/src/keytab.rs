//! Keytab files, format version `0x0502` (big-endian), as written by
//! `kadmin`, `ktutil` and `ipa-getkeytab`.
//!
//! The file is a secret: it is read once at start into a [`SecretBytes`],
//! and each key is copied into its own [`SecretBytes`]. Only the keys of an
//! offered encryption type are kept by the acceptor; the others are
//! ignored, never refused, so that one keytab can serve several systems.

use ostena_common::secret::SecretBytes;

use crate::KerberosError;

/// Largest keytab, bytes.
pub const MAX_KEYTAB: usize = 1024 * 1024;
/// Entries of a keytab, at most.
const MAX_ENTRIES: usize = 4096;

/// One key of a keytab. Implements neither `Debug` nor `Clone`.
pub struct KeytabEntry {
    /// The principal's components (`HTTP`, `bastion.corp.example`).
    pub components: Vec<String>,
    /// Its realm.
    pub realm: String,
    /// Key version number.
    pub kvno: u32,
    /// Encryption type.
    pub etype: i32,
    /// The key.
    pub key: SecretBytes,
}

/// A parsed keytab.
pub struct Keytab {
    /// Its entries, in file order.
    pub entries: Vec<KeytabEntry>,
}

impl std::fmt::Debug for Keytab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keytab")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], KerberosError> {
        let (head, rest) = self
            .data
            .split_at_checked(n)
            .ok_or_else(|| KerberosError::Keytab("entrée tronquée".into()))?;
        self.data = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, KerberosError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, KerberosError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, KerberosError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn text(&mut self) -> Result<String, KerberosError> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        if bytes.is_empty() || !bytes.iter().all(|b| (0x20..0x7F).contains(b)) {
            return Err(KerberosError::Keytab("nom de principal invalide".into()));
        }
        Ok(bytes.iter().map(|b| char::from(*b)).collect())
    }
}

impl Keytab {
    /// Parses a keytab file.
    ///
    /// # Errors
    ///
    /// [`KerberosError::Keytab`] for another version, a truncated or
    /// oversized file.
    pub fn parse(file: &SecretBytes) -> Result<Self, KerberosError> {
        // SECRET-EXPOSURE: the keytab is parsed in place; each key is copied
        // into its own secret.
        #[expect(clippy::disallowed_methods)]
        let data = file.expose_secret();
        if data.len() > MAX_KEYTAB {
            return Err(KerberosError::Keytab("fichier trop grand".into()));
        }
        let mut c = Cursor { data };
        if c.u16()
            .map_err(|_| KerberosError::Keytab("fichier vide".into()))?
            != 0x0502
        {
            return Err(KerberosError::Keytab(
                "version de keytab non prise en charge (0x0502 attendu)".into(),
            ));
        }
        let mut entries = Vec::new();
        while !c.data.is_empty() {
            let size = i32::from_be_bytes(
                c.take(4)?
                    .try_into()
                    .map_err(|_| KerberosError::Keytab("entrée tronquée".into()))?,
            );
            let len = usize::try_from(size.unsigned_abs())
                .map_err(|_| KerberosError::Keytab("entrée trop longue".into()))?;
            let body = c.take(len)?;
            if size <= 0 {
                // A hole left by a deleted entry.
                continue;
            }
            if entries.len() == MAX_ENTRIES {
                return Err(KerberosError::Keytab("trop d'entrées".into()));
            }
            entries.push(Self::entry(body)?);
        }
        Ok(Self { entries })
    }

    fn entry(body: &[u8]) -> Result<KeytabEntry, KerberosError> {
        let mut c = Cursor { data: body };
        let count = c.u16()?;
        if count == 0 || count > 8 {
            return Err(KerberosError::Keytab("nom de principal invalide".into()));
        }
        let realm = c.text()?;
        let mut components = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            components.push(c.text()?);
        }
        let _name_type = c.u32()?;
        let _timestamp = c.u32()?;
        let vno8 = c.u8()?;
        let etype = i32::from(c.u16()?);
        let len = usize::from(c.u16()?);
        let key = SecretBytes::from(c.take(len)?.to_vec());
        // The 32-bit version, when present and not zero, replaces the
        // 8-bit one.
        let kvno = match c.data.len() {
            n if n >= 4 => match c.u32()? {
                0 => u32::from(vno8),
                v => v,
            },
            _ => u32::from(vno8),
        };
        Ok(KeytabEntry {
            components,
            realm,
            kvno,
            etype,
            key,
        })
    }

    /// Encodes `entries` as a keytab file (tests, test KDC).
    pub fn encode(entries: &[KeytabEntry]) -> SecretBytes {
        let mut out = vec![0x05, 0x02];
        for e in entries {
            let mut body = Vec::new();
            body.extend_from_slice(&u16::try_from(e.components.len()).unwrap_or(0).to_be_bytes());
            for text in std::iter::once(&e.realm).chain(&e.components) {
                body.extend_from_slice(&u16::try_from(text.len()).unwrap_or(0).to_be_bytes());
                body.extend_from_slice(text.as_bytes());
            }
            body.extend_from_slice(&1u32.to_be_bytes());
            body.extend_from_slice(&0u32.to_be_bytes());
            body.push(u8::try_from(e.kvno).unwrap_or(0));
            body.extend_from_slice(&u16::try_from(e.etype).unwrap_or(0).to_be_bytes());
            // SECRET-EXPOSURE: the key is written into the keytab buffer,
            // itself a secret.
            #[expect(clippy::disallowed_methods)]
            let key = e.key.expose_secret();
            body.extend_from_slice(&u16::try_from(key.len()).unwrap_or(0).to_be_bytes());
            body.extend_from_slice(key);
            body.extend_from_slice(&e.kvno.to_be_bytes());
            out.extend_from_slice(&i32::try_from(body.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&body);
            zeroize::Zeroize::zeroize(&mut body);
        }
        SecretBytes::from(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(etype: i32, kvno: u32) -> KeytabEntry {
        KeytabEntry {
            components: vec!["HTTP".into(), "bastion.corp.example".into()],
            realm: "CORP.EXAMPLE".into(),
            kvno,
            etype,
            key: SecretBytes::from(vec![9u8; 32]),
        }
    }

    #[test]
    fn round_trip_with_32_bit_versions() {
        let file = Keytab::encode(&[entry(20, 3), entry(18, 300)]);
        let parsed = Keytab::parse(&file).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[1].kvno, 300);
        assert_eq!(parsed.entries[0].etype, 20);
        assert_eq!(parsed.entries[0].realm, "CORP.EXAMPLE");
        assert_eq!(parsed.entries[0].components[1], "bastion.corp.example");
    }

    #[test]
    fn holes_are_skipped_and_bad_files_refused() {
        let file = Keytab::encode(&[entry(20, 3)]);
        // SECRET-EXPOSURE: the test reads back what it sealed.
        #[expect(clippy::disallowed_methods)]
        let bytes = file.expose_secret().to_vec();
        let mut holed = bytes[..2].to_vec();
        holed.extend_from_slice(&(-4i32).to_be_bytes());
        holed.extend_from_slice(&[0; 4]);
        holed.extend_from_slice(&bytes[2..]);
        assert_eq!(
            Keytab::parse(&SecretBytes::from(holed))
                .unwrap()
                .entries
                .len(),
            1
        );
        let mut v1 = bytes.clone();
        v1[1] = 0x01;
        assert!(Keytab::parse(&SecretBytes::from(v1)).is_err());
        assert!(Keytab::parse(&SecretBytes::from(bytes[..bytes.len() - 5].to_vec())).is_err());
        assert!(Keytab::parse(&SecretBytes::from(Vec::new())).is_err());
    }
}
