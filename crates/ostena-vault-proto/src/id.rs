//! Identifiers in the canonical form of a UUID: sheets, and the resources
//! and gateway groups of the core.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A 128-bit identifier, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` in lower
/// case.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id([u8; 16]);

impl Id {
    /// Wraps 16 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    /// A random identifier.
    ///
    /// # Errors
    ///
    /// If the system random generator fails.
    pub fn random() -> Result<Self, ostena_crypto::CryptoError> {
        ostena_crypto::rand::array().map(Self)
    }

    /// Parses the canonical form only.
    pub fn parse(text: &str) -> Option<Self> {
        let hex: String = text.chars().filter(|c| *c != '-').collect();
        let value = u128::from_str_radix(&hex, 16).ok()?;
        let id = Self(value.to_be_bytes());
        // Canonical: written back, it is the same text.
        (id.to_string() == text).then_some(id)
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom("UUID attendu (minuscules, forme canonique)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_canonical_form() {
        let text = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
        let id = Id::parse(text).unwrap();
        assert_eq!(id.to_string(), text);
        assert_eq!(Id::from_bytes(id.to_bytes()), id);
        for bad in [
            "",
            "+f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6",
            "2F6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6",
            "2f6c9a4e1b2c4d5e8f90a1b2c3d4e5f6",
            "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f",
            "2f6c9a4e-1b2c-4d5e-8f90a-1b2c3d4e5f6",
        ] {
            assert!(Id::parse(bad).is_none(), "{bad}");
        }
    }
}
