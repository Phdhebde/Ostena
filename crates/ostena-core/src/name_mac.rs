//! The keyed hash of a login name that matches no account (ADR-0016,
//! amendment of 2026-12-07).
//!
//! An unknown login name is often a password typed in the wrong field: it
//! is never written in clear, neither in the audit chain (`login.refused`)
//! nor in the logs. The core writes its length and an HMAC-SHA-256 under
//! the key of the command hashes (`core.ssh.command_mac_key`), with its own
//! domain, so that a name never gives the tag of a command, nor the
//! reverse. Only the holder of the key can tell whether a given name was
//! typed: a user of the audit role asks the core (`ostena audit hmac`,
//! `audit.name_hmac_computed`).

use std::fmt::Write as _;

use ostena_crypto::hmac::{HmacKey, TAG_LEN};

/// Domain of the tag of a login name.
const NAME_DOMAIN: &[u8] = b"ostena/login-name/v1\0";

/// Domain of the tag of the reason of an erasure (ADR-0033, section 7).
const ERASURE_DOMAIN: &[u8] = b"ostena/erasure-reason/v1\0";

/// Domain of the tag of the reason of a disabling (ADR-0052, section 3).
const DISABLING_DOMAIN: &[u8] = b"ostena/disabling-reason/v1\0";

/// Domain of the key identifier: the one of the command key, the same key
/// gives the same `kid` in `access.ssh_exec` and in `login.refused`.
pub(crate) const KEY_ID_DOMAIN: &[u8] = b"ostena/ssh-exec/key-id/v1\0";

/// The identifier of `key`: the first 16 hexadecimal digits of
/// `HMAC(key, "ostena/ssh-exec/key-id/v1\0")`. It names the key without
/// revealing it.
pub(crate) fn key_id(key: &HmacKey) -> String {
    hex(&key.tag(&[KEY_ID_DOMAIN])[..8])
}

/// Lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The keyed hash of login names. Implements neither `Debug` nor `Clone`.
pub struct NameMac {
    key: HmacKey,
    kid: String,
}

impl NameMac {
    /// The hash under `key`.
    pub fn new(key: HmacKey) -> Self {
        let kid = key_id(&key);
        Self { key, kid }
    }

    /// The tag of `name`, the bytes as the client sent them (lower case,
    /// ADR-0021): `HMAC(key, "ostena/login-name/v1\0" ‖ name)`.
    pub fn tag(&self, name: &str) -> [u8; TAG_LEN] {
        self.key.tag(&[NAME_DOMAIN, name.as_bytes()])
    }

    /// The tag of the reason `reason` of the erasure of the account `user`:
    /// `HMAC(key, "ostena/erasure-reason/v1\0" ‖ user ‖ reason)`.
    pub fn erasure_reason_tag(&self, user: &[u8; 16], reason: &str) -> [u8; TAG_LEN] {
        self.key.tag(&[ERASURE_DOMAIN, user, reason.as_bytes()])
    }

    /// The tag of the reason `reason` of the disabling of the account
    /// `user`: `HMAC(key, "ostena/disabling-reason/v1\0" ‖ user ‖ reason)`.
    pub fn disabling_reason_tag(&self, user: &[u8; 16], reason: &str) -> [u8; TAG_LEN] {
        self.key.tag(&[DISABLING_DOMAIN, user, reason.as_bytes()])
    }

    /// The identifier of the key.
    pub fn kid(&self) -> &str {
        &self.kid
    }
}

#[cfg(test)]
mod tests {
    use ostena_common::secret::SecretBytes;
    use proptest::prelude::*;

    use super::*;

    fn mac(byte: u8) -> NameMac {
        let mut bytes: Vec<u8> = (1..=32).collect();
        bytes[0] = byte;
        NameMac::new(HmacKey::new(&SecretBytes::from(bytes)).unwrap())
    }

    /// The tag is the HMAC of the domain and the name, concatenated: any
    /// HMAC-SHA-256 implementation recomputes it with the key.
    #[test]
    fn known_answer() {
        let m = mac(1);
        assert_eq!(
            hex(&m.tag("alice")),
            hex(
                &HmacKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>()))
                    .unwrap()
                    .tag(&[b"ostena/login-name/v1\0alice"])
            )
        );
        assert_eq!(m.kid().len(), 16);
    }

    #[test]
    fn the_kid_is_the_one_of_the_command_key() {
        let bytes = SecretBytes::from((1..=32).collect::<Vec<u8>>());
        let key = HmacKey::new(&bytes).unwrap();
        let tag = key.tag(&[b"ostena/ssh-exec/key-id/v1\0"]);
        assert_eq!(mac(1).kid(), hex(&tag[..8]));
    }

    #[test]
    fn an_erasure_reason_has_its_own_domain() {
        let user = [7; 16];
        let tag = mac(1).erasure_reason_tag(&user, "départ, dossier 12");
        let mut message = b"ostena/erasure-reason/v1\0".to_vec();
        message.extend_from_slice(&user);
        message.extend_from_slice("départ, dossier 12".as_bytes());
        let key = HmacKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>())).unwrap();
        assert_eq!(tag, key.tag(&[&message]));
        assert_ne!(
            tag,
            mac(1).erasure_reason_tag(&[8; 16], "départ, dossier 12")
        );
        assert_ne!(tag, mac(1).tag("départ, dossier 12"));
    }

    #[test]
    fn a_name_never_gives_a_command_tag() {
        let bytes = SecretBytes::from((1..=32).collect::<Vec<u8>>());
        let key = HmacKey::new(&bytes).unwrap();
        // The command domain, with an empty session prefix.
        assert_ne!(
            mac(1).tag("alice"),
            key.tag(&[b"ostena/ssh-exec/v1\0", b"alice"])
        );
    }

    proptest! {
        #[test]
        fn stable_and_bound_to_name_and_key(a in "[a-z0-9._/@-]{1,80}", b in "[a-z0-9._/@-]{1,80}") {
            let (m, other) = (mac(1), mac(2));
            prop_assert_eq!(m.tag(&a), m.tag(&a));
            prop_assert_ne!(m.tag(&a), other.tag(&a));
            prop_assert_eq!(a == b, m.tag(&a) == m.tag(&b));
        }
    }
}
