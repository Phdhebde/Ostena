//! WebAuthn Level 2 ceremonies, relying party side (ADR-0021): the checks
//! of a new credential (registration) and of an assertion (login, second
//! factor), without network nor database.
//!
//! - Client data: the type of the ceremony, the challenge (exactly the one
//!   the core issued), the origin (exactly `core.web.origin`), no
//!   cross-origin call.
//! - Authenticator data: the SHA-256 of the RP ID, user presence **and**
//!   user verification required, the signature counter.
//! - Keys: COSE (RFC 9053) ES256 (−7), RS256 (−257) only when the
//!   configuration admits it (ADR-0009, `CFG-P025`); EdDSA and every other
//!   algorithm refused (`WAN-E003`).
//! - Attestation: not verified. The credential is bound to an account
//!   already authenticated with both factors; the core asks for `none`,
//!   and the statement of another format is ignored.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_crypto::assertion::{self, EcdsaFormat, PublicKey};

use crate::cbor::{self, Value};
use crate::{Algorithm, json};

/// Largest client data JSON, bytes.
pub const MAX_CLIENT_DATA: usize = 4096;
/// Largest attestation object or authenticator data, bytes.
pub const MAX_AUTHENTICATOR_DATA: usize = 8192;
/// Shortest and longest credential ID admitted (the store admits 16 to
/// 1023 bytes).
pub const CREDENTIAL_ID_LEN: std::ops::RangeInclusive<usize> = 16..=1023;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// COSE algorithm of ES256.
pub const COSE_ES256: i64 = -7;
/// COSE algorithm of RS256.
pub const COSE_RS256: i64 = -257;

/// Why a ceremony is refused; [`WebAuthnError::code`] gives the public
/// code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WebAuthnError {
    /// Another challenge or another type of ceremony (`WAN-E001`).
    #[error("WebAuthn : défi ou type de cérémonie inattendu")]
    Challenge,
    /// Another origin, a cross-origin call, or another RP ID
    /// (`WAN-E002`).
    #[error("WebAuthn : origine ou RP ID inattendu")]
    Origin,
    /// A key algorithm that is not admitted (`WAN-E003`).
    #[error("WebAuthn : algorithme non admis")]
    Algorithm,
    /// A signature that does not verify, presence or verification of the
    /// user missing, or malformed data (`WAN-E004`).
    #[error("WebAuthn : signature, drapeaux ou données invalides")]
    Signature,
    /// A signature counter that does not move forward: a cloned
    /// authenticator is possible (`WAN-E005`).
    #[error("WebAuthn : compteur de signatures qui ne progresse pas")]
    Counter,
}

impl WebAuthnError {
    /// The public code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Challenge => "WAN-E001",
            Self::Origin => "WAN-E002",
            Self::Algorithm => "WAN-E003",
            Self::Signature => "WAN-E004",
            Self::Counter => "WAN-E005",
        }
    }
}

/// The relying party: the core.
#[derive(Debug, Clone, Copy)]
pub struct RelyingParty<'a> {
    /// The RP ID: the host of `core.web.origin`.
    pub id: &'a str,
    /// The exact origin of the portal, `https://host[:port]`.
    pub origin: &'a str,
    /// The admitted key algorithms, ES256 first.
    pub algorithms: &'a [Algorithm],
}

/// The COSE algorithm number of `algorithm`, if WebAuthn uses it.
pub const fn cose_algorithm(algorithm: Algorithm) -> Option<i64> {
    match algorithm {
        Algorithm::Es256 => Some(COSE_ES256),
        Algorithm::Rs256 => Some(COSE_RS256),
        Algorithm::Ps256 => None,
    }
}

/// A credential accepted at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    /// The credential ID.
    pub id: Vec<u8>,
    /// The COSE key, as the authenticator sent it.
    pub public_key: Vec<u8>,
    /// Its algorithm.
    pub algorithm: Algorithm,
    /// The signature counter.
    pub sign_count: u32,
    /// The credential may be synchronised to other devices (backup
    /// eligible).
    pub backup_eligible: bool,
}

/// A registered credential, as the store keeps it.
#[derive(Debug, Clone, Copy)]
pub struct Stored<'a> {
    /// The COSE key.
    pub public_key: &'a [u8],
    /// Its algorithm.
    pub algorithm: Algorithm,
    /// The last signature counter.
    pub sign_count: u32,
}

/// Checks the client data of a ceremony of type `kind`.
fn client_data(
    bytes: &[u8],
    kind: &str,
    challenge: &[u8],
    rp: &RelyingParty<'_>,
) -> Result<(), WebAuthnError> {
    if bytes.len() > MAX_CLIENT_DATA {
        return Err(WebAuthnError::Signature);
    }
    let map = json::object(bytes).ok_or(WebAuthnError::Signature)?;
    if json::string(&map, "type") != Some(kind) {
        return Err(WebAuthnError::Challenge);
    }
    let sent = json::string(&map, "challenge")
        .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
        .ok_or(WebAuthnError::Challenge)?;
    if !ostena_crypto::constant_time_eq(&sent, challenge) {
        return Err(WebAuthnError::Challenge);
    }
    if json::string(&map, "origin") != Some(rp.origin) {
        return Err(WebAuthnError::Origin);
    }
    // A call from a frame of another origin: refused, whatever the frame.
    match map.get("crossOrigin") {
        None | Some(serde_json::Value::Bool(false)) => {}
        Some(_) => return Err(WebAuthnError::Origin),
    }
    if map.contains_key("topOrigin") {
        return Err(WebAuthnError::Origin);
    }
    Ok(())
}

/// The fixed part of authenticator data.
struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    /// What follows the 37 fixed bytes.
    rest: &'a [u8],
}

fn auth_data<'a>(data: &'a [u8], rp: &RelyingParty<'_>) -> Result<AuthData<'a>, WebAuthnError> {
    if data.len() > MAX_AUTHENTICATOR_DATA {
        return Err(WebAuthnError::Signature);
    }
    let (fixed, rest) = data.split_at_checked(37).ok_or(WebAuthnError::Signature)?;
    let rp_hash = ostena_crypto::sha256::digest(rp.id.as_bytes());
    if !ostena_crypto::constant_time_eq(&fixed[..32], &rp_hash) {
        return Err(WebAuthnError::Origin);
    }
    let flags = fixed[32];
    // The user touched the authenticator and was verified by it (PIN,
    // biometrics): both required.
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 {
        return Err(WebAuthnError::Signature);
    }
    // Backup state without backup eligibility is invalid.
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(WebAuthnError::Signature);
    }
    let sign_count = u32::from_be_bytes([fixed[33], fixed[34], fixed[35], fixed[36]]);
    Ok(AuthData {
        flags,
        sign_count,
        rest,
    })
}

/// The extension outputs, if flagged: one CBOR map, then nothing.
fn extensions(flags: u8, rest: &[u8]) -> Result<(), WebAuthnError> {
    if flags & FLAG_ED == 0 {
        return if rest.is_empty() {
            Ok(())
        } else {
            Err(WebAuthnError::Signature)
        };
    }
    match cbor::parse(rest) {
        Ok(Value::Map(_)) => Ok(()),
        _ => Err(WebAuthnError::Signature),
    }
}

/// Reads a COSE key: its public key and algorithm, refused unless
/// `admitted`.
///
/// # Errors
///
/// [`WebAuthnError::Algorithm`] for another key type or algorithm,
/// [`WebAuthnError::Signature`] for a malformed key.
pub fn cose_key(
    key: &Value<'_>,
    admitted: &[Algorithm],
) -> Result<(PublicKey, Algorithm), WebAuthnError> {
    let int = |label: i64| key.get_int(label).and_then(Value::as_i64);
    let bytes = |label: i64| {
        key.get_int(label)
            .and_then(Value::as_bytes)
            .ok_or(WebAuthnError::Signature)
    };
    let algorithm = match (int(1), int(3)) {
        // kty EC2, ES256.
        (Some(2), Some(COSE_ES256)) => Algorithm::Es256,
        // kty RSA, RS256.
        (Some(3), Some(COSE_RS256)) => Algorithm::Rs256,
        (None, _) | (_, None) => return Err(WebAuthnError::Signature),
        _ => return Err(WebAuthnError::Algorithm),
    };
    if !admitted.contains(&algorithm) {
        return Err(WebAuthnError::Algorithm);
    }
    let public = match algorithm {
        Algorithm::Es256 => {
            // crv P-256.
            if int(-1) != Some(1) {
                return Err(WebAuthnError::Algorithm);
            }
            PublicKey::p256(bytes(-2)?, bytes(-3)?).map_err(|_| WebAuthnError::Signature)?
        }
        _ => PublicKey::rsa(bytes(-1)?, bytes(-2)?).map_err(|_| WebAuthnError::Signature)?,
    };
    Ok((public, algorithm))
}

/// Checks a registration (`navigator.credentials.create`): the client data
/// of type `webauthn.create` for `challenge`, and the attestation object.
///
/// # Errors
///
/// [`WebAuthnError`].
pub fn verify_registration(
    client_data_json: &[u8],
    attestation_object: &[u8],
    challenge: &[u8],
    rp: &RelyingParty<'_>,
) -> Result<NewCredential, WebAuthnError> {
    client_data(client_data_json, "webauthn.create", challenge, rp)?;
    if attestation_object.len() > MAX_AUTHENTICATOR_DATA {
        return Err(WebAuthnError::Signature);
    }
    let object = cbor::parse(attestation_object).map_err(|_| WebAuthnError::Signature)?;
    let entries = object.as_map().ok_or(WebAuthnError::Signature)?;
    if entries.len() != 3 {
        return Err(WebAuthnError::Signature);
    }
    let fmt = object
        .get_text("fmt")
        .and_then(Value::as_text)
        .ok_or(WebAuthnError::Signature)?;
    let statement = object
        .get_text("attStmt")
        .and_then(Value::as_map)
        .ok_or(WebAuthnError::Signature)?;
    if fmt == "none" && !statement.is_empty() {
        return Err(WebAuthnError::Signature);
    }
    let data = object
        .get_text("authData")
        .and_then(Value::as_bytes)
        .ok_or(WebAuthnError::Signature)?;
    let parsed = auth_data(data, rp)?;
    if parsed.flags & FLAG_AT == 0 {
        return Err(WebAuthnError::Signature);
    }
    // AAGUID (16), credential ID length (2), credential ID, COSE key.
    let rest = parsed.rest;
    let (_aaguid, rest) = rest.split_at_checked(16).ok_or(WebAuthnError::Signature)?;
    let (len, rest) = rest.split_at_checked(2).ok_or(WebAuthnError::Signature)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    if !CREDENTIAL_ID_LEN.contains(&len) {
        return Err(WebAuthnError::Signature);
    }
    let (id, rest) = rest.split_at_checked(len).ok_or(WebAuthnError::Signature)?;
    let (key, used) = cbor::parse_prefix(rest).map_err(|_| WebAuthnError::Signature)?;
    let (_, algorithm) = cose_key(&key, rp.algorithms)?;
    extensions(parsed.flags, &rest[used..])?;
    Ok(NewCredential {
        id: id.to_vec(),
        public_key: rest[..used].to_vec(),
        algorithm,
        sign_count: parsed.sign_count,
        backup_eligible: parsed.flags & FLAG_BE != 0,
    })
}

/// Checks an assertion (`navigator.credentials.get`) of `stored`: the
/// client data of type `webauthn.get` for `challenge`, the authenticator
/// data, the signature over `authenticator_data ‖ SHA-256(client data)`,
/// and the counter. Returns the new counter.
///
/// # Errors
///
/// [`WebAuthnError`]; [`WebAuthnError::Counter`] when the counter does not
/// move forward (the caller disables the credential).
pub fn verify_assertion(
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    challenge: &[u8],
    rp: &RelyingParty<'_>,
    stored: &Stored<'_>,
) -> Result<u32, WebAuthnError> {
    if !rp.algorithms.contains(&stored.algorithm) {
        return Err(WebAuthnError::Algorithm);
    }
    client_data(client_data_json, "webauthn.get", challenge, rp)?;
    let parsed = auth_data(authenticator_data, rp)?;
    if parsed.flags & FLAG_AT != 0 {
        return Err(WebAuthnError::Signature);
    }
    extensions(parsed.flags, parsed.rest)?;
    let key = cbor::parse(stored.public_key).map_err(|_| WebAuthnError::Signature)?;
    let (public, algorithm) = cose_key(&key, rp.algorithms)?;
    if algorithm != stored.algorithm {
        return Err(WebAuthnError::Algorithm);
    }
    let client_hash = ostena_crypto::sha256::digest(client_data_json);
    let mut message = Vec::with_capacity(authenticator_data.len() + 32);
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(&client_hash);
    assertion::verify(&public, algorithm, EcdsaFormat::Der, &message, signature)
        .map_err(|_| WebAuthnError::Signature)?;
    // A counter of zero on both sides: the authenticator keeps none
    // (synchronised credentials). Otherwise it must grow.
    if (parsed.sign_count != 0 || stored.sign_count != 0) && parsed.sign_count <= stored.sign_count
    {
        return Err(WebAuthnError::Counter);
    }
    Ok(parsed.sign_count)
}

/// A software authenticator (tests, and the tests of the core): makes
/// registrations and assertions as a security key does.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ostena_crypto::assertion::testing::IssuerKey;
    use ostena_crypto::assertion::{EcdsaFormat, PublicKey};

    use super::{COSE_ES256, COSE_RS256, FLAG_AT, FLAG_UP, FLAG_UV};
    use crate::Algorithm;
    use crate::cbor::Value;
    use crate::cbor::testing::{encode, int};

    /// One credential of the software authenticator.
    pub struct Authenticator {
        /// The credential ID.
        pub id: Vec<u8>,
        /// The key.
        pub key: IssuerKey,
        /// Its algorithm.
        pub algorithm: Algorithm,
        /// The counter, incremented at each assertion.
        pub counter: u32,
        /// The flags of the authenticator data (UP and UV by default).
        pub flags: u8,
    }

    impl Authenticator {
        /// A new P-256 credential.
        pub fn p256() -> Self {
            Self::new(IssuerKey::p256(), Algorithm::Es256)
        }

        /// A new RSA credential.
        pub fn rsa() -> Self {
            Self::new(IssuerKey::rsa(), Algorithm::Rs256)
        }

        fn new(key: IssuerKey, algorithm: Algorithm) -> Self {
            let id = ostena_crypto::sha256::digest(&key.spki()).to_vec();
            Self {
                id,
                key,
                algorithm,
                counter: 0,
                flags: FLAG_UP | FLAG_UV,
            }
        }

        /// The COSE key.
        pub fn cose_key(&self) -> Vec<u8> {
            match self.key.public() {
                PublicKey::P256(point) => encode(&Value::Map(vec![
                    (int(1), int(2)),
                    (int(3), int(COSE_ES256)),
                    (int(-1), int(1)),
                    (int(-2), Value::Bytes(&point[1..33])),
                    (int(-3), Value::Bytes(&point[33..])),
                ])),
                PublicKey::Rsa { n, e } => encode(&Value::Map(vec![
                    (int(1), int(3)),
                    (int(3), int(COSE_RS256)),
                    (int(-1), Value::Bytes(&n)),
                    (int(-2), Value::Bytes(&e)),
                ])),
            }
        }

        fn auth_data(&self, rp_id: &str, flags: u8, attested: Option<&[u8]>) -> Vec<u8> {
            let mut data = ostena_crypto::sha256::digest(rp_id.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&self.counter.to_be_bytes());
            if let Some(key) = attested {
                data.extend_from_slice(&[0; 16]);
                let len = u16::try_from(self.id.len()).unwrap_or(u16::MAX);
                data.extend_from_slice(&len.to_be_bytes());
                data.extend_from_slice(&self.id);
                data.extend_from_slice(key);
            }
            data
        }

        /// The client data JSON of a ceremony.
        pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            format!(
                r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
                URL_SAFE_NO_PAD.encode(challenge)
            )
            .into_bytes()
        }

        /// A registration: client data JSON and attestation object (`none`).
        pub fn register(&self, challenge: &[u8], origin: &str, rp_id: &str) -> (Vec<u8>, Vec<u8>) {
            let client = Self::client_data("webauthn.create", challenge, origin);
            let data = self.auth_data(rp_id, self.flags | FLAG_AT, Some(&self.cose_key()));
            let object = encode(&Value::Map(vec![
                (Value::Text("fmt"), Value::Text("none")),
                (Value::Text("attStmt"), Value::Map(Vec::new())),
                (Value::Text("authData"), Value::Bytes(&data)),
            ]));
            (client, object)
        }

        /// An assertion, the counter incremented first: client data JSON,
        /// authenticator data and signature.
        pub fn assert(
            &mut self,
            challenge: &[u8],
            origin: &str,
            rp_id: &str,
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.counter += 1;
            let client = Self::client_data("webauthn.get", challenge, origin);
            let data = self.auth_data(rp_id, self.flags, None);
            let signature = self.sign(&data, &client);
            (client, data, signature)
        }

        /// The signature of `data ‖ SHA-256(client)`.
        pub fn sign(&self, data: &[u8], client: &[u8]) -> Vec<u8> {
            let mut message = data.to_vec();
            message.extend_from_slice(&ostena_crypto::sha256::digest(client));
            self.key.sign(self.algorithm, EcdsaFormat::Der, &message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Authenticator;
    use super::*;
    use crate::cbor::testing::{encode, int};

    const ORIGIN: &str = "https://bastion.test";
    const RP_ID: &str = "bastion.test";
    const CHALLENGE: [u8; 32] = [7; 32];
    const ES256_ONLY: [Algorithm; 1] = [Algorithm::Es256];
    const BOTH: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Rs256];

    fn rp(algorithms: &[Algorithm]) -> RelyingParty<'_> {
        RelyingParty {
            id: RP_ID,
            origin: ORIGIN,
            algorithms,
        }
    }

    fn registered(a: &Authenticator, algorithms: &[Algorithm]) -> NewCredential {
        let (client, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
        verify_registration(&client, &object, &CHALLENGE, &rp(algorithms)).unwrap()
    }

    #[test]
    fn es256_registration_then_assertions() {
        let mut a = Authenticator::p256();
        let new = registered(&a, &ES256_ONLY);
        assert_eq!(
            (new.id.clone(), new.algorithm, new.sign_count),
            (a.id.clone(), Algorithm::Es256, 0)
        );
        assert!(!new.backup_eligible);
        let mut stored = Stored {
            public_key: &new.public_key,
            algorithm: new.algorithm,
            sign_count: new.sign_count,
        };
        for expected in 1..=3 {
            let (client, data, sig) = a.assert(&CHALLENGE, ORIGIN, RP_ID);
            let count =
                verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&ES256_ONLY), &stored)
                    .unwrap();
            assert_eq!(count, expected);
            stored.sign_count = count;
        }
        // The same assertion again: the counter does not move.
        a.counter -= 1;
        let (client, data, sig) = a.assert(&CHALLENGE, ORIGIN, RP_ID);
        assert_eq!(
            verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&ES256_ONLY), &stored),
            Err(WebAuthnError::Counter)
        );
    }

    #[test]
    fn rs256_needs_the_option() {
        let a = Authenticator::rsa();
        let (client, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
        assert_eq!(
            verify_registration(&client, &object, &CHALLENGE, &rp(&ES256_ONLY)),
            Err(WebAuthnError::Algorithm)
        );
        let new = registered(&a, &BOTH);
        assert_eq!(new.algorithm, Algorithm::Rs256);
        let mut a = a;
        let stored = Stored {
            public_key: &new.public_key,
            algorithm: new.algorithm,
            sign_count: 0,
        };
        let (client, data, sig) = a.assert(&CHALLENGE, ORIGIN, RP_ID);
        assert_eq!(
            verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&BOTH), &stored),
            Ok(1)
        );
        // The option withdrawn: the RSA credential no longer passes.
        assert_eq!(
            verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&ES256_ONLY), &stored),
            Err(WebAuthnError::Algorithm)
        );
    }

    #[test]
    fn client_data_is_checked() {
        let a = Authenticator::p256();
        let (_, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
        let check = |client: &str| {
            verify_registration(client.as_bytes(), &object, &CHALLENGE, &rp(&ES256_ONLY))
        };
        let c = URL_SAFE_NO_PAD.encode(CHALLENGE);
        assert!(
            check(&format!(
                r#"{{"type":"webauthn.create","challenge":"{c}","origin":"{ORIGIN}"}}"#
            ))
            .is_ok()
        );
        for (client, error) in [
            (
                format!(r#"{{"type":"webauthn.get","challenge":"{c}","origin":"{ORIGIN}"}}"#),
                WebAuthnError::Challenge,
            ),
            (
                format!(r#"{{"type":"webauthn.create","challenge":"AAAA","origin":"{ORIGIN}"}}"#),
                WebAuthnError::Challenge,
            ),
            (
                format!(
                    r#"{{"type":"webauthn.create","challenge":"{c}","origin":"https://evil.test"}}"#
                ),
                WebAuthnError::Origin,
            ),
            (
                format!(
                    r#"{{"type":"webauthn.create","challenge":"{c}","origin":"https://bastion.test:8443"}}"#
                ),
                WebAuthnError::Origin,
            ),
            (
                format!(
                    r#"{{"type":"webauthn.create","challenge":"{c}","origin":"{ORIGIN}","crossOrigin":true}}"#
                ),
                WebAuthnError::Origin,
            ),
            (
                format!(
                    r#"{{"type":"webauthn.create","challenge":"{c}","origin":"{ORIGIN}","topOrigin":"{ORIGIN}"}}"#
                ),
                WebAuthnError::Origin,
            ),
            (
                format!(
                    r#"{{"type":"webauthn.create","type":"webauthn.create","challenge":"{c}","origin":"{ORIGIN}"}}"#
                ),
                WebAuthnError::Signature,
            ),
            ("not json".to_owned(), WebAuthnError::Signature),
        ] {
            assert_eq!(check(&client), Err(error), "{client}");
        }
    }

    #[test]
    fn authenticator_data_is_checked() {
        // Another RP ID.
        let a = Authenticator::p256();
        let (client, object) = a.register(&CHALLENGE, ORIGIN, "other.test");
        assert_eq!(
            verify_registration(&client, &object, &CHALLENGE, &rp(&ES256_ONLY)),
            Err(WebAuthnError::Origin)
        );
        // No user verification, no user presence.
        for flags in [FLAG_UP, FLAG_UV, FLAG_UP | FLAG_UV | FLAG_BS] {
            let mut a = Authenticator::p256();
            a.flags = flags;
            let (client, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
            assert_eq!(
                verify_registration(&client, &object, &CHALLENGE, &rp(&ES256_ONLY)),
                Err(WebAuthnError::Signature),
                "{flags:#x}"
            );
        }
        // A forged signature, another challenge in the assertion.
        let mut a = Authenticator::p256();
        let new = registered(&a, &ES256_ONLY);
        let stored = Stored {
            public_key: &new.public_key,
            algorithm: Algorithm::Es256,
            sign_count: 0,
        };
        let (client, mut data, sig) = a.assert(&CHALLENGE, ORIGIN, RP_ID);
        assert_eq!(
            verify_assertion(&client, &data, &sig, &[8; 32], &rp(&ES256_ONLY), &stored),
            Err(WebAuthnError::Challenge)
        );
        data[36] ^= 1;
        assert_eq!(
            verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&ES256_ONLY), &stored),
            Err(WebAuthnError::Signature)
        );
        // Another key's signature.
        let other = Authenticator::p256();
        let (client, data, _) = a.assert(&CHALLENGE, ORIGIN, RP_ID);
        let sig = other.sign(&data, &client);
        assert_eq!(
            verify_assertion(&client, &data, &sig, &CHALLENGE, &rp(&ES256_ONLY), &stored),
            Err(WebAuthnError::Signature)
        );
    }

    #[test]
    fn cose_keys_are_strict() {
        let a = Authenticator::p256();
        let key = a.cose_key();
        let parsed = cbor::parse(&key).unwrap();
        assert!(cose_key(&parsed, &ES256_ONLY).is_ok());
        // EdDSA (kty OKP, alg -8): refused.
        let ed = encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(3), int(-8)),
            (int(-1), int(6)),
            (int(-2), Value::Bytes(&[1; 32])),
        ]));
        assert_eq!(
            cose_key(&cbor::parse(&ed).unwrap(), &BOTH).map(|k| k.1),
            Err(WebAuthnError::Algorithm)
        );
        // EC2 on another curve, a point off the curve, a missing label.
        let p384 = encode(&Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(2)),
            (int(-2), Value::Bytes(&[1; 48])),
            (int(-3), Value::Bytes(&[1; 48])),
        ]));
        assert_eq!(
            cose_key(&cbor::parse(&p384).unwrap(), &BOTH).map(|k| k.1),
            Err(WebAuthnError::Algorithm)
        );
        let off = encode(&Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(&[1; 32])),
            (int(-3), Value::Bytes(&[1; 32])),
        ]));
        assert_eq!(
            cose_key(&cbor::parse(&off).unwrap(), &BOTH).map(|k| k.1),
            Err(WebAuthnError::Signature)
        );
        let bare = encode(&Value::Map(vec![(int(3), int(-7))]));
        assert_eq!(
            cose_key(&cbor::parse(&bare).unwrap(), &BOTH).map(|k| k.1),
            Err(WebAuthnError::Signature)
        );
    }

    #[test]
    fn attestation_objects_are_strict() {
        let a = Authenticator::p256();
        let (client, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
        let parsed = cbor::parse(&object).unwrap();
        let data = parsed.get_text("authData").unwrap().as_bytes().unwrap();
        let with = |fmt: &str, statement: Value<'_>, data: &[u8]| {
            let object = encode(&Value::Map(vec![
                (Value::Text("fmt"), Value::Text(fmt)),
                (Value::Text("attStmt"), statement),
                (Value::Text("authData"), Value::Bytes(data)),
            ]));
            verify_registration(&client, &object, &CHALLENGE, &rp(&ES256_ONLY))
        };
        // Another format: its statement is not verified.
        let other = Value::Map(vec![(Value::Text("alg"), int(-7))]);
        assert!(with("packed", other.clone(), data).is_ok());
        assert_eq!(with("none", other, data), Err(WebAuthnError::Signature));
        // Trailing bytes after the key, without the extension flag.
        let mut longer = data.to_vec();
        longer.push(0xa0);
        assert_eq!(
            with("none", Value::Map(Vec::new()), &longer),
            Err(WebAuthnError::Signature)
        );
        // With the flag, an extension map is admitted.
        longer[32] |= FLAG_ED;
        assert!(with("none", Value::Map(Vec::new()), &longer).is_ok());
        // A credential ID too short.
        let mut short = data.to_vec();
        short[53..55].copy_from_slice(&[0, 4]);
        assert_eq!(
            with("none", Value::Map(Vec::new()), &short),
            Err(WebAuthnError::Signature)
        );
    }

    #[test]
    fn codes() {
        for (e, code) in [
            (WebAuthnError::Challenge, "WAN-E001"),
            (WebAuthnError::Origin, "WAN-E002"),
            (WebAuthnError::Algorithm, "WAN-E003"),
            (WebAuthnError::Signature, "WAN-E004"),
            (WebAuthnError::Counter, "WAN-E005"),
        ] {
            assert_eq!(e.code(), code);
        }
        assert_eq!(cose_algorithm(Algorithm::Ps256), None);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// A registration with one byte changed: never a panic, and
        /// never another key accepted.
        #[test]
        fn altered_registrations_never_panic(at in 0usize..512, byte in 0u8..) {
            let a = Authenticator::p256();
            let (client, object) = a.register(&CHALLENGE, ORIGIN, RP_ID);
            let mut changed = object.clone();
            let at = at % changed.len();
            changed[at] = byte;
            if let Ok(new) = verify_registration(&client, &changed, &CHALLENGE, &rp(&ES256_ONLY)) {
                proptest::prop_assert!(changed == object || new.public_key == a.cose_key() || new.id != a.id);
            }
        }
    }
}
