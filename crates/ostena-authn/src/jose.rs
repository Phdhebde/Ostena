//! Compact JWS (RFC 7515) and JWK sets (RFC 7517), the subset of the ID
//! tokens.
//!
//! - **JWS**: three base64url parts without padding, 16 KiB at most; a
//!   header naming its algorithm, an optional `kid`; a header with `crit`
//!   is refused (no extension is understood); `jku`, `jwk`, `x5u` and `x5c`
//!   are never followed: the keys come from the configuration of the
//!   issuer only.
//! - **Algorithms**: those of [`ostena_crypto::assertion`] that the issuer
//!   admits, decided by the caller; `none` and the HMAC algorithms do not
//!   exist here.
//! - **JWK sets**: 256 KiB and 64 keys at most; `EC` keys on `P-256` and
//!   `RSA` keys of 2048 to 8192 bits; a key for another use than `sig`, of
//!   another type or curve is skipped, a malformed key refuses the set.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_crypto::assertion::{self, Algorithm, EcdsaFormat, PublicKey};
use serde_json::{Map, Value};

use crate::json;

/// Largest compact JWS.
pub const MAX_JWS: usize = 16 * 1024;
/// Largest JWK set document.
pub const MAX_JWKS: usize = 256 * 1024;
/// Most keys in a JWK set.
pub const MAX_KEYS: usize = 64;
/// Longest key identifier.
pub const MAX_KID: usize = 256;

/// Why a token or a key set is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JoseError {
    /// Not a compact JWS, or its header or payload is malformed.
    #[error("jeton JWS mal formé")]
    Malformed,
    /// The header names an algorithm the issuer does not admit.
    #[error("algorithme de signature non admis pour ce fournisseur")]
    Algorithm,
    /// The header carries an extension (`crit`).
    #[error("extension critique d'en-tête JWS refusée")]
    Critical,
    /// No key of the set fits the header (identifier, algorithm).
    #[error("aucune clé du fournisseur pour ce jeton")]
    UnknownKey,
    /// The signature does not verify.
    #[error("signature invalide")]
    Signature,
    /// The JWK set is malformed or too large.
    #[error("jeu de clés JWK invalide")]
    KeySet,
}

/// A compact JWS, parsed, not yet verified.
#[derive(Debug, Clone)]
pub struct Jws {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    signing_input: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

fn decode(part: &str) -> Result<Vec<u8>, JoseError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| JoseError::Malformed)
}

impl Jws {
    /// Parses a compact JWS.
    ///
    /// # Errors
    ///
    /// [`JoseError::Malformed`], [`JoseError::Critical`].
    pub fn parse(token: &str) -> Result<Self, JoseError> {
        if token.len() > MAX_JWS {
            return Err(JoseError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JoseError::Malformed);
        };
        let header_map = json::object(&decode(header)?).ok_or(JoseError::Malformed)?;
        if header_map.contains_key("crit") {
            return Err(JoseError::Critical);
        }
        let alg = json::string(&header_map, "alg")
            .ok_or(JoseError::Malformed)?
            .to_owned();
        let optional = |name: &str| -> Result<Option<String>, JoseError> {
            match header_map.get(name) {
                None => Ok(None),
                Some(Value::String(s)) if s.len() <= MAX_KID => Ok(Some(s.clone())),
                Some(_) => Err(JoseError::Malformed),
            }
        };
        let kid = optional("kid")?;
        let typ = optional("typ")?;
        let payload_bytes = decode(payload)?;
        let signature = decode(signature)?;
        if signature.is_empty() {
            return Err(JoseError::Malformed);
        }
        Ok(Self {
            alg,
            kid,
            typ,
            signing_input: token.as_bytes()[..header.len() + 1 + payload.len()].to_vec(),
            payload: payload_bytes,
            signature,
        })
    }

    /// The `typ` header, if any.
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// The `kid` header, if any.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The payload, before any verification: only to find whose key verifies
    /// it.
    pub(crate) fn claimed_payload(&self) -> &[u8] {
        &self.payload
    }

    /// Verifies the signature with a key of `keys` that fits the header,
    /// for an algorithm of `admitted`. Returns the algorithm and the
    /// payload.
    ///
    /// # Errors
    ///
    /// [`JoseError::Algorithm`] (not admitted), [`JoseError::UnknownKey`]
    /// (no key fits: the caller may refresh the set once),
    /// [`JoseError::Signature`].
    pub fn verify(
        &self,
        keys: &JwkSet,
        admitted: &[Algorithm],
    ) -> Result<(Algorithm, &[u8]), JoseError> {
        let algorithm = Algorithm::from_jose(&self.alg)
            .filter(|a| admitted.contains(a))
            .ok_or(JoseError::Algorithm)?;
        let mut candidates = keys
            .keys
            .iter()
            .filter(|k| self.kid.is_none() || k.kid == self.kid)
            .filter(|k| k.alg.is_none_or(|a| a == algorithm) && k.key.fits(algorithm))
            .peekable();
        if candidates.peek().is_none() {
            return Err(JoseError::UnknownKey);
        }
        let ok = candidates.any(|k| {
            assertion::verify(
                &k.key,
                algorithm,
                EcdsaFormat::Fixed,
                &self.signing_input,
                &self.signature,
            )
            .is_ok()
        });
        if ok {
            Ok((algorithm, &self.payload))
        } else {
            Err(JoseError::Signature)
        }
    }
}

/// A public key of a JWK set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    /// `kid`.
    pub kid: Option<String>,
    /// `alg`, if the key restricts it.
    pub alg: Option<Algorithm>,
    /// The key.
    pub key: PublicKey,
}

/// A JWK set: the signature keys of an issuer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JwkSet {
    keys: Vec<Jwk>,
}

fn b64_member(key: &Map<String, Value>, name: &str) -> Result<Vec<u8>, JoseError> {
    let text = json::string(key, name).ok_or(JoseError::KeySet)?;
    URL_SAFE_NO_PAD.decode(text).map_err(|_| JoseError::KeySet)
}

impl JwkSet {
    /// A set of `keys`.
    pub fn new(keys: Vec<Jwk>) -> Self {
        Self { keys }
    }

    /// The keys.
    pub fn keys(&self) -> &[Jwk] {
        &self.keys
    }

    /// Parses a JWK set document (`{"keys": [...]}`).
    ///
    /// # Errors
    ///
    /// [`JoseError::KeySet`].
    pub fn parse(document: &[u8]) -> Result<Self, JoseError> {
        if document.len() > MAX_JWKS {
            return Err(JoseError::KeySet);
        }
        let map = json::object(document).ok_or(JoseError::KeySet)?;
        let Some(Value::Array(list)) = map.get("keys") else {
            return Err(JoseError::KeySet);
        };
        if list.len() > MAX_KEYS {
            return Err(JoseError::KeySet);
        }
        let mut keys = Vec::with_capacity(list.len());
        for entry in list {
            let Value::Object(entry) = entry else {
                return Err(JoseError::KeySet);
            };
            if let Some(key) = Self::key(entry)? {
                keys.push(key);
            }
        }
        Ok(Self { keys })
    }

    /// One key; `None` for a key this profile skips.
    fn key(entry: &Map<String, Value>) -> Result<Option<Jwk>, JoseError> {
        let text = |name: &str| -> Result<Option<&str>, JoseError> {
            match entry.get(name) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.as_str())),
                Some(_) => Err(JoseError::KeySet),
            }
        };
        if text("use")?.is_some_and(|u| u != "sig") {
            return Ok(None);
        }
        let kid = text("kid")?;
        if kid.is_some_and(|k| k.len() > MAX_KID) {
            return Err(JoseError::KeySet);
        }
        let alg = match text("alg")? {
            None => None,
            Some(name) => match Algorithm::from_jose(name) {
                Some(a) => Some(a),
                // A key for an algorithm outside the profile is never used.
                None => return Ok(None),
            },
        };
        let key = match (text("kty")?, text("crv")?) {
            (Some("EC"), Some("P-256")) => {
                PublicKey::p256(&b64_member(entry, "x")?, &b64_member(entry, "y")?)
                    .map_err(|_| JoseError::KeySet)?
            }
            (Some("RSA"), _) => PublicKey::rsa(&b64_member(entry, "n")?, &b64_member(entry, "e")?)
                .map_err(|_| JoseError::KeySet)?,
            (Some(_), _) => return Ok(None),
            (None, _) => return Err(JoseError::KeySet),
        };
        if alg.is_some_and(|a| !key.fits(a)) {
            return Err(JoseError::KeySet);
        }
        Ok(Some(Jwk {
            kid: kid.map(str::to_owned),
            alg,
            key,
        }))
    }
}

/// Builds signed tokens and key sets for the tests of the callers.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ostena_crypto::assertion::testing::IssuerKey;
    use ostena_crypto::assertion::{Algorithm, EcdsaFormat};

    /// A compact JWS of `claims` (JSON text) signed by `key`.
    pub fn sign(key: &IssuerKey, alg: Algorithm, kid: Option<&str>, claims: &str) -> String {
        let header = match kid {
            Some(kid) => format!(r#"{{"alg":"{}","typ":"JWT","kid":"{kid}"}}"#, alg.jose()),
            None => format!(r#"{{"alg":"{}","typ":"JWT"}}"#, alg.jose()),
        };
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let sig = key.sign(alg, EcdsaFormat::Fixed, input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    /// A JWK set document of `keys` (key, `kid`).
    ///
    /// # Panics
    ///
    /// Never for keys of [`IssuerKey`].
    pub fn jwks(keys: &[(&IssuerKey, &str)]) -> String {
        let entries: Vec<String> = keys
            .iter()
            .map(|(key, kid)| match key.public() {
                ostena_crypto::assertion::PublicKey::P256(point) => format!(
                    r#"{{"kty":"EC","crv":"P-256","use":"sig","kid":"{kid}","x":"{}","y":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(&point[1..33]),
                    URL_SAFE_NO_PAD.encode(&point[33..])
                ),
                ostena_crypto::assertion::PublicKey::Rsa { n, e } => format!(
                    r#"{{"kty":"RSA","use":"sig","kid":"{kid}","n":"{}","e":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(n),
                    URL_SAFE_NO_PAD.encode(e)
                ),
            })
            .collect();
        format!(r#"{{"keys":[{}]}}"#, entries.join(","))
    }
}

#[cfg(test)]
mod tests {
    use ostena_crypto::assertion::testing::IssuerKey;

    use super::testing::{jwks, sign};
    use super::*;

    const ALL: &[Algorithm] = &Algorithm::ALL;

    #[test]
    fn tokens_verify_with_the_right_key_only() {
        let ec = IssuerKey::p256();
        let rsa = IssuerKey::rsa();
        let set = JwkSet::parse(jwks(&[(&ec, "k1"), (&rsa, "k2")]).as_bytes()).unwrap();
        assert_eq!(set.keys().len(), 2);
        let token = sign(&ec, Algorithm::Es256, Some("k1"), r#"{"a":1}"#);
        let jws = Jws::parse(&token).unwrap();
        assert_eq!(jws.typ(), Some("JWT"));
        let (alg, payload) = jws.verify(&set, ALL).unwrap();
        assert_eq!((alg, payload), (Algorithm::Es256, &br#"{"a":1}"#[..]));
        // Without kid: every key of the right family is tried.
        let token = sign(&rsa, Algorithm::Rs256, None, "{}");
        assert!(Jws::parse(&token).unwrap().verify(&set, ALL).is_ok());
        let token = sign(&rsa, Algorithm::Ps256, Some("k2"), "{}");
        assert!(Jws::parse(&token).unwrap().verify(&set, ALL).is_ok());
        // RS256 not admitted: refused before any key is tried.
        let token = sign(&rsa, Algorithm::Rs256, Some("k2"), "{}");
        assert_eq!(
            Jws::parse(&token)
                .unwrap()
                .verify(&set, &[Algorithm::Es256])
                .unwrap_err(),
            JoseError::Algorithm
        );
        // Unknown kid.
        let token = sign(&ec, Algorithm::Es256, Some("k9"), "{}");
        assert_eq!(
            Jws::parse(&token).unwrap().verify(&set, ALL).unwrap_err(),
            JoseError::UnknownKey
        );
        // Signed by another key under a known kid.
        let other = IssuerKey::p256();
        let token = sign(&other, Algorithm::Es256, Some("k1"), "{}");
        assert_eq!(
            Jws::parse(&token).unwrap().verify(&set, ALL).unwrap_err(),
            JoseError::Signature
        );
        // The payload altered after signature.
        let token = sign(&ec, Algorithm::Es256, Some("k1"), r#"{"sub":"a"}"#);
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(r#"{"sub":"b"}"#);
        parts[1] = &forged;
        let forged = parts.join(".");
        assert_eq!(
            Jws::parse(&forged).unwrap().verify(&set, ALL).unwrap_err(),
            JoseError::Signature
        );
    }

    #[test]
    fn dangerous_headers_are_refused() {
        let enc = |s: &str| URL_SAFE_NO_PAD.encode(s);
        let set = JwkSet::default();
        for (header, expected) in [
            (r#"{"alg":"none"}"#, JoseError::Algorithm),
            (r#"{"alg":"HS256"}"#, JoseError::Algorithm),
            (r#"{"alg":"EdDSA"}"#, JoseError::Algorithm),
        ] {
            let token = format!("{}.{}.{}", enc(header), enc("{}"), enc("sig"));
            assert_eq!(
                Jws::parse(&token).unwrap().verify(&set, ALL).unwrap_err(),
                expected
            );
        }
        let crit = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"ES256","crit":["b64"],"b64":false}"#),
            enc("{}"),
            enc("s")
        );
        assert_eq!(Jws::parse(&crit).unwrap_err(), JoseError::Critical);
        for bad in [
            String::new(),
            "a.b".into(),
            "a.b.c.d".into(),
            format!("{}.{}.", enc(r#"{"alg":"ES256"}"#), enc("{}")),
            format!(
                "{}.{}.{}",
                enc(r#"{"alg":"ES256","alg":"none"}"#),
                enc("{}"),
                enc("s")
            ),
            format!("{}.{}.{}", enc(r#"{"alg":1}"#), enc("{}"), enc("s")),
            format!(
                "{}.{}.{}",
                enc(r#"{"alg":"ES256","kid":1}"#),
                enc("{}"),
                enc("s")
            ),
            format!("{}=.{}.{}", enc(r#"{"alg":"ES256"}"#), enc("{}"), enc("s")),
            "x".repeat(MAX_JWS + 1),
        ] {
            assert!(Jws::parse(&bad).is_err(), "{bad:.60}");
        }
    }

    #[test]
    fn key_sets_skip_foreign_keys_and_refuse_malformed_ones() {
        let set = JwkSet::parse(
            br#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA"},
                {"kty":"EC","crv":"P-384","x":"AA","y":"AA"},
                {"kty":"RSA","use":"enc","n":"AA","e":"AQAB"},
                {"kty":"RSA","alg":"RS512","n":"AA","e":"AQAB"}]}"#,
        )
        .unwrap();
        assert_eq!(set.keys(), &[]);
        for bad in [
            &br#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#[..],
            br#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#,
            br#"{"keys":[{"crv":"P-256"}]}"#,
            br#"{"keys":[1]}"#,
            br#"{"keys":{}}"#,
            b"{}",
            br#"{"keys":[],"keys":[]}"#,
        ] {
            assert!(
                JwkSet::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let ec = IssuerKey::p256();
        let doc = jwks(&[(&ec, "k")]).replace(r#""use":"sig""#, r#""use":"sig","alg":"RS256""#);
        assert!(JwkSet::parse(doc.as_bytes()).is_err());
        let many: Vec<String> = (0..=MAX_KEYS)
            .map(|_| r#"{"kty":"oct"}"#.to_owned())
            .collect();
        let doc = format!(r#"{{"keys":[{}]}}"#, many.join(","));
        assert!(JwkSet::parse(doc.as_bytes()).is_err());
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_input_never_panics(input in "\\PC{0,300}", bytes in proptest::collection::vec(0u8.., 0..300)) {
            let _ = Jws::parse(&input);
            let _ = JwkSet::parse(&bytes);
        }
    }
}
