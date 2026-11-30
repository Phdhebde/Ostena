//! Verification of the signatures of identity assertions (ADR-0021,
//! ADR-0009 « Assertions des fournisseurs d'identité »): the ID tokens and
//! logout tokens of the OIDC providers (JWS), the SAML assertions and
//! messages (XML signature) and the WebAuthn assertions.
//!
//! The issuers belong to the customer and often sign in RSA: verification
//! only, never signing, and only these algorithms:
//!
//! - [`Algorithm::Es256`]: ECDSA P-256 / SHA-256, the algorithm of the
//!   guides, preferred everywhere; the signature is `r ‖ s` (JWS, XML
//!   signature 1.1) or DER (WebAuthn), see [`EcdsaFormat`];
//! - [`Algorithm::Rs256`]: RSASSA-PKCS1-v1_5 / SHA-256, modulus of 2048 to
//!   8192 bits — accepted deviation, admitted per issuer by the
//!   configuration;
//! - [`Algorithm::Ps256`]: RSASSA-PSS / SHA-256 (MGF1 SHA-256, salt of 32
//!   bytes), same moduli and same admission as `Rs256`.
//!
//! Neither SHA-1, nor EdDSA, nor RSA below 2048 bits, nor any other curve.
//! The algorithm comes from the configuration of the issuer, never from the
//! assertion alone: the caller checks that the algorithm the assertion
//! names is one the issuer admits, and the key must be of its family.
//!
//! Unlike [`crate::p256`], a high-S ECDSA signature is accepted: the
//! issuers do not normalise `s`, and no decision depends on the uniqueness
//! of a signature (the assertions carry their own identifiers, checked
//! against replay by the core).

use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};

use crate::CryptoError;

/// Smallest RSA modulus accepted, in bits.
pub const RSA_MIN_BITS: usize = 2048;
/// Largest RSA modulus accepted, in bits.
pub const RSA_MAX_BITS: usize = 8192;

/// The signature algorithms of the assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ECDSA P-256 / SHA-256.
    Es256,
    /// RSASSA-PKCS1-v1_5 / SHA-256 (accepted deviation, per issuer).
    Rs256,
    /// RSASSA-PSS / SHA-256 (accepted deviation, per issuer).
    Ps256,
}

impl Algorithm {
    /// Every algorithm, the preferred first.
    pub const ALL: [Self; 3] = [Self::Es256, Self::Rs256, Self::Ps256];

    /// The JOSE name (`ES256`, `RS256`, `PS256`).
    pub const fn jose(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
            Self::Ps256 => "PS256",
        }
    }

    /// The algorithm of a JOSE name; `None` for any other (`none`, `HS256`,
    /// `RS1`, `EdDSA`…).
    pub fn from_jose(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jose() == name)
    }

    /// Whether the algorithm is RSA (an accepted deviation).
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::Rs256 | Self::Ps256)
    }
}

/// The encoding of an ECDSA signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaFormat {
    /// `r ‖ s`, 32 bytes each (JWS, XML signature 1.1).
    Fixed,
    /// DER `SEQUENCE { r INTEGER, s INTEGER }` (WebAuthn).
    Der,
}

/// A public key of an issuer.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// P-256, SEC1 uncompressed point (`0x04 ‖ x ‖ y`), checked on the curve.
    P256([u8; 65]),
    /// RSA: big-endian modulus and exponent, without leading zeros.
    Rsa {
        /// Modulus.
        n: Vec<u8>,
        /// Public exponent.
        e: Vec<u8>,
    },
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::P256(_) => f.write_str("PublicKey::P256"),
            Self::Rsa { n, .. } => write!(f, "PublicKey::Rsa({} bits)", n.len() * 8),
        }
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

impl PublicKey {
    /// A P-256 key from its affine coordinates (32 bytes each).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if a coordinate is not 32 bytes or the
    /// point is not on the curve.
    pub fn p256(x: &[u8], y: &[u8]) -> Result<Self, CryptoError> {
        if x.len() != 32 || y.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        let mut point = [0u8; 65];
        point[0] = 4;
        point[1..33].copy_from_slice(x);
        point[33..].copy_from_slice(y);
        Self::p256_point(&point)
    }

    /// A P-256 key from its SEC1 uncompressed point.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if it is not a point of the curve.
    pub fn p256_point(point: &[u8]) -> Result<Self, CryptoError> {
        let point: [u8; 65] = point.try_into().map_err(|_| CryptoError::InvalidKey)?;
        signature::ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self::P256(point))
    }

    /// An RSA key from its modulus and exponent (big-endian).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for a modulus outside 2048 to 8192 bits,
    /// an even modulus, or an exponent that is even, below 3 or above
    /// 2^33.
    pub fn rsa(n: &[u8], e: &[u8]) -> Result<Self, CryptoError> {
        let n = strip_zeros(n);
        let e = strip_zeros(e);
        // An empty modulus has no bit (and must not underflow).
        let bits =
            (n.len() * 8).saturating_sub(n.first().map_or(8, |b| b.leading_zeros() as usize));
        let odd = |v: &[u8]| v.last().is_some_and(|b| b & 1 == 1);
        let e_ok = !e.is_empty()
            && e.len() <= 5
            && odd(e)
            && (e.len() > 1 || e[0] >= 3)
            && (e.len() < 5 || e[0] <= 1);
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) || !odd(n) || !e_ok {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self::Rsa {
            n: n.to_vec(),
            e: e.to_vec(),
        })
    }

    /// The key of a DER `SubjectPublicKeyInfo` (of an X.509 certificate):
    /// P-256 (`id-ecPublicKey`, `prime256v1`) or RSA (`rsaEncryption`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for any other key or a malformed one.
    pub fn from_spki(der: &[u8]) -> Result<Self, CryptoError> {
        let mut outer = der::Reader::new(der);
        let spki = outer.sequence()?;
        outer.end()?;
        let mut spki = der::Reader::new(spki);
        let algorithm = spki.sequence()?;
        let key = spki.bit_string()?;
        spki.end()?;
        let mut algorithm = der::Reader::new(algorithm);
        let oid = algorithm.oid()?;
        if oid == der::EC_PUBLIC_KEY {
            if algorithm.oid()? != der::PRIME256V1 {
                return Err(CryptoError::InvalidKey);
            }
            algorithm.end()?;
            return Self::p256_point(key);
        }
        if oid == der::RSA_ENCRYPTION {
            // Parameters: NULL.
            algorithm.null()?;
            algorithm.end()?;
            let rsa = der::Reader::new(key).sequence()?;
            let mut rsa = der::Reader::new(rsa);
            let n = rsa.integer()?;
            let e = rsa.integer()?;
            rsa.end()?;
            return Self::rsa(n, e);
        }
        Err(CryptoError::InvalidKey)
    }

    /// The subject key of a DER X.509 certificate. The certificate itself
    /// is not checked: the configuration pins the key (a SAML identity
    /// provider publishes its signing key this way).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for a malformed certificate or a key
    /// that [`PublicKey::from_spki`] refuses.
    pub fn from_certificate(der: &[u8]) -> Result<Self, CryptoError> {
        use crate::pki::der_element;
        let walk = || {
            let (certificate, _) = der_element(der, 0x30)?;
            let (tbs, _) = der_element(certificate, 0x30)?;
            let mut rest = tbs;
            if rest.first() == Some(&0xa0) {
                rest = der_element(rest, 0xa0)?.1;
            }
            for tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
                // serialNumber, signature, issuer, validity, subject
                rest = der_element(rest, tag)?.1;
            }
            let (_, after) = der_element(rest, 0x30)?;
            Some(&rest[..rest.len() - after.len()])
        };
        Self::from_spki(walk().ok_or(CryptoError::InvalidKey)?)
    }

    /// The keys of a PEM text: the subject key of each `CERTIFICATE` block
    /// ([`PublicKey::from_certificate`]) and each `PUBLIC KEY` block.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for an unreadable block or key, or a
    /// text without any.
    pub fn all_from_pem(pem: &[u8]) -> Result<Vec<Self>, CryptoError> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
        let mut keys = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| CryptoError::InvalidKey)?;
            keys.push(Self::from_certificate(&certificate)?);
        }
        for spki in SubjectPublicKeyInfoDer::pem_slice_iter(pem) {
            let spki = spki.map_err(|_| CryptoError::InvalidKey)?;
            keys.push(Self::from_spki(&spki)?);
        }
        if keys.is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(keys)
    }

    /// Whether the key belongs to the family of `algorithm`.
    pub fn fits(&self, algorithm: Algorithm) -> bool {
        matches!(
            (self, algorithm),
            (Self::P256(_), Algorithm::Es256)
                | (Self::Rsa { .. }, Algorithm::Rs256 | Algorithm::Ps256)
        )
    }
}

/// Verifies `signature` over `message` with `key` and `algorithm`
/// (`format` applies to ECDSA only).
///
/// # Errors
///
/// [`CryptoError::InvalidKey`] if the key does not fit the algorithm,
/// [`CryptoError::BadSignature`] if the signature does not verify.
pub fn verify(
    key: &PublicKey,
    algorithm: Algorithm,
    format: EcdsaFormat,
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match (key, algorithm) {
        (PublicKey::P256(point), Algorithm::Es256) => {
            let params = match format {
                EcdsaFormat::Fixed => &ECDSA_P256_SHA256_FIXED,
                EcdsaFormat::Der => &ECDSA_P256_SHA256_ASN1,
            };
            UnparsedPublicKey::new(params, point)
                .verify(message, signature)
                .map_err(|_| CryptoError::BadSignature)
        }
        (PublicKey::Rsa { n, e }, Algorithm::Rs256 | Algorithm::Ps256) => {
            let params = if algorithm == Algorithm::Rs256 {
                &RSA_PKCS1_2048_8192_SHA256
            } else {
                &RSA_PSS_2048_8192_SHA256
            };
            RsaPublicKeyComponents { n, e }
                .verify(params, message, signature)
                .map_err(|_| CryptoError::BadSignature)
        }
        _ => Err(CryptoError::InvalidKey),
    }
}

/// A minimal DER reader for `SubjectPublicKeyInfo`: definite lengths,
/// one-byte tags, nothing else.
mod der {
    use crate::CryptoError;

    pub(super) const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub(super) const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub(super) const RSA_ENCRYPTION: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    pub(super) struct Reader<'a>(&'a [u8]);

    impl<'a> Reader<'a> {
        pub(super) fn new(bytes: &'a [u8]) -> Self {
            Self(bytes)
        }

        fn take(&mut self, tag: u8) -> Result<&'a [u8], CryptoError> {
            let bad = || CryptoError::InvalidKey;
            let (&t, rest) = self.0.split_first().ok_or_else(bad)?;
            let (&first, rest) = rest.split_first().ok_or_else(bad)?;
            if t != tag {
                return Err(bad());
            }
            let (len, rest) = if first < 0x80 {
                (usize::from(first), rest)
            } else {
                let count = usize::from(first & 0x7f);
                if count == 0 || count > 3 || rest.len() < count {
                    return Err(bad());
                }
                let (bytes, rest) = rest.split_at(count);
                if bytes[0] == 0 {
                    return Err(bad());
                }
                let len = bytes.iter().fold(0usize, |l, b| (l << 8) | usize::from(*b));
                if len < 0x80 {
                    return Err(bad());
                }
                (len, rest)
            };
            if rest.len() < len {
                return Err(bad());
            }
            let (value, rest) = rest.split_at(len);
            self.0 = rest;
            Ok(value)
        }

        pub(super) fn sequence(&mut self) -> Result<&'a [u8], CryptoError> {
            self.take(0x30)
        }

        pub(super) fn oid(&mut self) -> Result<&'a [u8], CryptoError> {
            self.take(0x06)
        }

        pub(super) fn null(&mut self) -> Result<(), CryptoError> {
            if self.take(0x05)?.is_empty() {
                Ok(())
            } else {
                Err(CryptoError::InvalidKey)
            }
        }

        pub(super) fn integer(&mut self) -> Result<&'a [u8], CryptoError> {
            let value = self.take(0x02)?;
            // Positive only.
            match value.first() {
                Some(b) if b & 0x80 == 0 => Ok(value),
                _ => Err(CryptoError::InvalidKey),
            }
        }

        pub(super) fn bit_string(&mut self) -> Result<&'a [u8], CryptoError> {
            match self.take(0x03)?.split_first() {
                Some((0, key)) => Ok(key),
                _ => Err(CryptoError::InvalidKey),
            }
        }

        pub(super) fn end(&self) -> Result<(), CryptoError> {
            if self.0.is_empty() {
                Ok(())
            } else {
                Err(CryptoError::InvalidKey)
            }
        }
    }
}

/// Signing issuers for the tests of the callers (an IdP, an
/// authenticator). Never in a release binary (feature `testing`).
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
        RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaKeyPair,
    };

    use super::{Algorithm, EcdsaFormat, PublicKey};

    /// A test issuer key.
    pub enum IssuerKey {
        /// P-256.
        P256(EcdsaKeyPair, EcdsaKeyPair),
        /// RSA.
        Rsa(RsaKeyPair),
    }

    impl IssuerKey {
        /// A fresh P-256 key.
        ///
        /// # Panics
        ///
        /// If the generator fails (tests only).
        #[expect(clippy::expect_used)]
        pub fn p256() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("P-256 key");
            let fixed = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                .expect("P-256 key");
            let der = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .expect("P-256 key");
            Self::P256(fixed, der)
        }

        /// A fresh RSA key of 2048 bits.
        ///
        /// # Panics
        ///
        /// If the generator fails (tests only).
        #[expect(clippy::expect_used)]
        pub fn rsa() -> Self {
            Self::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key"))
        }

        /// The public key.
        ///
        /// # Panics
        ///
        /// Never for a key of this module.
        #[expect(clippy::expect_used)]
        pub fn public(&self) -> PublicKey {
            match self {
                Self::P256(pair, _) => {
                    PublicKey::p256_point(pair.public_key().as_ref()).expect("P-256 point")
                }
                Self::Rsa(_) => PublicKey::from_spki(&self.spki()).expect("RSA key"),
            }
        }

        /// The `PUBLIC KEY` PEM block of the public key.
        pub fn public_pem(&self) -> String {
            use base64::Engine;
            let text = base64::engine::general_purpose::STANDARD.encode(self.spki());
            let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
            for line in text.as_bytes().chunks(64) {
                pem.push_str(&String::from_utf8_lossy(line));
                pem.push('\n');
            }
            pem.push_str("-----END PUBLIC KEY-----\n");
            pem
        }

        /// The DER `SubjectPublicKeyInfo` of the public key.
        ///
        /// # Panics
        ///
        /// Never for a key of this module.
        #[expect(clippy::expect_used)]
        pub fn spki(&self) -> Vec<u8> {
            match self {
                Self::P256(pair, _) => {
                    let point = pair.public_key().as_ref();
                    let mut der = vec![
                        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
                        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
                        0x42, 0x00,
                    ];
                    der.extend_from_slice(point);
                    der
                }
                Self::Rsa(pair) => pair.public_key().as_der().expect("SPKI").as_ref().to_vec(),
            }
        }

        /// Signs `message` with `algorithm` (`format` for ECDSA).
        ///
        /// # Panics
        ///
        /// If the key does not fit the algorithm (tests only).
        #[expect(clippy::expect_used, clippy::panic)]
        pub fn sign(&self, algorithm: Algorithm, format: EcdsaFormat, message: &[u8]) -> Vec<u8> {
            let rng = SystemRandom::new();
            match (self, algorithm) {
                (Self::P256(fixed, der), Algorithm::Es256) => {
                    let pair = if format == EcdsaFormat::Fixed {
                        fixed
                    } else {
                        der
                    };
                    pair.sign(&rng, message)
                        .expect("signature")
                        .as_ref()
                        .to_vec()
                }
                (Self::Rsa(pair), Algorithm::Rs256 | Algorithm::Ps256) => {
                    let padding = if algorithm == Algorithm::Rs256 {
                        &RSA_PKCS1_SHA256
                    } else {
                        &RSA_PSS_SHA256
                    };
                    let mut out = vec![0; pair.public_modulus_len()];
                    pair.sign(padding, &rng, message, &mut out)
                        .expect("signature");
                    out
                }
                _ => panic!("key and algorithm do not fit"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::IssuerKey;
    use super::*;

    #[test]
    fn empty_or_zero_rsa_parts_are_refused() {
        for n in [&[][..], &[0, 0][..]] {
            assert!(PublicKey::rsa(n, &[1, 0, 1]).is_err());
        }
        assert!(PublicKey::rsa(&[0xff; 256], &[]).is_err());
    }

    #[test]
    fn keys_of_certificates_and_pem_blocks() {
        let ca = crate::tls::target::testing::TargetCa::new("idp").unwrap();
        let from_cert = PublicKey::from_certificate(&ca.certificate).unwrap();
        assert!(matches!(from_cert, PublicKey::P256(_)));
        let key = IssuerKey::rsa();
        let pem = format!(
            "{}{}",
            crate::pki::pem_certificate(&ca.certificate),
            key.public_pem()
        );
        let keys = PublicKey::all_from_pem(pem.as_bytes()).unwrap();
        assert_eq!(keys, [from_cert, key.public()]);
        assert!(PublicKey::all_from_pem(b"nothing").is_err());
        assert!(PublicKey::from_certificate(&ca.certificate[..40]).is_err());
        let mut trailing = ca.certificate.to_vec();
        trailing[1] ^= 0x01;
        assert!(PublicKey::from_certificate(&trailing).is_err());
    }

    #[test]
    fn jose_names() {
        for a in Algorithm::ALL {
            assert_eq!(Algorithm::from_jose(a.jose()), Some(a));
        }
        for bad in ["none", "HS256", "RS1", "EdDSA", "ES384", "es256", ""] {
            assert_eq!(Algorithm::from_jose(bad), None, "{bad}");
        }
        assert!(!Algorithm::Es256.is_rsa());
        assert!(Algorithm::Rs256.is_rsa() && Algorithm::Ps256.is_rsa());
    }

    #[test]
    fn signatures_verify_and_alterations_are_refused() {
        let ec = IssuerKey::p256();
        let rsa = IssuerKey::rsa();
        let cases = [
            (&ec, Algorithm::Es256, EcdsaFormat::Fixed),
            (&ec, Algorithm::Es256, EcdsaFormat::Der),
            (&rsa, Algorithm::Rs256, EcdsaFormat::Fixed),
            (&rsa, Algorithm::Ps256, EcdsaFormat::Fixed),
        ];
        for (key, alg, format) in cases {
            let public = key.public();
            assert!(public.fits(alg));
            let sig = key.sign(alg, format, b"message");
            verify(&public, alg, format, b"message", &sig).unwrap();
            assert_eq!(
                verify(&public, alg, format, b"messagf", &sig),
                Err(CryptoError::BadSignature)
            );
            let mut bad = sig.clone();
            bad[5] ^= 1;
            assert!(verify(&public, alg, format, b"message", &bad).is_err());
            // From the SPKI too.
            let from_spki = PublicKey::from_spki(&key.spki()).unwrap();
            assert_eq!(from_spki, public);
        }
        // A key of another family, an algorithm of another family.
        let sig = rsa.sign(Algorithm::Rs256, EcdsaFormat::Fixed, b"m");
        assert_eq!(
            verify(
                &ec.public(),
                Algorithm::Rs256,
                EcdsaFormat::Fixed,
                b"m",
                &sig
            ),
            Err(CryptoError::InvalidKey)
        );
        // PKCS#1 v1.5 and PSS are not interchangeable.
        assert!(
            verify(
                &rsa.public(),
                Algorithm::Ps256,
                EcdsaFormat::Fixed,
                b"m",
                &sig
            )
            .is_err()
        );
        // The DER and fixed forms neither.
        let sig = ec.sign(Algorithm::Es256, EcdsaFormat::Der, b"m");
        assert!(
            verify(
                &ec.public(),
                Algorithm::Es256,
                EcdsaFormat::Fixed,
                b"m",
                &sig
            )
            .is_err()
        );
    }

    #[test]
    fn rsa_keys_outside_the_profile_are_refused() {
        let e = [1, 0, 1];
        let n2048 = {
            let mut n = vec![0xc5; 256];
            n[255] |= 1;
            n
        };
        assert!(PublicKey::rsa(&n2048, &e).is_ok());
        // Leading zeros do not count.
        let mut padded = vec![0, 0];
        padded.extend_from_slice(&n2048);
        assert_eq!(
            PublicKey::rsa(&padded, &e).unwrap(),
            PublicKey::rsa(&n2048, &e).unwrap()
        );
        // 2047 bits.
        let mut short = n2048.clone();
        short[0] = 0x7f;
        assert!(PublicKey::rsa(&short, &e).is_err());
        assert!(PublicKey::rsa(&n2048[1..], &e).is_err());
        // Above 8192 bits.
        let mut long = vec![0xc5; 1025];
        long[1024] |= 1;
        assert!(PublicKey::rsa(&long, &e).is_err());
        // Even modulus, bad exponents.
        let mut even = n2048.clone();
        even[255] &= 0xfe;
        assert!(PublicKey::rsa(&even, &e).is_err());
        for bad in [&[][..], &[1], &[2], &[1, 0, 0], &[3, 0, 0, 0, 0, 1]] {
            assert!(PublicKey::rsa(&n2048, bad).is_err(), "{bad:?}");
        }
        assert!(PublicKey::rsa(&n2048, &[3]).is_ok());
    }

    #[test]
    fn p256_points_are_checked() {
        let ec = IssuerKey::p256().public();
        let PublicKey::P256(point) = ec else {
            panic!("P-256")
        };
        assert!(PublicKey::p256(&point[1..33], &point[33..]).is_ok());
        let mut off = point;
        off[64] ^= 1;
        assert!(PublicKey::p256_point(&off).is_err());
        assert!(PublicKey::p256(&point[1..32], &point[33..]).is_err());
    }

    #[test]
    fn foreign_spki_are_refused() {
        // P-384 (secp384r1).
        let mut p384 = vec![
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ];
        p384.extend_from_slice(&[4; 97]);
        assert!(PublicKey::from_spki(&p384).is_err());
        // Ed25519.
        let mut ed = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        ed.extend_from_slice(&[7; 32]);
        assert!(PublicKey::from_spki(&ed).is_err());
        // Trailing bytes, truncation.
        let mut spki = IssuerKey::p256().spki();
        spki.push(0);
        assert!(PublicKey::from_spki(&spki).is_err());
        spki.truncate(40);
        assert!(PublicKey::from_spki(&spki).is_err());
        assert!(PublicKey::from_spki(&[]).is_err());
    }
}
