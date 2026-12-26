//! X.509 issuance for the tunnel (ADR-0008, ADR-0009), ECDSA P-256 / SHA-256,
//! with separate roles:
//!
//! - the **root**, kept offline, signs the issuing CA and the core server
//!   certificate during a ceremony, and those of the relays of a pair of
//!   core nodes (ADR-0041); the agents pin it;
//! - the **issuing CA**, online on the core, signs agent certificates only:
//!   client authentication only, no sub-CA (`pathLen 0`), and name
//!   constraints that exclude every DNS name and IP address, so that it cannot
//!   produce a valid server certificate. RFC 5280 URI name constraints only
//!   apply to URIs with a host, which `urn:` names do not have: the
//!   restriction to `urn:ostena:` names is enforced here and by the core
//!   registry.
//!
//! An agent or server certificate is issued for a public key generated where
//! it is used: private keys never travel. The core identifies an agent by the
//! SHA-256 of its certificate ([`crate::tls::fingerprint`]).

use ostena_common::secret::SecretBytes;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber,
    SignatureAlgorithm,
};
use time::OffsetDateTime;

use crate::p256;
use crate::tls::{CertificateDer, TrustAnchor};

/// PKI errors, coarse on purpose.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkiError {
    /// Validity bounds out of range or inverted.
    #[error("période de validité invalide")]
    Validity,
    /// A name is not a valid DNS name, IP address or Ostena URN part.
    #[error("nom de certificat invalide : {0}")]
    Name(String),
    /// Key generation, loading or signature failed.
    #[error("échec de l'émission du certificat")]
    Issuance,
}

/// Validity period, in Unix seconds (`not_after` included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// Start.
    pub not_before: u64,
    /// End.
    pub not_after: u64,
}

impl Validity {
    fn apply(self, params: &mut CertificateParams) -> Result<(), PkiError> {
        let at = |t: u64| {
            i64::try_from(t)
                .ok()
                .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
                .ok_or(PkiError::Validity)
        };
        if self.not_after <= self.not_before {
            return Err(PkiError::Validity);
        }
        params.not_before = at(self.not_before)?;
        params.not_after = at(self.not_after)?;
        Ok(())
    }
}

/// A P-256 public key, as rcgen expects it.
struct P256PublicKey([u8; p256::PUBLIC_KEY_LEN]);

impl PublicKeyData for P256PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn random_serial() -> Result<SerialNumber, PkiError> {
    let mut bytes = crate::rand::array::<16>().map_err(|_| PkiError::Issuance)?;
    // Positive and non-zero, as RFC 5280 requires.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

fn named(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params
}

fn root_params(common_name: &str) -> CertificateParams {
    let mut params = named(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

pub(crate) fn issuing_params(common_name: &str) -> CertificateParams {
    let mut params = named(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: Vec::new(),
        excluded_subtrees: vec![
            // The empty DNS constraint matches every DNS name.
            GeneralSubtree::DnsName(String::new()),
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    params
}

/// The listener authority (ADR-0028): server certificates of the native
/// listeners of the agents, DNS names only, under `permitted` DNS subtrees
/// when given; no IP address.
pub(crate) fn listener_params(common_name: &str, permitted: &[String]) -> CertificateParams {
    let mut params = named(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted
            .iter()
            .map(|d| GeneralSubtree::DnsName(d.clone()))
            .collect(),
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    params
}

/// The publisher of the `.rdp` files (ADR-0028): an end entity, digital
/// signature and code signing.
pub(crate) fn rdp_publisher_params(common_name: &str) -> CertificateParams {
    let mut params = named(common_name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    params
}

fn load_key(pkcs8: &SecretBytes) -> Result<KeyPair, PkiError> {
    // SECRET-EXPOSURE: the CA key is loaded by rcgen to sign certificates.
    #[expect(clippy::disallowed_methods)]
    let key = KeyPair::try_from(pkcs8.expose_secret()).map_err(|_| PkiError::Issuance)?;
    if key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
        return Err(PkiError::Issuance);
    }
    Ok(key)
}

fn sign(
    mut params: CertificateParams,
    validity: Validity,
    public_key: &p256::VerifyingKey,
    issuer: &Issuer<'_, &KeyPair>,
) -> Result<CertificateDer<'static>, PkiError> {
    validity.apply(&mut params)?;
    params.serial_number = Some(random_serial()?);
    let cert = params
        .signed_by(&P256PublicKey(public_key.to_bytes()), issuer)
        .map_err(|_| PkiError::Issuance)?;
    Ok(cert.der().clone())
}

/// A self-signed certificate of the P-256 key `pkcs8`, digital signature
/// only: the container in which a SAML provider takes the key that signs
/// the requests of the core (ADR-0021). No authority: the provider pins the
/// key it carries.
///
/// # Errors
///
/// [`PkiError::Issuance`] for a key that is not ECDSA P-256,
/// [`PkiError::Validity`] for an invalid validity.
pub fn self_signed_signing(
    pkcs8: &SecretBytes,
    common_name: &str,
    validity: Validity,
) -> Result<CertificateDer<'static>, PkiError> {
    self_signed(
        &load_key(pkcs8)?,
        KeyUsagePurpose::DigitalSignature,
        common_name,
        validity,
    )
}

/// A self-signed end entity certificate of `key`, for `usage` only.
pub(crate) fn self_signed(
    key: &impl rcgen::SigningKey,
    usage: KeyUsagePurpose,
    common_name: &str,
    validity: Validity,
) -> Result<CertificateDer<'static>, PkiError> {
    let mut params = named(common_name);
    params.key_usages = vec![usage];
    validity.apply(&mut params)?;
    params.serial_number = Some(random_serial()?);
    Ok(params
        .self_signed(key)
        .map_err(|_| PkiError::Issuance)?
        .der()
        .clone())
}

/// The offline root. No `Debug`, no `Clone`.
pub struct RootAuthority {
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
}

impl RootAuthority {
    /// Generates the root key and its self-signed certificate.
    ///
    /// # Errors
    ///
    /// [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn generate(common_name: &str, validity: Validity) -> Result<Self, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| PkiError::Issuance)?;
        let mut params = root_params(common_name);
        validity.apply(&mut params)?;
        params.serial_number = Some(random_serial()?);
        let certificate = params
            .self_signed(&key)
            .map_err(|_| PkiError::Issuance)?
            .der()
            .clone();
        Ok(Self {
            params,
            key,
            certificate,
        })
    }

    /// Reloads the root from its common name, PKCS#8 key and certificate.
    ///
    /// # Errors
    ///
    /// [`PkiError::Issuance`] if the key is not ECDSA P-256.
    pub fn from_parts(
        common_name: &str,
        pkcs8: &SecretBytes,
        certificate: CertificateDer<'static>,
    ) -> Result<Self, PkiError> {
        Ok(Self {
            params: root_params(common_name),
            key: load_key(pkcs8)?,
            certificate,
        })
    }

    /// The PKCS#8 encoding of the root key, to be sealed.
    pub fn key_pkcs8(&self) -> SecretBytes {
        SecretBytes::from(self.key.serialize_der())
    }

    /// The root certificate, pinned by the agents.
    pub fn trust_anchor(&self) -> TrustAnchor {
        TrustAnchor::from_der(self.certificate.clone())
    }

    /// The root certificate in PEM.
    pub fn certificate_pem(&self) -> String {
        pem_certificate(&self.certificate)
    }

    fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key)
    }

    /// Signs the issuing CA certificate for `public_key` (generated on the
    /// core): agent certificates only, see the module documentation.
    ///
    /// # Errors
    ///
    /// [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn sign_issuing(
        &self,
        public_key: &p256::VerifyingKey,
        common_name: &str,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        sign(
            issuing_params(common_name),
            validity,
            public_key,
            &self.issuer(),
        )
    }

    /// Signs the listener authority certificate for `public_key`
    /// (generated on the core): server certificates of the native RDP
    /// listeners only (ADR-0028), DNS names under `permitted` when given.
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`] for a permitted domain that is not a DNS name,
    /// [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn sign_listener(
        &self,
        public_key: &p256::VerifyingKey,
        common_name: &str,
        permitted: &[String],
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        for domain in permitted {
            san(domain)?;
        }
        sign(
            listener_params(common_name, permitted),
            validity,
            public_key,
            &self.issuer(),
        )
    }

    /// Signs the certificate of the publisher of the `.rdp` files for
    /// `public_key` (generated on the core, ADR-0028): digital signature
    /// and code signing only, no name, no authority. The workstations
    /// declare it as a trusted publisher.
    ///
    /// # Errors
    ///
    /// [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn sign_rdp_publisher(
        &self,
        public_key: &p256::VerifyingKey,
        common_name: &str,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        sign(
            rdp_publisher_params(common_name),
            validity,
            public_key,
            &self.issuer(),
        )
    }

    /// Tests: the publisher certificate of an RSA key (PKCS#1 public key).
    #[cfg(test)]
    pub(crate) fn sign_rdp_publisher_rsa(
        &self,
        pkcs1: &[u8],
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        struct Rsa<'a>(&'a [u8]);
        impl PublicKeyData for Rsa<'_> {
            fn der_bytes(&self) -> &[u8] {
                self.0
            }
            fn algorithm(&self) -> &'static SignatureAlgorithm {
                &rcgen::PKCS_RSA_SHA256
            }
        }
        let mut params = rdp_publisher_params("Test RSA publisher");
        validity.apply(&mut params)?;
        params.serial_number = Some(random_serial()?);
        let cert = params
            .signed_by(&Rsa(pkcs1), &self.issuer())
            .map_err(|_| PkiError::Issuance)?;
        Ok(cert.der().clone())
    }

    /// Signs the core server certificate for `public_key` (generated on the
    /// core) and `names` (DNS names or IP addresses): server authentication
    /// only.
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`], [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn sign_server(
        &self,
        public_key: &p256::VerifyingKey,
        names: &[&str],
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let first = names
            .first()
            .ok_or_else(|| PkiError::Name("aucun nom".into()))?;
        let mut params = named(first);
        params.subject_alt_names = names.iter().map(|n| san(n)).collect::<Result<_, _>>()?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        sign(params, validity, public_key, &self.issuer())
    }

    /// Signs the certificate of the relay of a core node (`ostena pair
    /// run`, ADR-0041) for `public_key`, generated on that node: client and
    /// server authentication, since each relay plays both, under a name that
    /// only a relay asks for ([`pair_name`]).
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`], [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn sign_pair(
        &self,
        public_key: &p256::VerifyingKey,
        node: &str,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let name = pair_name(node)?;
        let mut params = named(&format!("ostena-pair {node}"));
        params.subject_alt_names = vec![san(&name)?];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        sign(params, validity, public_key, &self.issuer())
    }
}

/// Suffix of the name carried by the certificate of a core node of a pair:
/// a reserved domain (RFC 2606), that no agent, browser or workstation can
/// be configured to reach. The certificate is signed by the root, which the
/// agents pin: with a name of the core, it could pass for the core.
const PAIR_SUFFIX: &str = ".pair.ostena.invalid";

/// Whether `node` can name a node of a pair (ADR-0041): one DNS label in
/// lower case, 1 to 40 letters, digits and dashes, no dash at either end.
pub fn is_pair_node(node: &str) -> bool {
    (1..=40).contains(&node.len())
        && !node.starts_with('-')
        && !node.ends_with('-')
        && node
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The name in the certificate of the pair node `node`.
///
/// # Errors
///
/// [`PkiError::Name`] unless [`is_pair_node`].
pub fn pair_name(node: &str) -> Result<String, PkiError> {
    if is_pair_node(node) {
        Ok(format!("{node}{PAIR_SUFFIX}"))
    } else {
        Err(PkiError::Name(node.escape_debug().to_string()))
    }
}

/// The online issuing CA: agent certificates only. No `Debug`, no `Clone`.
pub struct IssuingAuthority {
    common_name: String,
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
}

impl IssuingAuthority {
    /// Loads the issuing CA from its common name, PKCS#8 key and the
    /// certificate the root signed.
    ///
    /// # Errors
    ///
    /// [`PkiError::Issuance`] if the key is not ECDSA P-256.
    pub fn from_parts(
        common_name: &str,
        pkcs8: &SecretBytes,
        certificate: CertificateDer<'static>,
    ) -> Result<Self, PkiError> {
        Ok(Self {
            common_name: common_name.to_owned(),
            params: issuing_params(common_name),
            key: load_key(pkcs8)?,
            certificate,
        })
    }

    /// Loads the issuing CA from its PKCS#8 key and the certificate the root
    /// signed: the common name is read from the certificate, and the key must
    /// be the one it certifies.
    ///
    /// # Errors
    ///
    /// [`PkiError::Issuance`] if the certificate cannot be read, the key is
    /// not ECDSA P-256, or it is not the certified key.
    pub fn from_certificate(
        pkcs8: &SecretBytes,
        certificate: CertificateDer<'static>,
    ) -> Result<Self, PkiError> {
        let subject = certificate_subject(&certificate).ok_or(PkiError::Issuance)?;
        let key = p256::SigningKey::from_pkcs8(pkcs8).map_err(|_| PkiError::Issuance)?;
        if subject.public_key != key.verifying_key().to_bytes() {
            return Err(PkiError::Issuance);
        }
        Self::from_parts(&subject.common_name, pkcs8, certificate)
    }

    /// Its common name.
    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    /// The issuing CA certificate: the core trusts agent certificates that
    /// chain to it.
    pub fn trust_anchor(&self) -> TrustAnchor {
        TrustAnchor::from_der(self.certificate.clone())
    }

    /// Issues an agent certificate for `public_key`, bound to its gateway
    /// group: SAN URIs `urn:ostena:gateway-group:<group>` and
    /// `urn:ostena:agent:<agent>`, client authentication only.
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`] unless both identifiers are made of lowercase
    /// letters, digits and dashes (UUIDs), [`PkiError::Validity`] or
    /// [`PkiError::Issuance`].
    pub fn issue_agent(
        &self,
        public_key: &p256::VerifyingKey,
        gateway_group: &str,
        agent: &str,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let urn_part = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !urn_part(gateway_group) || !urn_part(agent) {
            return Err(PkiError::Name(format!("{gateway_group} / {agent}")));
        }
        let uri = |s: String| {
            s.try_into()
                .map(SanType::URI)
                .map_err(|_| PkiError::Name(String::new()))
        };
        let mut params = named(&format!("ostena-agent {agent}"));
        params.subject_alt_names = vec![
            uri(format!("urn:ostena:gateway-group:{gateway_group}"))?,
            uri(format!("urn:ostena:agent:{agent}"))?,
        ];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        sign(
            params,
            validity,
            public_key,
            &Issuer::from_params(&self.params, &self.key),
        )
    }
}

/// The online listener authority of the core (ADR-0028): server
/// certificates of the native listeners of the agents, DNS names only. No
/// `Debug`, no `Clone`.
pub struct ListenerAuthority {
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
}

impl ListenerAuthority {
    /// Loads the authority from its PKCS#8 key and the certificate the root
    /// signed; the key must be the one it certifies.
    ///
    /// # Errors
    ///
    /// [`PkiError::Issuance`] if the certificate cannot be read, the key is
    /// not ECDSA P-256, or it is not the certified key.
    pub fn from_certificate(
        pkcs8: &SecretBytes,
        certificate: CertificateDer<'static>,
    ) -> Result<Self, PkiError> {
        let subject = certificate_subject(&certificate).ok_or(PkiError::Issuance)?;
        let signing = p256::SigningKey::from_pkcs8(pkcs8).map_err(|_| PkiError::Issuance)?;
        if subject.public_key != signing.verifying_key().to_bytes() {
            return Err(PkiError::Issuance);
        }
        Ok(Self {
            params: listener_params(&subject.common_name, &[]),
            key: load_key(pkcs8)?,
            certificate,
        })
    }

    /// The authority certificate in PEM, sent after each listener
    /// certificate.
    pub fn certificate_pem(&self) -> String {
        pem_certificate(&self.certificate)
    }

    /// Issues a listener certificate for `public_key` (generated on the
    /// agent) and `names` (DNS names, no IP address): server authentication
    /// only.
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`], [`PkiError::Validity`] or [`PkiError::Issuance`].
    pub fn issue_listener(
        &self,
        public_key: &p256::VerifyingKey,
        names: &[&str],
        validity: Validity,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let first = names
            .first()
            .ok_or_else(|| PkiError::Name("aucun nom".into()))?;
        let mut params = named(first);
        params.subject_alt_names = names
            .iter()
            .map(|n| match san(n)? {
                SanType::DnsName(d) => Ok(SanType::DnsName(d)),
                _ => Err(PkiError::Name((*n).to_owned())),
            })
            .collect::<Result<_, _>>()?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        sign(
            params,
            validity,
            public_key,
            &Issuer::from_params(&self.params, &self.key),
        )
    }
}

fn san(name: &str) -> Result<SanType, PkiError> {
    if let Ok(ip) = name.parse() {
        return Ok(SanType::IpAddress(ip));
    }
    // A wildcard in the leftmost label only, over a name of two labels at
    // least: the public hosts of the web applications (`*.<apps_domain>`,
    // ADR-0030), which the verifier matches on one label.
    let checked = match name.strip_prefix("*.") {
        Some(rest) if rest.contains('.') && !rest.contains('*') => rest,
        Some(_) => return Err(PkiError::Name(name.to_owned())),
        None => name,
    };
    // The same DNS name rules as the verifier, stricter than an IA5String.
    match crate::tls::ServerName::try_from(checked) {
        Ok(crate::tls::ServerName::DnsName(_)) => name
            .to_owned()
            .try_into()
            .map(SanType::DnsName)
            .map_err(|_| PkiError::Name(name.to_owned())),
        _ => Err(PkiError::Name(name.to_owned())),
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    // base64 output is ASCII, so every 64-byte chunk is valid UTF-8.
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// A certificate in PEM.
pub fn pem_certificate(certificate: &CertificateDer<'_>) -> String {
    pem("CERTIFICATE", certificate)
}

/// A PKCS#8 private key in PEM (`PRIVATE KEY`), still a secret.
pub fn pem_private_key(pkcs8: &SecretBytes) -> SecretBytes {
    // SECRET-EXPOSURE: encoded into a new secret, written to a 0600 file.
    #[expect(clippy::disallowed_methods)]
    let text = pem("PRIVATE KEY", pkcs8.expose_secret());
    SecretBytes::from(text.into_bytes())
}

/// Reads back a P-256 key written by [`pem_private_key`].
///
/// # Errors
///
/// [`PkiError::Issuance`] unless it is a PEM PKCS#8 ECDSA P-256 key.
pub fn signing_key_from_pem(pem_text: &SecretBytes) -> Result<p256::SigningKey, PkiError> {
    p256::SigningKey::from_pkcs8(&pkcs8_from_pem(pem_text)?).map_err(|_| PkiError::Issuance)
}

/// Decodes a PEM PKCS#8 private key (as written by [`pem_private_key`]).
///
/// # Errors
///
/// [`PkiError::Issuance`] unless it is a PEM PKCS#8 document.
pub fn pkcs8_from_pem(pem_text: &SecretBytes) -> Result<SecretBytes, PkiError> {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::pem::PemObject;
    // SECRET-EXPOSURE: the PEM document is decoded into a PKCS#8 secret.
    #[expect(clippy::disallowed_methods)]
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem_text.expose_secret())
        .map_err(|_| PkiError::Issuance)?;
    Ok(SecretBytes::from(der.secret_pkcs8_der().to_vec()))
}

/// First line of a public key file.
const PUBLIC_KEY_HEADER: &str = "ostena-p256-public-key-v1";

/// A P-256 public key file: a header line, then the uncompressed SEC1 key in
/// base64url. Moved from the core to the ceremony workstation and back.
pub fn encode_public_key(key: &p256::VerifyingKey) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_bytes());
    format!("{PUBLIC_KEY_HEADER}\n{body}\n")
}

/// Reads a public key file written by [`encode_public_key`].
///
/// # Errors
///
/// [`PkiError::Name`] for another format, [`PkiError::Issuance`] for a key
/// that is not on the curve.
pub fn decode_public_key(text: &str) -> Result<p256::VerifyingKey, PkiError> {
    use base64::Engine;
    let mut lines = text.lines();
    if lines.next() != Some(PUBLIC_KEY_HEADER) {
        return Err(PkiError::Name(
            "fichier de clé publique Ostena attendu".into(),
        ));
    }
    let raw = lines
        .next()
        .and_then(|b| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b.trim())
                .ok()
        })
        .ok_or_else(|| PkiError::Name("clé publique illisible".into()))?;
    let bytes: [u8; p256::PUBLIC_KEY_LEN] = raw
        .try_into()
        .map_err(|_| PkiError::Name("clé publique de taille inattendue".into()))?;
    p256::VerifyingKey::from_bytes(&bytes).map_err(|_| PkiError::Issuance)
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub mod vault;

/// Validity of a DER certificate, in Unix seconds: `(not_before, not_after)`.
///
/// A minimal DER walk to `tbsCertificate.validity` (RFC 5280 section 4.1),
/// for the agent to schedule the renewal of its own certificate. It reads
/// lengths and tags strictly and returns `None` on anything unexpected; it
/// does not verify the certificate.
pub fn certificate_validity(der: &[u8]) -> Option<(u64, u64)> {
    let (certificate, _) = der_element(der, 0x30)?;
    let (tbs, _) = der_element(certificate, 0x30)?;
    // Optional [0] EXPLICIT version.
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest, 0xa0)?.1;
    }
    let (_, rest) = der_element(rest, 0x02)?; // serialNumber
    let (_, rest) = der_element(rest, 0x30)?; // signature
    let (_, rest) = der_element(rest, 0x30)?; // issuer
    let (validity, _) = der_element(rest, 0x30)?;
    let (not_before, after) = der_time(validity)?;
    let (not_after, _) = der_time(after)?;
    Some((not_before, not_after))
}

/// The DNS names a client may give to reach the server of `certificate`;
/// none if it cannot be read.
pub fn dns_names(certificate: &CertificateDer<'_>) -> Vec<String> {
    webpki::EndEntityCert::try_from(certificate)
        .map(|c| c.valid_dns_names().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The subject common name and the P-256 public key of a certificate.
struct Subject {
    common_name: String,
    public_key: [u8; p256::PUBLIC_KEY_LEN],
}

/// Reads `tbsCertificate.subject` (its common name, `UTF8String` or
/// `PrintableString`) and `subjectPublicKeyInfo` (an uncompressed P-256 point),
/// with the same strict walk as [`certificate_validity`].
fn certificate_subject(der: &[u8]) -> Option<Subject> {
    const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    let (certificate, _) = der_element(der, 0x30)?;
    let (tbs, _) = der_element(certificate, 0x30)?;
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest, 0xa0)?.1;
    }
    let (_, rest) = der_element(rest, 0x02)?; // serialNumber
    let (_, rest) = der_element(rest, 0x30)?; // signature
    let (_, rest) = der_element(rest, 0x30)?; // issuer
    let (_, rest) = der_element(rest, 0x30)?; // validity
    let (mut names, rest) = der_element(rest, 0x30)?; // subject
    let mut common_name = None;
    while !names.is_empty() {
        let (set, next) = der_element(names, 0x31)?;
        names = next;
        let (attribute, _) = der_element(set, 0x30)?;
        let (oid, value) = der_element(attribute, 0x06)?;
        if oid == COMMON_NAME {
            let text = der_element(value, 0x0c)
                .or_else(|| der_element(value, 0x13))?
                .0;
            common_name = Some(std::str::from_utf8(text).ok()?.to_owned());
        }
    }
    let (spki, _) = der_element(rest, 0x30)?;
    let (_, spki) = der_element(spki, 0x30)?; // algorithm
    let (bits, _) = der_element(spki, 0x03)?;
    // No unused bits, then the point.
    let (&0, point) = bits.split_first()? else {
        return None;
    };
    Some(Subject {
        common_name: common_name?,
        public_key: point.try_into().ok()?,
    })
}

/// `(content, rest)` of the element at the start of `input` with `tag`.
pub(crate) fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, input) = input.split_first()?;
    if first != tag {
        return None;
    }
    let (&len0, mut input) = input.split_first()?;
    let len = if len0 < 0x80 {
        usize::from(len0)
    } else {
        let count = usize::from(len0 & 0x7f);
        if count == 0 || count > 4 || input.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[..count] {
            len = len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        input = &input[count..];
        len
    };
    (input.len() >= len).then(|| input.split_at(len))
}

/// A `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`), in
/// Unix seconds, and what follows it.
fn der_time(input: &[u8]) -> Option<(u64, &[u8])> {
    let (tag, (text, rest)) = match input.first()? {
        0x17 => (0x17, der_element(input, 0x17)?),
        0x18 => (0x18, der_element(input, 0x18)?),
        _ => return None,
    };
    let (year, text) = if tag == 0x17 {
        let yy = digits(text.get(..2)?)?;
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, text.get(2..)?)
    } else {
        (digits(text.get(..4)?)?, text.get(4..)?)
    };
    if text.len() != 11 || text[10] != b'Z' {
        return None;
    }
    let month = digits(&text[0..2])?;
    let day = digits(&text[2..4])?;
    let hour = digits(&text[4..6])?;
    let minute = digits(&text[6..8])?;
    let second = digits(&text[8..10])?;
    let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
    let date =
        time::Date::from_calendar_date(i32::try_from(year).ok()?, month, u8::try_from(day).ok()?)
            .ok()?;
    let time = time::Time::from_hms(
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    )
    .ok()?;
    let at = time::PrimitiveDateTime::new(date, time)
        .assume_utc()
        .unix_timestamp();
    Some((u64::try_from(at).ok()?, rest))
}

fn digits(text: &[u8]) -> Option<u32> {
    text.iter().try_fold(0u32, |acc, b| {
        b.is_ascii_digit().then(|| acc * 10 + u32::from(b - b'0'))
    })
}
