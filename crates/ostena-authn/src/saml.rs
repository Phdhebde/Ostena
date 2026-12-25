//! SAML 2.0 for the portal (ADR-0021, sources fédérées): the response of
//! the *Web Browser SSO* profile, the logout request of the identity
//! provider, and the messages the core sends (HTTP-Redirect binding).
//!
//! The XML signature is checked without signature wrapping: the
//! `Signature` must be a direct child of the element it signs, its only
//! `Reference` must name that element by its `ID`, every `ID` of the
//! document is unique, the transforms are exactly *enveloped-signature*
//! then exclusive canonicalization, the digest is SHA-256, and the key is
//! the one of the configuration, never the `KeyInfo` of the message. What
//! is read afterwards is read in the verified element only.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ostena_crypto::assertion::{self, EcdsaFormat, PublicKey};

use crate::Algorithm;
use crate::xml::{self, Element, XmlError};

/// The SAML assertion namespace.
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// The SAML protocol namespace.
pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// The XML signature namespace.
pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(crate) const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub(crate) const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub(crate) const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub(crate) const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub(crate) const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// Longest `SAMLResponse` or `SAMLRequest` form field, in base64.
pub const MAX_MESSAGE: usize = 4 * xml::MAX_XML / 3 + 4;

/// Why a SAML message is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SamlError {
    /// Not base64, not XML, not the expected message.
    #[error("message SAML mal formé : {0}")]
    Malformed(&'static str),
    /// The XML parser refused it.
    #[error("XML refusé : {0}")]
    Xml(#[from] XmlError),
    /// No valid signature by a configured key and an admitted algorithm.
    #[error("signature XML refusée : {0}")]
    Signature(&'static str),
    /// The provider answered an error status.
    #[error("statut SAML : {0}")]
    Status(String),
    /// Issuer, audience, recipient, destination or validity refused.
    #[error("assertion refusée : {0}")]
    Claims(&'static str),
}

/// The SAML signature algorithm of `algorithm`.
pub fn signature_method(algorithm: Algorithm) -> Option<&'static str> {
    match algorithm {
        Algorithm::Es256 => Some(ECDSA_SHA256),
        Algorithm::Rs256 => Some(RSA_SHA256),
        Algorithm::Ps256 => None,
    }
}

/// What the checks of a provider need.
#[derive(Debug, Clone)]
pub struct Rules<'a> {
    /// The entity ID of the provider (`Issuer`).
    pub idp_entity_id: &'a str,
    /// The entity ID of the core (`Audience`).
    pub sp_entity_id: &'a str,
    /// The assertion consumer service of the core (`Destination`,
    /// `Recipient`).
    pub acs_url: &'a str,
    /// The single logout service of the core (`Destination` of a logout
    /// request).
    pub slo_url: &'a str,
    /// The signing keys of the provider.
    pub keys: &'a [PublicKey],
    /// The admitted signature algorithms.
    pub algorithms: &'a [Algorithm],
    /// Clock tolerance, seconds.
    pub skew_secs: u64,
    /// The attribute of the login name; `None`: the `NameID`.
    pub username_attribute: Option<&'a str>,
    /// The attribute of the display name.
    pub display_attribute: Option<&'a str>,
    /// The attribute of the groups.
    pub groups_attribute: Option<&'a str>,
}

/// An accepted assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The algorithm of the signature that covered it.
    pub algorithm: Algorithm,
    /// The `ID` of the assertion, for the replay check.
    pub id: String,
    /// The `InResponseTo` of the response, if any (unsolicited without).
    pub in_response_to: Option<String>,
    /// The `NameID`.
    pub name_id: String,
    /// The login name: the attribute of the rules, or the `NameID`.
    pub username: Option<String>,
    /// The display name, if given.
    pub display_name: Option<String>,
    /// The groups, if given.
    pub groups: Vec<String>,
    /// The `SessionIndex` of the authentication, if any.
    pub session_index: Option<String>,
    /// The `AuthnContextClassRef`, if any.
    pub authn_context: Option<String>,
    /// The `AuthnInstant` of the authentication, Unix seconds, if any.
    pub authn_instant: Option<u64>,
    /// End of validity of the assertion, Unix seconds.
    pub expires_at: u64,
}

/// A logout request of the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    /// Its `ID` (replay check, `InResponseTo` of the answer).
    pub id: String,
    /// The `NameID` whose sessions end.
    pub name_id: String,
    /// The sessions at the provider, if named.
    pub session_indexes: Vec<String>,
    /// End of validity, Unix seconds.
    pub expires_at: u64,
}

/// Decodes a base64 form field (line breaks admitted) into XML.
///
/// # Errors
///
/// [`SamlError::Malformed`].
pub fn decode_field(field: &str) -> Result<Vec<u8>, SamlError> {
    if field.len() > MAX_MESSAGE {
        return Err(SamlError::Malformed("message trop long"));
    }
    let compact: String = field.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD
        .decode(compact)
        .map_err(|_| SamlError::Malformed("base64 invalide"))
}

/// An `xs:dateTime` in UTC (`Z`), fractions ignored: Unix seconds.
pub fn parse_instant(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = text.get(r)?;
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())?
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    if b[16] != b':' || *b.last()? != b'Z' {
        return None;
    }
    let tail = &text[19..text.len() - 1];
    if !(tail.is_empty()
        || (tail.starts_with('.')
            && tail[1..].bytes().all(|c| c.is_ascii_digit())
            && tail.len() > 1))
    {
        return None;
    }
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from the civil date (proleptic Gregorian).
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// An `xs:dateTime` of `unix` seconds, in UTC.
pub fn format_instant(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(0);
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

pub(crate) fn malformed(what: &'static str) -> SamlError {
    SamlError::Malformed(what)
}

/// The prefixes of the `InclusiveNamespaces` child of `transform`, if any.
fn inclusive(transform: &Element) -> Result<Vec<&str>, SamlError> {
    let mut found = transform
        .elements()
        .filter(|e| e.is(EXC_C14N, "InclusiveNamespaces"));
    let list = match (found.next(), found.next()) {
        (None, _) => return Ok(Vec::new()),
        (Some(e), None) => e.attribute("PrefixList").unwrap_or(""),
        (Some(_), Some(_)) => return Err(malformed("InclusiveNamespaces en double")),
    };
    if transform.elements().count() != 1 {
        return Err(malformed("transformation inattendue"));
    }
    Ok(list.split_ascii_whitespace().collect())
}

/// Every `ID` of the document is unique: a second element of the same
/// `ID` is how a signature is wrapped around another content.
pub(crate) fn unique_ids(root: &Element) -> Result<(), SamlError> {
    let mut ids: Vec<&str> = root
        .descendants()
        .into_iter()
        .filter_map(|e| e.attribute("ID"))
        .collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() == total {
        Ok(())
    } else {
        Err(SamlError::Signature("ID en double dans le document"))
    }
}

/// Checks the enveloped signature of `element`, if it has one: `None` if
/// it is not signed, the algorithm if the signature is valid.
///
/// # Errors
///
/// [`SamlError::Signature`] for a signature present and refused.
pub fn verify_enveloped(
    element: &Element,
    keys: &[PublicKey],
    algorithms: &[Algorithm],
) -> Result<Option<Algorithm>, SamlError> {
    let mut signatures = element.children_named(DSIG_NS, "Signature");
    let signature = match (signatures.next(), signatures.next()) {
        (None, _) => return Ok(None),
        (Some(s), None) => s,
        (Some(_), Some(_)) => return Err(SamlError::Signature("plusieurs signatures")),
    };
    let refused = SamlError::Signature;
    let id = element
        .attribute("ID")
        .ok_or(refused("élément signé sans ID"))?;
    let mut parts = signature.elements();
    let (Some(signed_info), Some(value)) = (parts.next(), parts.next()) else {
        return Err(refused("signature incomplète"));
    };
    if !signed_info.is(DSIG_NS, "SignedInfo")
        || !value.is(DSIG_NS, "SignatureValue")
        || parts.any(|e| !e.is(DSIG_NS, "KeyInfo"))
    {
        return Err(refused("structure de signature inattendue"));
    }
    let mut info = signed_info.elements();
    let (Some(c14n), Some(method), Some(reference), None) =
        (info.next(), info.next(), info.next(), info.next())
    else {
        return Err(refused("SignedInfo : une seule référence attendue"));
    };
    if !c14n.is(DSIG_NS, "CanonicalizationMethod") || c14n.attribute("Algorithm") != Some(EXC_C14N)
    {
        return Err(refused("canonicalisation autre qu'exclusive"));
    }
    let info_prefixes = inclusive(c14n)?;
    let algorithm = match (
        method.is(DSIG_NS, "SignatureMethod"),
        method.attribute("Algorithm"),
    ) {
        (true, Some(RSA_SHA256)) => Algorithm::Rs256,
        (true, Some(ECDSA_SHA256)) => Algorithm::Es256,
        _ => return Err(refused("algorithme de signature inconnu")),
    };
    if !algorithms.contains(&algorithm) {
        return Err(refused("algorithme de signature non admis"));
    }
    if !reference.is(DSIG_NS, "Reference")
        || reference.attribute("URI").and_then(|u| u.strip_prefix('#')) != Some(id)
    {
        return Err(refused("la référence ne désigne pas l'élément signé"));
    }
    let mut r = reference.elements();
    let (Some(transforms), Some(digest_method), Some(digest_value), None) =
        (r.next(), r.next(), r.next(), r.next())
    else {
        return Err(refused("référence incomplète"));
    };
    let mut t = transforms.children_named(DSIG_NS, "Transform");
    let (Some(first), Some(second), None) = (t.next(), t.next(), t.next()) else {
        return Err(refused(
            "transformations : enveloped-signature puis exc-c14n",
        ));
    };
    if !transforms.is(DSIG_NS, "Transforms")
        || transforms.elements().count() != 2
        || first.attribute("Algorithm") != Some(ENVELOPED)
        || first.elements().next().is_some()
        || second.attribute("Algorithm") != Some(EXC_C14N)
    {
        return Err(refused(
            "transformations : enveloped-signature puis exc-c14n",
        ));
    }
    let prefixes = inclusive(second)?;
    if !digest_method.is(DSIG_NS, "DigestMethod")
        || digest_method.attribute("Algorithm") != Some(SHA256)
        || !digest_value.is(DSIG_NS, "DigestValue")
    {
        return Err(refused("empreinte autre que SHA-256"));
    }
    let base64 = |e: &Element| {
        let text = e.text().unwrap_or_default();
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        STANDARD
            .decode(compact)
            .map_err(|_| refused("base64 invalide"))
    };
    let expected = base64(digest_value)?;
    let digest =
        ostena_crypto::sha256::digest(&xml::canonicalize(element, Some(signature), &prefixes));
    if expected != digest {
        return Err(refused("empreinte de l'élément signé fausse"));
    }
    let signed = xml::canonicalize(signed_info, None, &info_prefixes);
    let value = base64(value)?;
    let valid = keys
        .iter()
        .filter(|k| k.fits(algorithm))
        .any(|k| assertion::verify(k, algorithm, EcdsaFormat::Fixed, &signed, &value).is_ok());
    if valid {
        Ok(Some(algorithm))
    } else {
        Err(refused("signature invalide ou clé inconnue"))
    }
}

pub(crate) fn text_of(e: Option<&Element>) -> Option<String> {
    e.and_then(Element::text).map(|t| t.trim().to_owned())
}

fn check_issuer(e: &Element, rules: &Rules<'_>, required: bool) -> Result<(), SamlError> {
    match e.only(ASSERTION_NS, "Issuer") {
        Some(i) if text_of(Some(i)).as_deref() == Some(rules.idp_entity_id) => Ok(()),
        None if !required && e.children_named(ASSERTION_NS, "Issuer").next().is_none() => Ok(()),
        _ => Err(SamlError::Claims("émetteur inattendu")),
    }
}

pub(crate) fn instant(e: &Element, name: &str) -> Result<Option<u64>, SamlError> {
    e.attribute(name)
        .map(|t| parse_instant(t).ok_or(malformed("date invalide")))
        .transpose()
}

/// Checks a `Response` (base64-decoded) at `now`.
///
/// # Errors
///
/// [`SamlError`].
pub fn validate_response(
    bytes: &[u8],
    rules: &Rules<'_>,
    now: u64,
) -> Result<Assertion, SamlError> {
    let root = xml::parse(bytes)?;
    if !root.is(PROTOCOL_NS, "Response") || root.attribute("Version") != Some("2.0") {
        return Err(malformed("Response SAML 2.0 attendue"));
    }
    unique_ids(&root)?;
    if root
        .attribute("Destination")
        .is_some_and(|d| d != rules.acs_url)
    {
        return Err(SamlError::Claims("destination inattendue"));
    }
    check_issuer(&root, rules, false)?;
    let status = root
        .only(PROTOCOL_NS, "Status")
        .and_then(|s| s.only(PROTOCOL_NS, "StatusCode"))
        .and_then(|c| c.attribute("Value"))
        .ok_or(malformed("statut absent"))?;
    if status != SUCCESS {
        return Err(SamlError::Status(status.chars().take(128).collect()));
    }
    if root
        .elements()
        .any(|e| e.is(ASSERTION_NS, "EncryptedAssertion"))
    {
        return Err(malformed("assertion chiffrée non prise en charge"));
    }
    let assertion = root
        .only(ASSERTION_NS, "Assertion")
        .ok_or(malformed("une seule assertion attendue"))?;
    let by_response = verify_enveloped(&root, rules.keys, rules.algorithms)?;
    let by_assertion = verify_enveloped(assertion, rules.keys, rules.algorithms)?;
    let algorithm = by_assertion.or(by_response).ok_or(SamlError::Signature(
        "ni la réponse ni l'assertion ne sont signées",
    ))?;
    let in_response_to = root.attribute("InResponseTo").map(str::to_owned);
    read_assertion(assertion, rules, now, algorithm, in_response_to)
}

fn read_assertion(
    a: &Element,
    rules: &Rules<'_>,
    now: u64,
    algorithm: Algorithm,
    in_response_to: Option<String>,
) -> Result<Assertion, SamlError> {
    let skew = rules.skew_secs;
    if a.attribute("Version") != Some("2.0") {
        return Err(malformed("assertion SAML 2.0 attendue"));
    }
    let id = a.attribute("ID").ok_or(malformed("assertion sans ID"))?;
    check_issuer(a, rules, true)?;
    let subject = a
        .only(ASSERTION_NS, "Subject")
        .ok_or(malformed("sujet absent"))?;
    let name_id = text_of(subject.only(ASSERTION_NS, "NameID"))
        .filter(|n| (1..=255).contains(&n.len()) && !n.chars().any(char::is_control))
        .ok_or(malformed("NameID absent ou invalide"))?;
    // A bearer confirmation for this core, still valid.
    let confirmed = subject
        .children_named(ASSERTION_NS, "SubjectConfirmation")
        .filter(|c| c.attribute("Method") == Some(BEARER))
        .filter_map(|c| c.only(ASSERTION_NS, "SubjectConfirmationData"))
        .any(|d| {
            d.attribute("Recipient") == Some(rules.acs_url)
                && instant(d, "NotOnOrAfter")
                    .ok()
                    .flatten()
                    .is_some_and(|t| now < t.saturating_add(skew))
                && instant(d, "NotBefore")
                    .ok()
                    .flatten()
                    .is_none_or(|t| t <= now.saturating_add(skew))
                && d.attribute("InResponseTo") == in_response_to.as_deref()
        });
    if !confirmed {
        return Err(SamlError::Claims(
            "confirmation du sujet refusée (destinataire, échéance, requête)",
        ));
    }
    let conditions = a
        .only(ASSERTION_NS, "Conditions")
        .ok_or(malformed("conditions absentes"))?;
    let not_after = instant(conditions, "NotOnOrAfter")?.ok_or(malformed("NotOnOrAfter absent"))?;
    if instant(conditions, "NotBefore")?.is_some_and(|t| t > now.saturating_add(skew))
        || now >= not_after.saturating_add(skew)
    {
        return Err(SamlError::Claims(
            "assertion hors de sa période de validité",
        ));
    }
    let restrictions: Vec<&Element> = conditions
        .children_named(ASSERTION_NS, "AudienceRestriction")
        .collect();
    let audience_ok = !restrictions.is_empty()
        && restrictions.iter().all(|r| {
            r.children_named(ASSERTION_NS, "Audience")
                .any(|au| text_of(Some(au)).as_deref() == Some(rules.sp_entity_id))
        });
    if !audience_ok {
        return Err(SamlError::Claims("audience inattendue"));
    }
    let authn = a.only(ASSERTION_NS, "AuthnStatement");
    let session_index = authn
        .and_then(|s| s.attribute("SessionIndex"))
        .filter(|s| (1..=256).contains(&s.len()) && !s.chars().any(char::is_control))
        .map(str::to_owned);
    let authn_instant = match authn {
        Some(s) => instant(s, "AuthnInstant")?,
        None => None,
    };
    let authn_context = text_of(
        authn
            .and_then(|s| s.only(ASSERTION_NS, "AuthnContext"))
            .and_then(|c| c.only(ASSERTION_NS, "AuthnContextClassRef")),
    );
    let values = |name: Option<&str>| -> Vec<String> {
        let Some(name) = name else {
            return Vec::new();
        };
        a.children_named(ASSERTION_NS, "AttributeStatement")
            .flat_map(|s| s.children_named(ASSERTION_NS, "Attribute"))
            .filter(|at| at.attribute("Name") == Some(name))
            .flat_map(|at| at.children_named(ASSERTION_NS, "AttributeValue"))
            .filter_map(|v| text_of(Some(v)))
            .filter(|v| (1..=256).contains(&v.len()) && !v.chars().any(char::is_control))
            .take(512)
            .collect()
    };
    let username = match rules.username_attribute {
        Some(_) => values(rules.username_attribute).into_iter().next(),
        None => Some(name_id.clone()),
    };
    Ok(Assertion {
        algorithm,
        id: id.to_owned(),
        in_response_to,
        name_id,
        username,
        display_name: values(rules.display_attribute).into_iter().next(),
        groups: values(rules.groups_attribute),
        session_index,
        authn_instant,
        authn_context,
        expires_at: not_after,
    })
}

/// The kind of a SAML message received by the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// A `Response` (Web Browser SSO).
    Response,
    /// A `LogoutRequest` of the provider.
    LogoutRequest,
    /// A `LogoutResponse` of the provider, to a request of the core.
    LogoutResponse,
}

/// The kind and the `Issuer` of a message, before any check: the
/// `Issuer` designates the provider whose keys and rules then apply. Not
/// a proof of anything.
///
/// # Errors
///
/// [`SamlError`] for a document that is not one of the three messages, or
/// has no `Issuer`.
pub fn peek(bytes: &[u8]) -> Result<(MessageKind, String), SamlError> {
    let root = xml::parse(bytes)?;
    let kind = if root.is(PROTOCOL_NS, "Response") {
        MessageKind::Response
    } else if root.is(PROTOCOL_NS, "LogoutRequest") {
        MessageKind::LogoutRequest
    } else if root.is(PROTOCOL_NS, "LogoutResponse") {
        MessageKind::LogoutResponse
    } else {
        return Err(malformed("message SAML inattendu"));
    };
    let issuer = text_of(root.only(ASSERTION_NS, "Issuer"))
        .or_else(|| {
            // A response may name its issuer in its assertion only.
            root.only(ASSERTION_NS, "Assertion")
                .and_then(|a| text_of(a.only(ASSERTION_NS, "Issuer")))
        })
        .map(|i| i.trim().to_owned())
        .filter(|i| !i.is_empty())
        .ok_or(malformed("Issuer absent"))?;
    Ok((kind, issuer))
}

/// Checks a `LogoutRequest` of the provider (base64-decoded, signed in the
/// message: HTTP-POST binding) at `now`.
///
/// # Errors
///
/// [`SamlError`].
pub fn validate_logout_request(
    bytes: &[u8],
    rules: &Rules<'_>,
    now: u64,
) -> Result<LogoutRequest, SamlError> {
    let root = xml::parse(bytes)?;
    if !root.is(PROTOCOL_NS, "LogoutRequest") || root.attribute("Version") != Some("2.0") {
        return Err(malformed("LogoutRequest SAML 2.0 attendue"));
    }
    unique_ids(&root)?;
    verify_enveloped(&root, rules.keys, rules.algorithms)?
        .ok_or(SamlError::Signature("demande de déconnexion non signée"))?;
    check_issuer(&root, rules, true)?;
    // A request signed for another service provider of the same identity
    // provider names that one: refused here (PT-M3-02).
    if root
        .attribute("Destination")
        .is_some_and(|d| d != rules.slo_url)
    {
        return Err(SamlError::Claims("destination inattendue"));
    }
    let id = root.attribute("ID").ok_or(malformed("demande sans ID"))?;
    let issued = instant(&root, "IssueInstant")?.ok_or(malformed("IssueInstant absent"))?;
    let expires_at = match instant(&root, "NotOnOrAfter")? {
        Some(t) => t,
        None => issued.saturating_add(600),
    };
    if issued > now.saturating_add(rules.skew_secs)
        || now >= expires_at.saturating_add(rules.skew_secs)
    {
        return Err(SamlError::Claims("demande hors de sa période de validité"));
    }
    let name_id = text_of(root.only(ASSERTION_NS, "NameID"))
        .filter(|n| (1..=255).contains(&n.len()))
        .ok_or(malformed("NameID absent"))?;
    let session_indexes = root
        .children_named(PROTOCOL_NS, "SessionIndex")
        .filter_map(|s| text_of(Some(s)))
        .take(16)
        .collect();
    Ok(LogoutRequest {
        id: id.to_owned(),
        name_id,
        session_indexes,
        expires_at,
    })
}

pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// The `AuthnRequest` of the core; `force_authn` asks the provider to
/// authenticate the user again, whatever its own session (re-authentication).
pub fn authn_request(
    id: &str,
    now: u64,
    sp_entity_id: &str,
    acs_url: &str,
    destination: &str,
    force_authn: bool,
) -> String {
    let force = if force_authn {
        r#" ForceAuthn="true""#
    } else {
        ""
    };
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"{force}><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/></samlp:AuthnRequest>"#,
        escape(id),
        format_instant(now),
        escape(destination),
        escape(acs_url),
        escape(sp_entity_id),
    )
}

/// The `LogoutRequest` of the core for the session `session_index` of
/// `name_id`.
pub fn logout_request(
    id: &str,
    now: u64,
    sp_entity_id: &str,
    destination: &str,
    name_id: &str,
    session_index: Option<&str>,
) -> String {
    let index = session_index.map_or_else(String::new, |s| {
        format!("<samlp:SessionIndex>{}</samlp:SessionIndex>", escape(s))
    });
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}"><saml:Issuer>{}</saml:Issuer><saml:NameID>{}</saml:NameID>{index}</samlp:LogoutRequest>"#,
        escape(id),
        format_instant(now),
        escape(destination),
        escape(sp_entity_id),
        escape(name_id),
    )
}

/// The `LogoutResponse` of the core to the request `in_response_to`.
pub fn logout_response(
    id: &str,
    now: u64,
    sp_entity_id: &str,
    destination: &str,
    in_response_to: &str,
) -> String {
    format!(
        r#"<samlp:LogoutResponse xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" InResponseTo="{}"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status></samlp:LogoutResponse>"#,
        escape(id),
        format_instant(now),
        escape(destination),
        escape(in_response_to),
        escape(sp_entity_id),
    )
}

/// DEFLATE (RFC 1951) in stored blocks: what the HTTP-Redirect binding
/// requires, without a compressor.
pub fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 65_535 * 5 + 5);
    let mut chunks = data.chunks(65_535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let len = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// The `SigAlg` of the requests that the core signs: ECDSA P-256 with
/// SHA-256 (RFC 4051), the signature being `r‖s` (64 bytes).
pub const SIG_ALG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

/// The HTTP-Redirect URL of `message` (`SAMLRequest` or `SAMLResponse`) to
/// `endpoint`, unsigned.
pub fn redirect_url(
    endpoint: &str,
    field: &str,
    message: &str,
    relay_state: Option<&str>,
) -> String {
    let encoded = STANDARD.encode(deflate_stored(message.as_bytes()));
    let mut fields = vec![(field, encoded.as_str())];
    if let Some(r) = relay_state {
        fields.push(("RelayState", r));
    }
    crate::form::url(endpoint, &fields)
}

/// The HTTP-Redirect URL of `message` to `endpoint`, signed with `key`
/// (SAML bindings, 3.4.4.1): the signed octets are the query
/// `field=…[&RelayState=…]&SigAlg=…`, URL-encoded as sent, and the
/// signature (`r‖s`, base64) follows in `Signature`.
///
/// # Errors
///
/// When the signature fails ([`CryptoError`](ostena_crypto::CryptoError)).
pub fn signed_redirect_url(
    endpoint: &str,
    field: &str,
    message: &str,
    relay_state: Option<&str>,
    key: &ostena_crypto::p256::SigningKey,
) -> Result<String, ostena_crypto::CryptoError> {
    let encoded = STANDARD.encode(deflate_stored(message.as_bytes()));
    let mut fields = vec![(field, encoded.as_str())];
    if let Some(r) = relay_state {
        fields.push(("RelayState", r));
    }
    fields.push(("SigAlg", SIG_ALG_ECDSA_SHA256));
    let signed = crate::form::body(&fields);
    let signature = STANDARD.encode(key.sign(signed.as_bytes())?.to_bytes());
    let mut out = String::with_capacity(endpoint.len() + signed.len() + 128);
    out.push_str(endpoint);
    out.push(if endpoint.contains('?') { '&' } else { '?' });
    out.push_str(&signed);
    out.push_str("&Signature=");
    crate::form::encode_into(&mut out, &signature);
    Ok(out)
}

/// Test messages (tests and feature `testing` only): responses signed as
/// a provider signs them.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use ostena_crypto::assertion::EcdsaFormat;
    use ostena_crypto::assertion::testing::IssuerKey;

    use super::{ASSERTION_NS, DSIG_NS, PROTOCOL_NS, format_instant, signature_method};
    use crate::Algorithm;
    use crate::xml;

    /// Signs the element of `ID` `id` in `document` (enveloped signature
    /// inserted after its `Issuer`, or as its first child).
    ///
    /// # Panics
    ///
    /// On a document that is not well formed (tests only).
    #[expect(clippy::unwrap_used)]
    pub fn sign(document: &str, id: &str, key: &IssuerKey, algorithm: Algorithm) -> String {
        let root = xml::parse(document.as_bytes()).unwrap();
        let target = root
            .descendants()
            .into_iter()
            .find(|e| e.attribute("ID") == Some(id))
            .unwrap();
        let digest = STANDARD.encode(ostena_crypto::sha256::digest(&xml::canonicalize(
            target,
            None,
            &[],
        )));
        let method = signature_method(algorithm).unwrap();
        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="{DSIG_NS}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{method}"></ds:SignatureMethod><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let value =
            STANDARD.encode(key.sign(algorithm, EcdsaFormat::Fixed, signed_info.as_bytes()));
        let signature = format!(
            r#"<ds:Signature xmlns:ds="{DSIG_NS}">{signed_info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>"#
        );
        // Inserted after the Issuer of the element, else as its first child.
        let open = document.find(&format!("ID=\"{id}\"")).unwrap();
        let after_open = open + document[open..].find('>').unwrap() + 1;
        let issuer_end = document[after_open..]
            .find("</saml:Issuer>")
            .filter(|p| !document[after_open..after_open + p].contains("<saml:Assertion"))
            .map(|p| after_open + p + "</saml:Issuer>".len());
        let at = issuer_end.unwrap_or(after_open);
        format!("{}{signature}{}", &document[..at], &document[at..])
    }

    /// An unsigned response for `request` (`None`: unsolicited) of the
    /// user `name_id`, valid at `now`.
    #[expect(clippy::too_many_arguments)]
    pub fn response(
        idp: &str,
        sp: &str,
        acs: &str,
        request: Option<&str>,
        name_id: &str,
        attributes: &str,
        now: u64,
        authn_context: &str,
    ) -> String {
        let irt = request.map_or_else(String::new, |r| format!(" InResponseTo=\"{r}\""));
        let issued = format_instant(now);
        let end = format_instant(now + 300);
        format!(
            r#"<samlp:Response xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="_resp1" Version="2.0" IssueInstant="{issued}" Destination="{acs}"{irt}><saml:Issuer>{idp}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert1" Version="2.0" IssueInstant="{issued}"><saml:Issuer>{idp}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{acs}" NotOnOrAfter="{end}"{irt}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{issued}" NotOnOrAfter="{end}"><saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{issued}" SessionIndex="_session1"><saml:AuthnContext><saml:AuthnContextClassRef>{authn_context}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion></samlp:Response>"#
        )
    }

    /// An attribute with its values.
    pub fn attribute(name: &str, values: &[&str]) -> String {
        let values = values.iter().fold(String::new(), |mut out, v| {
            out.push_str("<saml:AttributeValue>");
            out.push_str(v);
            out.push_str("</saml:AttributeValue>");
            out
        });
        format!(r#"<saml:Attribute Name="{name}">{values}</saml:Attribute>"#)
    }

    /// An unsigned logout request of the provider.
    pub fn logout_request(
        idp: &str,
        id: &str,
        name_id: &str,
        session: Option<&str>,
        now: u64,
    ) -> String {
        let index = session.map_or_else(String::new, |s| {
            format!("<samlp:SessionIndex>{s}</samlp:SessionIndex>")
        });
        format!(
            r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{id}" Version="2.0" IssueInstant="{}"><saml:Issuer>{idp}</saml:Issuer><saml:NameID>{name_id}</saml:NameID>{index}</samlp:LogoutRequest>"#,
            format_instant(now)
        )
    }
}

#[cfg(test)]
mod tests {
    use ostena_crypto::assertion::testing::IssuerKey;

    use super::testing::{attribute, logout_request, response, sign};
    use super::*;

    const IDP: &str = "https://idp.test/saml";
    const SP: &str = "https://core.test/api/v1/sso/saml/metadata";
    const ACS: &str = "https://core.test/api/v1/sso/saml/acs";
    const SLO: &str = "https://core.test/api/v1/sso/saml/slo";
    const NOW: u64 = 1_800_000_000;

    fn rules<'a>(keys: &'a [PublicKey], algorithms: &'a [Algorithm]) -> Rules<'a> {
        Rules {
            idp_entity_id: IDP,
            sp_entity_id: SP,
            acs_url: ACS,
            slo_url: SLO,
            keys,
            algorithms,
            skew_secs: 60,
            username_attribute: Some("upn"),
            display_attribute: Some("displayName"),
            groups_attribute: Some("groups"),
        }
    }

    fn unsigned(request: Option<&str>) -> String {
        let attrs = attribute("upn", &["jdupont@corp.example"])
            + &attribute("displayName", &["Jean Dupont"])
            + &attribute("groups", &["admins", "users"]);
        response(IDP, SP, ACS, request, "nid-1", &attrs, NOW, "urn:mfa")
    }

    #[test]
    fn instants() {
        assert_eq!(
            parse_instant("2027-01-15T08:00:00.123Z"),
            parse_instant("2027-01-15T08:00:00Z")
        );
        assert_eq!(parse_instant(&format_instant(NOW)), Some(NOW));
        assert_eq!(format_instant(0), "1970-01-01T00:00:00Z");
        assert_eq!(parse_instant("2000-02-29T12:34:56Z"), Some(951_827_696));
        for bad in [
            "2027-01-15T08:00:00",
            "2027-13-01T00:00:00Z",
            "2027-01-15 08:00:00Z",
            "x",
            "2027-01-15T08:00:00.Z",
            "2027-01-15T08:00:00+01:00",
        ] {
            assert_eq!(parse_instant(bad), None, "{bad}");
        }
    }

    #[test]
    fn signed_assertions_and_responses_are_accepted() {
        let key = IssuerKey::p256();
        let keys = [key.public()];
        let algs = [Algorithm::Es256];
        for target in ["_assert1", "_resp1"] {
            let doc = sign(&unsigned(Some("_req1")), target, &key, Algorithm::Es256);
            assert_eq!(
                peek(doc.as_bytes()).unwrap(),
                (MessageKind::Response, IDP.to_owned())
            );
            let a = validate_response(doc.as_bytes(), &rules(&keys, &algs), NOW).unwrap();
            assert_eq!(a.name_id, "nid-1");
            assert_eq!(a.username.as_deref(), Some("jdupont@corp.example"));
            assert_eq!(a.display_name.as_deref(), Some("Jean Dupont"));
            assert_eq!(a.groups, ["admins", "users"]);
            assert_eq!(a.in_response_to.as_deref(), Some("_req1"));
            assert_eq!(a.session_index.as_deref(), Some("_session1"));
            assert!(a.authn_instant.is_some());
            assert_eq!(a.authn_context.as_deref(), Some("urn:mfa"));
            assert_eq!(a.id, "_assert1");
            assert_eq!(a.expires_at, NOW + 300);
        }
        let rsa = IssuerKey::rsa();
        let doc = sign(&unsigned(None), "_assert1", &rsa, Algorithm::Rs256);
        let keys = [rsa.public()];
        assert!(validate_response(doc.as_bytes(), &rules(&keys, &[Algorithm::Rs256]), NOW).is_ok());
        assert_eq!(
            validate_response(doc.as_bytes(), &rules(&keys, &algs), NOW),
            Err(SamlError::Signature("algorithme de signature non admis"))
        );
    }

    #[test]
    fn wrapping_alteration_and_claims_are_refused() {
        let key = IssuerKey::p256();
        let keys = [key.public()];
        let algs = [Algorithm::Es256];
        let r = rules(&keys, &algs);
        let good = sign(&unsigned(Some("_req1")), "_assert1", &key, Algorithm::Es256);
        let check = |doc: &str| validate_response(doc.as_bytes(), &r, NOW);
        assert!(check(&good).is_ok());
        // Unsigned, signed by another key, altered content.
        assert!(matches!(
            check(&unsigned(None)),
            Err(SamlError::Signature(_))
        ));
        let other = sign(
            &unsigned(Some("_req1")),
            "_assert1",
            &IssuerKey::p256(),
            Algorithm::Es256,
        );
        assert!(matches!(check(&other), Err(SamlError::Signature(_))));
        let altered = good.replace("nid-1", "nid-2");
        assert!(matches!(check(&altered), Err(SamlError::Signature(_))));
        // A comment inside the NameID does not split what is read.
        let commented = good.replace(">nid-1<", ">nid<!-- x -->-1<");
        assert_eq!(check(&commented).unwrap().name_id, "nid-1");
        // Wrapping: the signed assertion moved under an extension, an
        // unsigned one of the same ID in its place.
        let signed_assertion = &good
            [good.find("<saml:Assertion").unwrap()..good.find("</saml:Assertion>").unwrap() + 17];
        let evil = unsigned(Some("_req1")).replace("nid-1", "admin");
        let evil_assertion = &evil
            [evil.find("<saml:Assertion").unwrap()..evil.find("</saml:Assertion>").unwrap() + 17];
        let wrapped = good.replacen(
            signed_assertion,
            &format!("<samlp:Extensions>{signed_assertion}</samlp:Extensions>{evil_assertion}"),
            1,
        );
        assert!(check(&wrapped).is_err());
        let two = good.replacen(
            signed_assertion,
            &format!("{signed_assertion}{evil_assertion}"),
            1,
        );
        assert!(check(&two).is_err());
        // Claims, each in a document signed again.
        let resign = |doc: String| sign(&doc, "_assert1", &key, Algorithm::Es256);
        let base = unsigned(Some("_req1"));
        for (doc, expected) in [
            (
                base.replace(SP, "https://other.test"),
                "audience inattendue",
            ),
            (
                base.replacen(
                    &format!("<saml:Issuer>{IDP}"),
                    "<saml:Issuer>https://evil.test",
                    2,
                ),
                "émetteur inattendu",
            ),
        ] {
            assert_eq!(check(&resign(doc)), Err(SamlError::Claims(expected)));
        }
        assert!(matches!(
            check(&resign(base.replace(
                &format!("Recipient=\"{ACS}\""),
                "Recipient=\"https://x.test/\""
            ))),
            Err(SamlError::Claims(_))
        ));
        assert!(matches!(
            validate_response(good.as_bytes(), &r, NOW + 400),
            Err(SamlError::Claims(_))
        ));
        assert!(matches!(
            validate_response(good.as_bytes(), &r, NOW - 400),
            Err(SamlError::Claims(_))
        ));
        let failed = resign(base.replace(":status:Success", ":status:Requester"));
        assert!(matches!(check(&failed), Err(SamlError::Status(_))));
        let dtd = format!("<!DOCTYPE r>{good}");
        assert_eq!(check(&dtd), Err(SamlError::Xml(XmlError::Refused)));
    }

    #[test]
    fn logout_requests_and_messages() {
        let key = IssuerKey::p256();
        let keys = [key.public()];
        let algs = [Algorithm::Es256];
        let r = rules(&keys, &algs);
        let request = sign(
            &logout_request(IDP, "_lr1", "nid-1", Some("_session1"), NOW),
            "_lr1",
            &key,
            Algorithm::Es256,
        );
        let l = validate_logout_request(request.as_bytes(), &r, NOW).unwrap();
        assert_eq!(l.name_id, "nid-1");
        assert_eq!(l.session_indexes, ["_session1"]);
        let unsigned = logout_request(IDP, "_lr1", "nid-1", None, NOW);
        assert!(validate_logout_request(unsigned.as_bytes(), &r, NOW).is_err());
        assert!(validate_logout_request(request.as_bytes(), &r, NOW + 3600).is_err());

        // PT-M3-02: a request signed by the provider for another service
        // provider (its Destination) does not end the sessions here.
        let with_destination = |destination: &str| {
            let unsigned = logout_request(IDP, "_lr2", "nid-1", None, NOW).replacen(
                " Version=",
                &format!(" Destination=\"{destination}\" Version="),
                1,
            );
            sign(&unsigned, "_lr2", &key, Algorithm::Es256)
        };
        let foreign = with_destination("https://other-sp.test/saml/slo");
        assert!(matches!(
            validate_logout_request(foreign.as_bytes(), &r, NOW),
            Err(SamlError::Claims(_))
        ));
        let ours = with_destination(SLO);
        assert!(validate_logout_request(ours.as_bytes(), &r, NOW).is_ok());

        assert_eq!(
            peek(request.as_bytes()).unwrap(),
            (MessageKind::LogoutRequest, IDP.to_owned())
        );
        let answer = logout_response("_a", NOW, IDP, SP, "_lr1");
        assert_eq!(
            peek(answer.as_bytes()).unwrap().0,
            MessageKind::LogoutResponse
        );
        assert!(peek(b"<r/>").is_err());

        let sent = authn_request("_r<1", NOW, SP, ACS, "https://idp.test/sso", false);
        assert!(xml::parse(sent.as_bytes()).is_ok());
        assert!(sent.contains("ID=\"_r&lt;1\""));
        assert!(!sent.contains("ForceAuthn"));
        let forced = authn_request("_r2", NOW, SP, ACS, "https://idp.test/sso", true);
        assert!(xml::parse(forced.as_bytes()).is_ok());
        assert!(forced.contains(" ForceAuthn=\"true\""));
        assert!(
            xml::parse(
                super::logout_request("_l", NOW, SP, "https://idp", "n&1", Some("s")).as_bytes()
            )
            .is_ok()
        );
        assert!(
            xml::parse(logout_response("_l", NOW, SP, "https://idp", "_lr1").as_bytes()).is_ok()
        );
        let url = redirect_url("https://idp.test/sso", "SAMLRequest", &sent, Some("abc"));
        assert!(url.starts_with("https://idp.test/sso?SAMLRequest="));
        assert!(url.ends_with("&RelayState=abc"));
        // Stored blocks: the header, then the bytes as they are.
        let d = deflate_stored(b"abc");
        assert_eq!(d, [1, 3, 0, 0xfc, 0xff, b'a', b'b', b'c']);
        assert_eq!(deflate_stored(b""), [1, 0, 0, 0xff, 0xff]);
        let big = vec![7u8; 70_000];
        let d = deflate_stored(&big);
        assert_eq!(d[0], 0);
        assert_eq!(d.len(), 70_000 + 10);
    }

    /// The signed redirection: the provider verifies the query as sent,
    /// up to `Signature`, with the public key of the core.
    #[test]
    fn signed_redirections_verify_with_the_core_key() {
        use ostena_crypto::p256::{Signature, SigningKey};
        let (key, _) = SigningKey::generate().unwrap();
        let sent = authn_request("_r1", NOW, SP, ACS, "https://idp.test/sso", false);
        for (endpoint, relay) in [
            ("https://idp.test/sso", Some("a b")),
            ("https://idp.test/sso?wa=1", None),
        ] {
            let url = signed_redirect_url(endpoint, "SAMLRequest", &sent, relay, &key).unwrap();
            let query = url.strip_prefix(endpoint).unwrap();
            let query = &query[1..];
            let (signed, _) = query.split_once("&Signature=").unwrap();
            assert!(signed.starts_with("SAMLRequest="));
            assert!(signed.ends_with(
                "&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha256"
            ));
            assert_eq!(relay.is_some(), signed.contains("&RelayState=a%20b&"));
            let fields = crate::form::parse(query, 1 << 20).unwrap();
            let raw = &fields.iter().find(|(n, _)| n == "Signature").unwrap().1;
            assert_eq!(fields.last().unwrap().0, "Signature");
            let bytes: [u8; 64] = STANDARD.decode(raw).unwrap().try_into().unwrap();
            let signature_value = Signature::from_bytes(&bytes);
            key.verifying_key()
                .verify(signed.as_bytes(), &signature_value)
                .unwrap();
            assert!(
                key.verifying_key()
                    .verify(query.as_bytes(), &signature_value)
                    .is_err()
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// A signed response with one byte changed, cut, or a slice
        /// repeated: never a panic, never accepted with another content.
        #[test]
        fn altered_responses_never_panic(at in 0usize..4096, byte in 0u8.., cut in 0usize..4096) {
            let key = IssuerKey::p256();
            let keys = [key.public()];
            let algs = [Algorithm::Es256];
            let doc = sign(&unsigned(Some("_req1")), "_assert1", &key, Algorithm::Es256).into_bytes();
            let mut changed = doc.clone();
            let at = at % changed.len();
            changed[at] = byte;
            let rules = rules(&keys, &algs);
            if let Ok(a) = validate_response(&changed, &rules, NOW) {
                // Only a change the canonical form ignores may pass.
                proptest::prop_assert_eq!(a.name_id, "nid-1");
                proptest::prop_assert_eq!(a.groups, ["admins", "users"]);
            }
            let cut = cut % doc.len();
            proptest::prop_assert!(validate_response(&doc[..cut], &rules, NOW).is_err());
            let _ = validate_logout_request(&changed, &rules, NOW);
            let mut doubled = doc[..at].to_vec();
            doubled.extend_from_slice(&doc[cut..]);
            let _ = validate_response(&doubled, &rules, NOW);
        }
    }
}
