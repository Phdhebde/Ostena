//! SAML 2.0, the side of the provider (ADR-0047, section 4): the request of
//! an application that trusts Ostena (*Web Browser SSO*, HTTP-Redirect and
//! HTTP-POST bindings), the signed response it gets, and the metadata it
//! reads.
//!
//! The profile is narrow:
//!
//! - an answer only exists for a request: nothing is unsolicited;
//! - it goes to the address declared for the application, by HTTP-POST; a
//!   request that names another one is refused;
//! - a signed request is verified with the key declared for the
//!   application, never with the `KeyInfo` it carries;
//! - what is written comes out of templates with escaped values, never out
//!   of the document received.

use std::fmt::Write as _;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec_with_limit};
use ostena_crypto::assertion::{self, EcdsaFormat, PublicKey};
use ostena_crypto::assertion_signer::AssertionSigner;

use crate::Algorithm;
use crate::form;
use crate::saml::{
    ASSERTION_NS, BEARER, DSIG_NS, ENVELOPED, EXC_C14N, PROTOCOL_NS, SHA256, SUCCESS, SamlError,
    decode_field, escape, format_instant, instant, malformed, signature_method, text_of,
    unique_ids, verify_enveloped,
};
use crate::xml::{self, Element};

/// Longest query of a request (HTTP-Redirect).
pub const MAX_QUERY: usize = 16 * 1024;
/// Longest body of a request (HTTP-POST).
pub const MAX_FORM: usize = 64 * 1024;
/// Longest request, once inflated.
const MAX_REQUEST: usize = 32 * 1024;
/// Longest `RelayState`: the standard says 80 bytes, applications more.
pub const MAX_RELAY_STATE: usize = 2048;
/// The oldest request answered, and the clock tolerance, seconds.
const REQUEST_SECS: u64 = 600;
const SKEW_SECS: u64 = 60;
/// Life of an assertion, seconds.
pub const ASSERTION_SECS: u64 = 120;

const METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const DEFLATE: &str = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE";
const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const NAME_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
const PASSWORD_PROTECTED: &str =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
const CONTEXT_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

/// The signature of a request in its query (HTTP-Redirect).
#[derive(Debug, Clone, PartialEq, Eq)]
struct QuerySignature {
    /// The octets signed, as received.
    signed: String,
    algorithm: Algorithm,
    value: Vec<u8>,
}

/// A request received, before anything of it is believed.
#[derive(Debug, Clone)]
pub struct Received {
    root: Element,
    relay_state: Option<String>,
    query_signature: Option<QuerySignature>,
}

/// Why the application gets an error rather than an assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// `NoPassive`: the person must be asked.
    NoPassive,
    /// `InvalidNameIDPolicy`: only persistent identifiers.
    InvalidNameIdPolicy,
    /// `NoAuthnContext`: another authentication than Ostena's.
    NoAuthnContext,
    /// `RequestDenied`: the person went back.
    RequestDenied,
}

impl Status {
    /// The two levels of the status code.
    const fn codes(self) -> (&'static str, &'static str) {
        const REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
        const RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
        match self {
            Self::NoPassive => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:NoPassive"),
            Self::InvalidNameIdPolicy => (
                REQUESTER,
                "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy",
            ),
            Self::NoAuthnContext => (
                RESPONDER,
                "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext",
            ),
            Self::RequestDenied => (
                RESPONDER,
                "urn:oasis:names:tc:SAML:2.0:status:RequestDenied",
            ),
        }
    }
}

/// The authentication context written in the assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Context {
    /// `PasswordProtectedTransport`: what most applications ask for. The
    /// portal always wants more than a password.
    #[default]
    PasswordProtected,
    /// `unspecified`, when the application asks for nothing else.
    Unspecified,
}

impl Context {
    const fn uri(self) -> &'static str {
        match self {
            Self::PasswordProtected => PASSWORD_PROTECTED,
            Self::Unspecified => CONTEXT_UNSPECIFIED,
        }
    }
}

/// A request, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnRequest {
    /// Its `ID`, that the answer names.
    pub id: String,
    /// `ForceAuthn`: the person must authenticate again.
    pub force_authn: bool,
    /// What to say in the assertion, or why there will be none.
    pub outcome: Result<Context, Status>,
}

/// The raw value of `name` in `query`, as received.
fn raw<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

impl Received {
    fn new(
        bytes: &[u8],
        fields: &[(String, String)],
        query_signature: Option<QuerySignature>,
    ) -> Result<Self, SamlError> {
        let relay_state = form::get(fields, "RelayState");
        if relay_state.is_some_and(|r| r.len() > MAX_RELAY_STATE || r.chars().any(char::is_control))
        {
            return Err(malformed("RelayState trop long ou illisible"));
        }
        let root = xml::parse(bytes)?;
        if !root.is(PROTOCOL_NS, "AuthnRequest") || root.attribute("Version") != Some("2.0") {
            return Err(malformed("AuthnRequest SAML 2.0 attendue"));
        }
        unique_ids(&root)?;
        Ok(Self {
            root,
            relay_state: relay_state.map(str::to_owned),
            query_signature,
        })
    }

    /// Reads the query of an HTTP-Redirect request.
    ///
    /// # Errors
    ///
    /// [`SamlError`].
    pub fn redirect(query: &str) -> Result<Self, SamlError> {
        let fields =
            form::parse(query, MAX_QUERY).map_err(|_| malformed("paramètres illisibles"))?;
        if form::get(&fields, "SAMLEncoding").is_some_and(|e| e != DEFLATE) {
            return Err(malformed("encodage inconnu"));
        }
        let message = form::get(&fields, "SAMLRequest").ok_or(malformed("SAMLRequest absente"))?;
        let bytes =
            decompress_to_vec_with_limit(&decode_field(message)?, MAX_REQUEST).map_err(|e| {
                malformed(if e.status == TINFLStatus::HasMoreOutput {
                    "demande trop longue"
                } else {
                    "compression illisible"
                })
            })?;
        let signature = match (
            form::get(&fields, "SigAlg"),
            form::get(&fields, "Signature"),
        ) {
            (None, None) => None,
            (Some(algorithm), Some(value)) => Some(QuerySignature {
                signed: signed_octets(query).ok_or(malformed("signature illisible"))?,
                algorithm: [Algorithm::Es256, Algorithm::Rs256]
                    .into_iter()
                    .find(|a| signature_method(*a) == Some(algorithm))
                    .ok_or(SamlError::Signature("algorithme de signature inconnu"))?,
                value: decode_field(value)?,
            }),
            _ => return Err(SamlError::Signature("SigAlg et Signature vont ensemble")),
        };
        Self::new(&bytes, &fields, signature)
    }

    /// Reads the form of an HTTP-POST request.
    ///
    /// # Errors
    ///
    /// [`SamlError`].
    pub fn post(body: &str) -> Result<Self, SamlError> {
        let fields = form::parse(body, MAX_FORM).map_err(|_| malformed("formulaire illisible"))?;
        let message = form::get(&fields, "SAMLRequest").ok_or(malformed("SAMLRequest absente"))?;
        let bytes = decode_field(message)?;
        if bytes.len() > MAX_REQUEST {
            return Err(malformed("demande trop longue"));
        }
        Self::new(&bytes, &fields, None)
    }

    /// Who says to have sent it: designates the application whose address
    /// and key then apply. Proof of nothing.
    ///
    /// # Errors
    ///
    /// [`SamlError::Malformed`] without a readable `Issuer`.
    pub fn issuer(&self) -> Result<String, SamlError> {
        text_of(self.root.only(ASSERTION_NS, "Issuer"))
            .filter(|i| is_entity_id(i))
            .ok_or(malformed("Issuer absent ou illisible"))
    }

    /// `RelayState`, given back with the answer.
    pub fn relay_state(&self) -> Option<&str> {
        self.relay_state.as_deref()
    }

    /// Checks the signature with the `key` declared for the application.
    ///
    /// # Errors
    ///
    /// [`SamlError::Signature`], also without a signature.
    pub fn verify(&self, key: &PublicKey) -> Result<(), SamlError> {
        if let Some(s) = &self.query_signature {
            if !key.fits(s.algorithm) {
                return Err(SamlError::Signature("algorithme de signature non admis"));
            }
            return assertion::verify(
                key,
                s.algorithm,
                EcdsaFormat::Fixed,
                s.signed.as_bytes(),
                &s.value,
            )
            .map_err(|_| SamlError::Signature("signature invalide ou clé inconnue"));
        }
        verify_enveloped(
            &self.root,
            std::slice::from_ref(key),
            &[Algorithm::Es256, Algorithm::Rs256],
        )?
        .map(|_| ())
        .ok_or(SamlError::Signature("demande non signée"))
    }

    /// The request, received at `sso_url`, of the application that gets its
    /// answers at `acs_url`.
    ///
    /// # Errors
    ///
    /// [`SamlError`]: the application then gets nothing.
    pub fn request(
        &self,
        sso_url: &str,
        acs_url: &str,
        now: u64,
    ) -> Result<AuthnRequest, SamlError> {
        let r = &self.root;
        let id = r
            .attribute("ID")
            .filter(|id| {
                (1..=256).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
            })
            .ok_or(malformed("ID absent ou illisible"))?;
        let differs = |name: &str, expected: &str| r.attribute(name).is_some_and(|v| v != expected);
        if differs("Destination", sso_url) {
            return Err(SamlError::Claims("destination inattendue"));
        }
        if differs("AssertionConsumerServiceURL", acs_url) {
            return Err(SamlError::Claims("adresse de retour non déclarée"));
        }
        if differs("ProtocolBinding", POST_BINDING) {
            return Err(SamlError::Claims("réponse en HTTP-POST seulement"));
        }
        let issued = instant(r, "IssueInstant")?.ok_or(malformed("IssueInstant absent"))?;
        if issued > now.saturating_add(SKEW_SECS)
            || now >= issued.saturating_add(REQUEST_SECS + SKEW_SECS)
        {
            return Err(SamlError::Claims("demande hors de sa période de validité"));
        }
        if r.children_named(ASSERTION_NS, "Subject").next().is_some()
            || r.children_named(ASSERTION_NS, "Conditions")
                .next()
                .is_some()
        {
            return Err(malformed("sujet ou conditions imposés par la demande"));
        }
        let flag = |name| match r.attribute(name) {
            None | Some("false" | "0") => Ok(false),
            Some("true" | "1") => Ok(true),
            Some(_) => Err(malformed("booléen illisible")),
        };
        let passive = flag("IsPassive")?;
        Ok(AuthnRequest {
            id: id.to_owned(),
            force_authn: flag("ForceAuthn")?,
            outcome: if passive {
                Err(Status::NoPassive)
            } else {
                self.outcome()
            },
        })
    }

    fn outcome(&self) -> Result<Context, Status> {
        let named = self
            .root
            .children_named(PROTOCOL_NS, "NameIDPolicy")
            .filter_map(|p| p.attribute("Format"))
            .all(|f| f == PERSISTENT || f == NAME_UNSPECIFIED);
        if !named {
            return Err(Status::InvalidNameIdPolicy);
        }
        let Some(asked) = self
            .root
            .children_named(PROTOCOL_NS, "RequestedAuthnContext")
            .next()
        else {
            return Ok(Context::default());
        };
        let classes: Vec<String> = asked
            .children_named(ASSERTION_NS, "AuthnContextClassRef")
            .filter_map(|c| text_of(Some(c)))
            .collect();
        [Context::PasswordProtected, Context::Unspecified]
            .into_iter()
            .find(|c| classes.iter().any(|asked| asked == c.uri()))
            .filter(|_| asked.attribute("Comparison") != Some("better"))
            .ok_or(Status::NoAuthnContext)
    }
}

/// The octets that an HTTP-Redirect signature covers, as received: SAML
/// bindings, 3.4.4.1.
fn signed_octets(query: &str) -> Option<String> {
    let mut out = format!("SAMLRequest={}", raw(query, "SAMLRequest")?);
    if let Some(relay) = raw(query, "RelayState") {
        out.push_str("&RelayState=");
        out.push_str(relay);
    }
    out.push_str("&SigAlg=");
    out.push_str(raw(query, "SigAlg")?);
    Some(out)
}

/// Whether `text` can be the `entityID` of an application.
pub fn is_entity_id(text: &str) -> bool {
    (1..=1024).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}

/// Who signs: the key, and the certificate the applications know it by.
#[derive(Debug, Clone, Copy)]
pub struct Signing<'a> {
    /// The key.
    pub signer: &'a AssertionSigner,
    /// Its certificate, DER.
    pub certificate: &'a [u8],
}

/// To whom an answer goes.
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    /// The `entityID` of Ostena.
    pub idp: &'a str,
    /// The `entityID` of the application.
    pub sp: &'a str,
    /// The address declared for it.
    pub acs_url: &'a str,
    /// The `ID` of its request.
    pub request: &'a str,
    /// The `ID` of the response, never used before.
    pub id: &'a str,
    /// Unix seconds.
    pub now: u64,
}

/// Who enters.
#[derive(Debug, Clone, Copy)]
pub struct Entering<'a> {
    /// The `ID` of the assertion, never used before.
    pub id: &'a str,
    /// The account of the application.
    pub account: &'a str,
    /// The session of Ostena.
    pub session_index: &'a str,
    /// The authentication on Ostena, Unix seconds.
    pub authenticated_at: u64,
    /// The end of the session at the latest, Unix seconds.
    pub ends_at: u64,
    /// What the application asked for.
    pub context: Context,
    /// The attributes declared; a name repeated is a list.
    pub attributes: &'a [(String, String)],
}

/// `head` and `tail` with, between them, the signature of the whole: the
/// element of `ID` `id`, which declares every prefix it uses.
fn signed(head: &str, tail: &str, id: &str, by: Signing<'_>) -> Result<String, SamlError> {
    const FAILED: SamlError = SamlError::Signature("signature impossible");
    let method = signature_method(by.signer.algorithm()).ok_or(FAILED)?;
    let element = xml::parse(format!("{head}{tail}").as_bytes())?;
    let digest = STANDARD.encode(ostena_crypto::sha256::digest(&xml::canonicalize(
        &element,
        None,
        &[],
    )));
    // Already in its canonical form: no empty element, one namespace.
    let info = format!(
        r##"<ds:SignedInfo xmlns:ds="{DSIG_NS}"><ds:CanonicalizationMethod Algorithm="{EXC_C14N}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{method}"></ds:SignatureMethod><ds:Reference URI="#{}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED}"></ds:Transform><ds:Transform Algorithm="{EXC_C14N}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{SHA256}"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        escape(id),
    );
    let value = by.signer.sign(info.as_bytes()).map_err(|_| FAILED)?;
    Ok(format!(
        r#"{head}<ds:Signature xmlns:ds="{DSIG_NS}">{info}<ds:SignatureValue>{}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>{tail}"#,
        STANDARD.encode(value),
        STANDARD.encode(by.certificate),
    ))
}

fn response(
    answer: &Answer<'_>,
    status: &str,
    assertion: &str,
    by: Signing<'_>,
) -> Result<String, SamlError> {
    let head = format!(
        r#"<samlp:Response xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" InResponseTo="{}"><saml:Issuer>{}</saml:Issuer>"#,
        escape(answer.id),
        format_instant(answer.now),
        escape(answer.acs_url),
        escape(answer.request),
        escape(answer.idp),
    );
    let tail = format!("<samlp:Status>{status}</samlp:Status>{assertion}</samlp:Response>");
    signed(&head, &tail, answer.id, by)
}

fn attributes(attributes: &[(String, String)]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for (name, _) in attributes {
        if !names.contains(&name.as_str()) {
            names.push(name);
        }
    }
    if names.is_empty() {
        return String::new();
    }
    let mut out = String::from("<saml:AttributeStatement>");
    for name in names {
        let format = if name.contains(':') { "uri" } else { "basic" };
        let _ = write!(
            out,
            r#"<saml:Attribute Name="{}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:{format}">"#,
            escape(name),
        );
        for (_, value) in attributes.iter().filter(|(n, _)| n == name) {
            out.push_str("<saml:AttributeValue>");
            out.push_str(&escape(value));
            out.push_str("</saml:AttributeValue>");
        }
        out.push_str("</saml:Attribute>");
    }
    out.push_str("</saml:AttributeStatement>");
    out
}

/// The response that lets `who` in: one assertion, signed, in a response
/// signed too.
///
/// # Errors
///
/// [`SamlError`] if a value cannot be written, or the signature fails.
pub fn assertion_response(
    answer: &Answer<'_>,
    who: &Entering<'_>,
    by: Signing<'_>,
) -> Result<String, SamlError> {
    let end = format_instant(answer.now.saturating_add(ASSERTION_SECS));
    let head = format!(
        r#"<saml:Assertion xmlns:saml="{ASSERTION_NS}" ID="{}" Version="2.0" IssueInstant="{}"><saml:Issuer>{}</saml:Issuer>"#,
        escape(who.id),
        format_instant(answer.now),
        escape(answer.idp),
    );
    let tail = format!(
        r#"<saml:Subject><saml:NameID Format="{PERSISTENT}">{}</saml:NameID><saml:SubjectConfirmation Method="{BEARER}"><saml:SubjectConfirmationData InResponseTo="{}" NotOnOrAfter="{end}" Recipient="{}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{}" NotOnOrAfter="{end}"><saml:AudienceRestriction><saml:Audience>{}</saml:Audience></saml:AudienceRestriction><saml:OneTimeUse/></saml:Conditions><saml:AuthnStatement AuthnInstant="{}" SessionIndex="{}" SessionNotOnOrAfter="{}"><saml:AuthnContext><saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{}</saml:Assertion>"#,
        escape(who.account),
        escape(answer.request),
        escape(answer.acs_url),
        format_instant(answer.now.saturating_sub(SKEW_SECS)),
        escape(answer.sp),
        format_instant(who.authenticated_at),
        escape(who.session_index),
        format_instant(who.ends_at),
        who.context.uri(),
        attributes(who.attributes),
    );
    let assertion = signed(&head, &tail, who.id, by)?;
    let status = format!(r#"<samlp:StatusCode Value="{SUCCESS}"/>"#);
    response(answer, &status, &assertion, by)
}

/// The response that lets nobody in.
///
/// # Errors
///
/// As [`assertion_response`].
pub fn status_response(
    answer: &Answer<'_>,
    status: Status,
    by: Signing<'_>,
) -> Result<String, SamlError> {
    let (first, second) = status.codes();
    let status = format!(
        r#"<samlp:StatusCode Value="{first}"><samlp:StatusCode Value="{second}"/></samlp:StatusCode>"#
    );
    response(answer, &status, "", by)
}

/// The metadata of the provider `idp`: where it is asked, and the
/// certificates of the keys that sign, or will.
pub fn metadata(idp: &str, sso_url: &str, certificates: &[&[u8]]) -> String {
    let mut out = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="{METADATA_NS}" xmlns:ds="{DSIG_NS}" entityID="{}"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{PROTOCOL_NS}">"#,
        escape(idp),
    );
    for certificate in certificates {
        let _ = write!(
            out,
            r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
            STANDARD.encode(certificate),
        );
    }
    let _ = write!(out, "<md:NameIDFormat>{PERSISTENT}</md:NameIDFormat>");
    for binding in [REDIRECT_BINDING, POST_BINDING] {
        let _ = write!(
            out,
            r#"<md:SingleSignOnService Binding="{binding}" Location="{}"/>"#,
            escape(sso_url),
        );
    }
    out.push_str("</md:IDPSSODescriptor></md:EntityDescriptor>");
    out
}

#[cfg(test)]
mod tests;
