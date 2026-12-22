//! The SAML 2.0 identity providers of the portal (ADR-0021, sources
//! fédérées): Web Browser SSO profile, the request by HTTP-Redirect, the
//! response by HTTP-POST to the assertion consumer service of the core;
//! single logout both ways.
//!
//! The browser holds the secret of a flow (256 bits, in the cookie
//! `__Host-ostena_saml`, `SameSite=None`: the response comes back by a
//! cross-site POST); the store keeps its SHA-256 only. The `ID` of the
//! request is derived from that secret (HKDF-SHA-256): a response answers
//! the flow of this browser only (`InResponseTo`). The provider is found by
//! the `Issuer` of a message, then everything is checked against its keys,
//! pinned in the configuration, and its rules.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_authn::Algorithm;
use ostena_authn::saml::{self, Assertion, LogoutRequest, Rules, SamlError};
use ostena_common::config::SamlSourceConfig;
use ostena_common::secret::SecretBytes;
use ostena_crypto::assertion::PublicKey;
use ostena_crypto::p256::SigningKey;

use super::federated::{Asserted, SsoCode, SsoError, display_of, login_of};
use crate::error::CoreError;

/// The assertion consumer service, under `core.web.origin`.
pub const ACS_PATH: &str = "/api/v1/sso/saml/acs";
/// The single logout service, under `core.web.origin`.
pub const SLO_PATH: &str = "/api/v1/sso/saml/slo";
/// The default entity ID of the core, under `core.web.origin`.
pub const METADATA_PATH: &str = "/api/v1/sso/saml/metadata";
/// Lifetime of a flow at the provider, seconds.
pub const FLOW_SECS: u64 = 600;

/// The `ID` of the request of a flow, derived from the secret of its
/// browser cookie: `_` and 43 base64url characters (an `NCName`).
///
/// # Errors
///
/// [`CoreError::Keys`] if the derivation fails.
pub fn request_id(browser: &SecretBytes) -> Result<String, CoreError> {
    let id = ostena_crypto::hkdf::derive(b"ostena-saml-flow-v1", browser, b"request", 32)
        .map_err(|e| CoreError::Keys(format!("dérivation du flux : {e}")))?;
    // SECRET-EXPOSURE: the request ID goes to the provider in the clear by
    // design; the browser secret it comes from does not.
    #[expect(clippy::disallowed_methods)]
    let id = format!("_{}", URL_SAFE_NO_PAD.encode(id.expose_secret()));
    Ok(id)
}

/// A new random message `ID` (logout request, logout response).
///
/// # Errors
///
/// [`CoreError::Keys`] if the random generator fails.
pub fn message_id() -> Result<String, CoreError> {
    let raw =
        ostena_crypto::rand::array::<16>().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
    Ok(format!("_{}", URL_SAFE_NO_PAD.encode(raw)))
}

fn sso(code: SsoCode, detail: impl Into<String>) -> SsoError {
    SsoError::new(code, detail)
}

fn saml_error(e: &SamlError) -> SsoError {
    let code = match e {
        SamlError::Malformed(_) | SamlError::Xml(_) => SsoCode::Malformed,
        SamlError::Signature(_) => SsoCode::Signature,
        SamlError::Status(_) => SsoCode::ProviderError,
        SamlError::Claims(_) => SsoCode::Claims,
    };
    sso(code, e.to_string())
}

/// One provider of `[[core.identity.saml]]`, ready.
pub struct SamlProvider {
    /// The name of the source.
    pub name: String,
    /// The label of the login button.
    pub label: String,
    /// The entity ID of the provider.
    pub idp_entity_id: String,
    sso_url: String,
    slo_url: Option<String>,
    sp_entity_id: Option<String>,
    keys: Vec<PublicKey>,
    algorithms: Vec<Algorithm>,
    username_attribute: Option<String>,
    display_attribute: Option<String>,
    groups_attribute: Option<String>,
    require_group: bool,
    groups: Vec<(String, String)>,
    strong_contexts: Vec<String>,
    /// Responses that answer no request of the core are admitted.
    pub allow_idp_initiated: bool,
    skew: u64,
    /// The key of the core that signs the requests sent to this provider,
    /// if it requires signed requests.
    signer: Option<Arc<SigningKey>>,
}

impl std::fmt::Debug for SamlProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlProvider")
            .field("name", &self.name)
            .field("idp_entity_id", &self.idp_entity_id)
            .finish_non_exhaustive()
    }
}

impl SamlProvider {
    /// The provider of `config`, its signing keys read; `signer` is the
    /// key of the core (`core.identity.saml_signing_key`), used when the
    /// provider requires signed requests.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] for a key file that cannot be read or holds no
    /// usable key, or signed requests without the key of the core.
    pub fn new(
        config: &SamlSourceConfig,
        signer: Option<&Arc<SigningKey>>,
    ) -> Result<Self, CoreError> {
        let path = &config.idp_certificate;
        let field = || {
            format!(
                "core.identity.saml « {} » idp_certificate {}",
                config.name,
                path.display()
            )
        };
        let pem = std::fs::read(path).map_err(|e| CoreError::Keys(format!("{} : {e}", field())))?;
        let keys = PublicKey::all_from_pem(&pem)
            .map_err(|e| CoreError::Keys(format!("{} : {e}", field())))?;
        let algorithms: Vec<Algorithm> = config
            .algorithms
            .iter()
            .filter_map(|a| Algorithm::from_jose(a))
            .collect();
        if !keys.iter().any(|k| algorithms.iter().any(|a| k.fits(*a))) {
            return Err(CoreError::Keys(format!(
                "{} : aucune clé pour les algorithmes admis ({})",
                field(),
                config.algorithms.join(", ")
            )));
        }
        let signer = if config.sign_requests {
            Some(Arc::clone(signer.ok_or_else(|| {
                CoreError::Keys(format!(
                    "core.identity.saml « {} » : sign_requests sans \
                     core.identity.saml_signing_key",
                    config.name
                ))
            })?))
        } else {
            None
        };
        Ok(Self {
            name: config.name.clone(),
            label: config.label.clone().unwrap_or_else(|| config.name.clone()),
            idp_entity_id: config.idp_entity_id.clone(),
            sso_url: config.sso_url.clone(),
            slo_url: config.slo_url.clone(),
            sp_entity_id: config.sp_entity_id.clone(),
            keys,
            algorithms,
            username_attribute: config.username_attribute.clone(),
            display_attribute: config.display_attribute.clone(),
            groups_attribute: config.groups_attribute.clone(),
            require_group: config.require_group,
            groups: config
                .groups
                .iter()
                .map(|r| (r.claim.clone(), r.group.clone()))
                .collect(),
            strong_contexts: config.strong_authn_contexts.clone(),
            allow_idp_initiated: config.allow_idp_initiated,
            skew: u64::from(config.clock_skew_secs),
            signer,
        })
    }

    /// Requests to this provider are signed.
    pub fn signs_requests(&self) -> bool {
        self.signer.is_some()
    }

    /// The HTTP-Redirect URL of `message`, signed if the provider requires
    /// it.
    fn redirect(
        &self,
        endpoint: &str,
        field: &str,
        message: &str,
        relay_state: Option<&str>,
    ) -> Result<String, CoreError> {
        match &self.signer {
            None => Ok(saml::redirect_url(endpoint, field, message, relay_state)),
            Some(key) => saml::signed_redirect_url(endpoint, field, message, relay_state, key)
                .map_err(|e| {
                    CoreError::Keys(format!(
                        "core.identity.saml_signing_key : signature de la demande refusée : {e}"
                    ))
                }),
        }
    }

    /// The entity ID of the core at this provider.
    pub fn sp_entity_id(&self, origin: &str) -> String {
        self.sp_entity_id
            .clone()
            .unwrap_or_else(|| format!("{origin}{METADATA_PATH}"))
    }

    /// The assertion consumer service under `origin`.
    pub fn acs_url(origin: &str) -> String {
        format!("{origin}{ACS_PATH}")
    }

    /// The single logout service under `origin`.
    pub fn slo_url(origin: &str) -> String {
        format!("{origin}{SLO_PATH}")
    }

    fn rules<'a>(
        &'a self,
        sp_entity_id: &'a str,
        (acs_url, slo_url): (&'a str, &'a str),
    ) -> Rules<'a> {
        Rules {
            idp_entity_id: &self.idp_entity_id,
            sp_entity_id,
            acs_url,
            slo_url,
            keys: &self.keys,
            algorithms: &self.algorithms,
            skew_secs: self.skew,
            username_attribute: self.username_attribute.as_deref(),
            display_attribute: self.display_attribute.as_deref(),
            groups_attribute: self.groups_attribute.as_deref(),
        }
    }

    /// The URL of the authentication request `request_id`
    /// (HTTP-Redirect), signed if the provider requires it.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] when the signature fails.
    pub fn authn_url(
        &self,
        origin: &str,
        request_id: &str,
        now: u64,
        force_authn: bool,
    ) -> Result<String, CoreError> {
        let request = saml::authn_request(
            request_id,
            now,
            &self.sp_entity_id(origin),
            &Self::acs_url(origin),
            &self.sso_url,
            force_authn,
        );
        self.redirect(&self.sso_url, "SAMLRequest", &request, None)
    }

    /// Whether `assertion` reports an authentication made at `since` or
    /// later, within the clock tolerance (a re-authentication).
    pub fn authenticated_since(&self, assertion: &Assertion, since: u64) -> bool {
        assertion
            .authn_instant
            .is_some_and(|t| t.saturating_add(self.skew) >= since)
    }

    /// Checks a response (base64-decoded) at `now`: the assertion it
    /// carries. `expected` is the request of the flow of the browser;
    /// `None` admits only an unsolicited response, if the provider allows
    /// them.
    ///
    /// # Errors
    ///
    /// [`SsoError`]: `SSO-E002` for a response to another request,
    /// `SSO-E005` to `SSO-E007` for the checks.
    pub fn validate(
        &self,
        response: &[u8],
        origin: &str,
        expected: Option<&str>,
        now: u64,
    ) -> Result<Assertion, SsoError> {
        let (sp, acs, slo) = (
            self.sp_entity_id(origin),
            Self::acs_url(origin),
            Self::slo_url(origin),
        );
        let assertion = saml::validate_response(response, &self.rules(&sp, (&acs, &slo)), now)
            .map_err(|e| saml_error(&e))?;
        match (assertion.in_response_to.as_deref(), expected) {
            (Some(answered), Some(expected)) if answered == expected => Ok(assertion),
            (None, None) if self.allow_idp_initiated => Ok(assertion),
            (None, None) => Err(sso(
                SsoCode::Flow,
                "réponse non sollicitée (flux initié par le fournisseur non admis)",
            )),
            _ => Err(sso(
                SsoCode::Flow,
                "la réponse ne répond pas à la demande de ce navigateur",
            )),
        }
    }

    /// What an accepted assertion asserts: identifier (the `NameID`),
    /// login name, groups of the core, admission.
    ///
    /// # Errors
    ///
    /// [`SsoError`] (`SSO-E009`) if the login name is absent or invalid.
    pub fn asserted(&self, assertion: &Assertion) -> Result<Asserted, SsoError> {
        let login = assertion
            .username
            .as_deref()
            .and_then(login_of)
            .ok_or_else(|| {
                sso(
                    SsoCode::User,
                    format!(
                        "attribut « {} » absent ou nom invalide",
                        self.username_attribute.as_deref().unwrap_or("NameID")
                    ),
                )
            })?;
        let mut groups: Vec<String> = self
            .groups
            .iter()
            .filter(|(value, _)| assertion.groups.iter().any(|g| g == value))
            .map(|(_, group)| group.clone())
            .collect();
        groups.sort();
        groups.dedup();
        Ok(Asserted {
            external_id: assertion.name_id.clone(),
            display_name: display_of(assertion.display_name.as_deref(), &login),
            login,
            admitted: !self.require_group || !groups.is_empty(),
            groups,
        })
    }

    /// Whether `assertion` attests a strong authentication at the provider
    /// (`AuthnContextClassRef` in `strong_authn_contexts`).
    pub fn strong(&self, assertion: &Assertion) -> bool {
        assertion
            .authn_context
            .as_ref()
            .is_some_and(|c| self.strong_contexts.contains(c))
    }

    /// Checks a logout request of the provider (base64-decoded) at `now`.
    ///
    /// # Errors
    ///
    /// [`SsoError`].
    pub fn validate_logout(
        &self,
        request: &[u8],
        origin: &str,
        now: u64,
    ) -> Result<LogoutRequest, SsoError> {
        let (sp, acs, slo) = (
            self.sp_entity_id(origin),
            Self::acs_url(origin),
            Self::slo_url(origin),
        );
        saml::validate_logout_request(request, &self.rules(&sp, (&acs, &slo)), now)
            .map_err(|e| saml_error(&e))
    }

    /// The URL of a logout request of the core for the session `name_id`,
    /// `session_index` at the provider, if it has a logout service (and,
    /// for signed requests, the signature succeeds: logged otherwise).
    pub fn logout_url(
        &self,
        origin: &str,
        id: &str,
        name_id: &str,
        session_index: Option<&str>,
        now: u64,
    ) -> Option<String> {
        let slo = self.slo_url.as_deref()?;
        let request = saml::logout_request(
            id,
            now,
            &self.sp_entity_id(origin),
            slo,
            name_id,
            session_index,
        );
        self.redirect(slo, "SAMLRequest", &request, None)
            .inspect_err(|e| tracing::error!(identity_source = %self.name, error = %e, "demande de déconnexion SAML non émise"))
            .ok()
    }

    /// The URL of the answer of the core to the logout request
    /// `in_response_to`, if the provider has a logout service (and, for
    /// signed requests, the signature succeeds: logged otherwise).
    pub fn logout_response_url(
        &self,
        origin: &str,
        id: &str,
        in_response_to: &str,
        relay_state: Option<&str>,
        now: u64,
    ) -> Option<String> {
        let slo = self.slo_url.as_deref()?;
        let response =
            saml::logout_response(id, now, &self.sp_entity_id(origin), slo, in_response_to);
        self.redirect(slo, "SAMLResponse", &response, relay_state)
            .inspect_err(|e| tracing::error!(identity_source = %self.name, error = %e, "réponse de déconnexion SAML non émise"))
            .ok()
    }
}

/// The SAML providers of the configuration.
#[derive(Debug, Default)]
pub struct SamlProviders {
    providers: Vec<Arc<SamlProvider>>,
}

impl SamlProviders {
    /// The providers of `configs`; `signer` signs the requests of those
    /// that require it.
    ///
    /// # Errors
    ///
    /// As [`SamlProvider::new`].
    pub fn load(
        configs: &[SamlSourceConfig],
        signer: Option<&Arc<SigningKey>>,
    ) -> Result<Self, CoreError> {
        let providers = configs
            .iter()
            .map(|c| SamlProvider::new(c, signer).map(Arc::new))
            .collect::<Result<_, _>>()?;
        Ok(Self { providers })
    }

    /// Providers already built (tests).
    pub fn from_providers(providers: Vec<Arc<SamlProvider>>) -> Self {
        Self { providers }
    }

    /// The providers.
    pub fn all(&self) -> &[Arc<SamlProvider>] {
        &self.providers
    }

    /// The provider named `name`.
    pub fn get(&self, name: &str) -> Option<&Arc<SamlProvider>> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// The provider whose entity ID is `issuer`.
    pub fn by_issuer(&self, issuer: &str) -> Option<&Arc<SamlProvider>> {
        self.providers.iter().find(|p| p.idp_entity_id == issuer)
    }
}

#[cfg(test)]
mod tests {
    use ostena_authn::saml::testing::{attribute, response, sign};
    use ostena_crypto::assertion::testing::IssuerKey;

    use super::*;

    const ORIGIN: &str = "https://core.test";
    const IDP: &str = "https://idp.test/saml";
    const NOW: u64 = 1_800_000_000;

    /// A configuration whose signing key is `public_pem`, in a file of
    /// the temporary directory.
    fn config(public_pem: &str) -> SamlSourceConfig {
        let name = format!("ostena-saml-{}.pem", message_id().unwrap());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, public_pem).unwrap();
        let text = format!(
            "name = \"adfs\"\nidp_entity_id = \"{IDP}\"\n\
             sso_url = \"https://idp.test/sso\"\nslo_url = \"https://idp.test/slo\"\n\
             idp_certificate = '{}'\ngroups_attribute = \"groups\"\n\
             strong_authn_contexts = [\"urn:mfa\"]\n\
             [[groups]]\nclaim = \"admins\"\ngroup = \"admins\"\n",
            path.display()
        );
        toml::from_str(&text).unwrap()
    }

    fn provider(key: &IssuerKey, configure: impl FnOnce(&mut SamlSourceConfig)) -> SamlProvider {
        let mut config = config(&key.public_pem());
        configure(&mut config);
        let provider = SamlProvider::new(&config, None).unwrap();
        let _ = std::fs::remove_file(&config.idp_certificate);
        provider
    }

    fn signed(key: &IssuerKey, request: Option<&str>, groups: &[&str], context: &str) -> Vec<u8> {
        let attrs = attribute("groups", groups);
        let doc = response(
            IDP,
            &format!("{ORIGIN}{METADATA_PATH}"),
            &format!("{ORIGIN}{ACS_PATH}"),
            request,
            "jdupont@corp.example",
            &attrs,
            NOW,
            context,
        );
        sign(&doc, "_assert1", key, Algorithm::Es256).into_bytes()
    }

    #[test]
    fn request_ids_are_derived_and_distinct() {
        let a = request_id(&SecretBytes::from(vec![1u8; 32])).unwrap();
        assert_eq!(a, request_id(&SecretBytes::from(vec![1u8; 32])).unwrap());
        assert_ne!(a, request_id(&SecretBytes::from(vec![2u8; 32])).unwrap());
        assert!(a.starts_with('_') && a.len() == 44);
        assert_ne!(message_id().unwrap(), message_id().unwrap());
    }

    #[test]
    fn responses_answer_the_flow_of_the_browser() {
        let key = IssuerKey::p256();
        let p = provider(&key, |_| {});
        let doc = signed(&key, Some("_req1"), &["admins"], "urn:mfa");
        let a = p.validate(&doc, ORIGIN, Some("_req1"), NOW).unwrap();
        assert!(p.strong(&a));
        let asserted = p.asserted(&a).unwrap();
        assert_eq!(asserted.login, "jdupont");
        assert_eq!(asserted.external_id, "jdupont@corp.example");
        assert_eq!(asserted.groups, ["admins"]);
        assert!(asserted.admitted);
        let other = p.validate(&doc, ORIGIN, Some("_req2"), NOW).unwrap_err();
        assert_eq!(other.code, SsoCode::Flow);
        assert_eq!(
            p.validate(&doc, ORIGIN, None, NOW).unwrap_err().code,
            SsoCode::Flow
        );
        // Another key: the signature is refused.
        let stranger = IssuerKey::p256();
        let forged = signed(&stranger, Some("_req1"), &["admins"], "urn:mfa");
        let refused = p.validate(&forged, ORIGIN, Some("_req1"), NOW).unwrap_err();
        assert_eq!(refused.code, SsoCode::Signature);
        // Another audience (origin): refused.
        let elsewhere = p.validate(&doc, "https://other.test", Some("_req1"), NOW);
        assert_eq!(elsewhere.unwrap_err().code, SsoCode::Claims);
    }

    #[test]
    fn unsolicited_responses_need_the_option() {
        let key = IssuerKey::p256();
        let doc = signed(&key, None, &["users"], "urn:password");
        let p = provider(&key, |_| {});
        assert_eq!(
            p.validate(&doc, ORIGIN, None, NOW).unwrap_err().code,
            SsoCode::Flow
        );
        let p = provider(&key, |c| c.allow_idp_initiated = true);
        let a = p.validate(&doc, ORIGIN, None, NOW).unwrap();
        assert!(!p.strong(&a));
        // Out of the ruled groups: not admitted.
        assert!(!p.asserted(&a).unwrap().admitted);
        // A response to a request is never taken as unsolicited.
        let answered = signed(&key, Some("_req1"), &["admins"], "urn:mfa");
        assert_eq!(
            p.validate(&answered, ORIGIN, None, NOW).unwrap_err().code,
            SsoCode::Flow
        );
    }

    #[test]
    fn redirections_carry_the_messages() {
        let key = IssuerKey::p256();
        let p = provider(&key, |_| {});
        let url = p.authn_url(ORIGIN, "_req1", NOW, false).unwrap();
        assert!(!p.signs_requests() && !url.contains("Signature="));
        assert!(url.starts_with("https://idp.test/sso?SAMLRequest="));
        let out = p
            .logout_url(ORIGIN, "_l1", "nid", Some("_s1"), NOW)
            .unwrap();
        assert!(out.starts_with("https://idp.test/slo?SAMLRequest="));
        let back = p
            .logout_response_url(ORIGIN, "_a1", "_lr1", Some("r"), NOW)
            .unwrap();
        assert!(
            back.starts_with("https://idp.test/slo?SAMLResponse=")
                && back.ends_with("&RelayState=r")
        );
        let quiet = provider(&key, |c| c.slo_url = None);
        assert!(quiet.logout_url(ORIGIN, "_l1", "nid", None, NOW).is_none());
        let providers = SamlProviders::from_providers(vec![Arc::new(p)]);
        assert!(providers.by_issuer(IDP).is_some() && providers.get("adfs").is_some());
        assert!(providers.by_issuer("https://other").is_none());
    }

    /// A provider that requires signed requests: every redirection carries
    /// `SigAlg` and `Signature`; without the key of the core, refused.
    #[test]
    fn signed_requests_use_the_core_key() {
        let key = IssuerKey::p256();
        let mut config = config(&key.public_pem());
        config.sign_requests = true;
        assert!(SamlProvider::new(&config, None).is_err());
        let (core, _) = SigningKey::generate().unwrap();
        let core = Arc::new(core);
        let p = SamlProvider::new(&config, Some(&core)).unwrap();
        let _ = std::fs::remove_file(&config.idp_certificate);
        assert!(p.signs_requests());
        let urls = [
            p.authn_url(ORIGIN, "_req1", NOW, false).unwrap(),
            p.logout_url(ORIGIN, "_l1", "nid", Some("_s1"), NOW)
                .unwrap(),
            p.logout_response_url(ORIGIN, "_a1", "_lr1", Some("r"), NOW)
                .unwrap(),
        ];
        for url in urls {
            assert!(url.contains("&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha256&Signature="), "{url}");
        }
    }

    #[test]
    fn keys_must_fit_the_algorithms() {
        let rsa = IssuerKey::rsa();
        let mut config = config(&rsa.public_pem());
        assert!(SamlProvider::new(&config, None).is_err());
        config.algorithms = vec!["RS256".into()];
        assert!(SamlProvider::new(&config, None).is_ok());
        let _ = std::fs::remove_file(&config.idp_certificate);
    }
}
