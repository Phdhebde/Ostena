//! The `OpenID` Connect providers of the portal (ADR-0021, sources
//! fédérées): authorization code flow with PKCE, ID token checks, JWK set
//! in cache, back-channel logout, RP-initiated logout.
//!
//! The browser holds the secret of a flow (256 bits, in the cookie
//! `__Host-ostena_sso`); the store keeps its SHA-256 only. The PKCE
//! verifier and the nonce are derived from that secret (HKDF-SHA-256,
//! distinct labels): the core stores neither, and the `state` alone (the
//! identifier of the flow) is useless without the cookie.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ostena_authn::jose::{JoseError, JwkSet};
use ostena_authn::oidc::{self, IdToken, LogoutToken, OidcError, Rules};
use ostena_authn::{Algorithm, form};
use ostena_common::config::{DirectoryTlsVersion, OidcSourceConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::directory::{DirectoryTls, anchors_from_pem, directory_client_config};
use tokio::sync::Mutex;

use super::federated::{Asserted, SsoCode, SsoError, display_of, login_of};
use super::https::{Body, Client, Endpoint};
use crate::error::CoreError;

/// The path of the redirection URI, under `core.web.origin`.
pub const CALLBACK_PATH: &str = "/api/v1/sso/oidc/callback";
/// Lifetime of a flow at the provider, seconds.
pub const FLOW_SECS: u64 = 600;
/// Least time between two reloads of the JWK set of a provider.
pub const JWKS_RELOAD: Duration = Duration::from_secs(60);
/// Largest JWK set read from an endpoint.
const MAX_JWKS: usize = ostena_authn::jose::MAX_JWKS;

/// The secrets of one flow, derived from the secret of the browser.
pub struct FlowSecrets {
    /// The PKCE verifier (43 base64url characters).
    pub verifier: SecretString,
    /// The nonce (43 base64url characters).
    pub nonce: String,
}

/// Derives the PKCE verifier and the nonce of a flow from the secret of
/// its browser cookie.
///
/// # Errors
///
/// [`CoreError::Keys`] if the derivation fails.
pub fn flow_secrets(browser: &SecretBytes) -> Result<FlowSecrets, CoreError> {
    let derive = |info: &[u8]| {
        ostena_crypto::hkdf::derive(b"ostena-oidc-flow-v1", browser, info, 32)
            .map_err(|e| CoreError::Keys(format!("dérivation du flux : {e}")))
    };
    let verifier = derive(b"pkce")?;
    let nonce = derive(b"nonce")?;
    // SECRET-EXPOSURE: the verifier is encoded once into its own secret;
    // the nonce goes to the provider in the clear by design.
    #[expect(clippy::disallowed_methods)]
    let (verifier, nonce) = (
        SecretString::from(URL_SAFE_NO_PAD.encode(verifier.expose_secret())),
        URL_SAFE_NO_PAD.encode(nonce.expose_secret()),
    );
    Ok(FlowSecrets { verifier, nonce })
}

/// The keys of a provider and when they were last read from its endpoint.
struct Keys {
    set: JwkSet,
    loaded: Option<tokio::time::Instant>,
}

/// One provider of `[[core.identity.oidc]]`, ready.
pub struct OidcProvider {
    /// The name of the source.
    pub name: String,
    /// The label of the login button.
    pub label: String,
    issuer: String,
    client_id: String,
    authorization: SecretString,
    authorization_endpoint: String,
    token_endpoint: Endpoint,
    jwks_endpoint: Option<Endpoint>,
    file_keys: JwkSet,
    end_session_endpoint: Option<String>,
    client: Client,
    algorithms: Vec<Algorithm>,
    scopes: String,
    username_claim: String,
    groups_claim: Option<String>,
    require_group: bool,
    groups: Vec<(String, String)>,
    strong_acr: Vec<String>,
    strong_amr: Vec<String>,
    acr_values: Option<String>,
    max_age: Option<u64>,
    skew: u64,
    keys: Mutex<Keys>,
}

impl std::fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcProvider")
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// `client_secret_basic` (RFC 6749 § 2.3.1): both parts form-encoded,
/// then base64.
fn basic_authorization(client_id: &str, secret: &SecretString) -> SecretString {
    let mut pair = String::with_capacity(256);
    form::encode_into(&mut pair, client_id);
    pair.push(':');
    // SECRET-EXPOSURE: the client secret is encoded once into the value of
    // the Authorization header, kept as a secret.
    #[expect(clippy::disallowed_methods)]
    form::encode_into(&mut pair, secret.expose_secret());
    let value = SecretString::from(format!("Basic {}", STANDARD.encode(pair.as_bytes())));
    zeroize::Zeroize::zeroize(&mut pair);
    value
}

fn sso(code: SsoCode, detail: impl Into<String>) -> SsoError {
    SsoError::new(code, detail)
}

fn oidc_error(e: OidcError) -> SsoError {
    let code = match e {
        OidcError::Jose(JoseError::Malformed | JoseError::Critical) | OidcError::Malformed => {
            SsoCode::Malformed
        }
        OidcError::Jose(_) => SsoCode::Signature,
        OidcError::TokenResponse => SsoCode::ProviderError,
        _ => SsoCode::Claims,
    };
    sso(code, e.to_string())
}

impl OidcProvider {
    /// The provider of `config`, its client secret already read; the JWK
    /// set of `jwks_file` loaded (the endpoint is read at the first need).
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] for a file that cannot be read,
    /// [`CoreError::Directory`] for a provider that cannot be used.
    pub fn new(config: &OidcSourceConfig, secret: &SecretString) -> Result<Self, CoreError> {
        let field = |f: &str| format!("core.identity.oidc « {} » {f}", config.name);
        let unusable = |f: &str, e: &dyn std::fmt::Display| {
            CoreError::Directory(format!("{} : {e}", field(f)))
        };
        let read = |f: &str, path: &Path| {
            std::fs::read(path)
                .map_err(|e| CoreError::Keys(format!("{} {} : {e}", field(f), path.display())))
        };
        let anchors = anchors_from_pem(&read("ca_bundle", &config.ca_bundle)?)
            .map_err(|e| unusable("ca_bundle", &e))?;
        let tls = match config.tls_min_version {
            DirectoryTlsVersion::Tls13 => DirectoryTls::Tls13,
            DirectoryTlsVersion::Tls12 => DirectoryTls::AllowTls12,
        };
        let tls = directory_client_config(&anchors, tls).map_err(|e| unusable("ca_bundle", &e))?;
        let file_keys = match &config.jwks_file {
            Some(path) => {
                JwkSet::parse(&read("jwks_file", path)?).map_err(|e| unusable("jwks_file", &e))?
            }
            None => JwkSet::default(),
        };
        let endpoint = |f: &str, url: &str| Endpoint::parse(url).map_err(|e| unusable(f, &e));
        let algorithms = config
            .algorithms
            .iter()
            .filter_map(|a| Algorithm::from_jose(a))
            .collect();
        Ok(Self {
            name: config.name.clone(),
            label: config.label.clone().unwrap_or_else(|| config.name.clone()),
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            authorization: basic_authorization(&config.client_id, secret),
            authorization_endpoint: config.authorization_endpoint.clone(),
            token_endpoint: endpoint("token_endpoint", &config.token_endpoint)?,
            jwks_endpoint: config
                .jwks_uri
                .as_deref()
                .map(|u| endpoint("jwks_uri", u))
                .transpose()?,
            file_keys,
            end_session_endpoint: config.end_session_endpoint.clone(),
            client: Client::new(
                tls,
                Duration::from_secs(u64::from(config.connect_timeout_secs) * 2),
            ),
            algorithms,
            scopes: config.scopes.join(" "),
            username_claim: config.username_claim.clone(),
            groups_claim: config.groups_claim.clone(),
            require_group: config.require_group,
            groups: config
                .groups
                .iter()
                .map(|r| (r.claim.clone(), r.group.clone()))
                .collect(),
            strong_acr: config.strong_acr.clone(),
            strong_amr: config.strong_amr.clone(),
            acr_values: config.acr_values.clone(),
            max_age: config.max_age_secs.map(u64::from),
            skew: u64::from(config.clock_skew_secs),
            keys: Mutex::new(Keys {
                set: JwkSet::default(),
                loaded: None,
            }),
        })
    }

    fn rules(&self) -> Rules<'_> {
        Rules {
            issuer: &self.issuer,
            client_id: &self.client_id,
            algorithms: &self.algorithms,
            skew_secs: self.skew,
            max_age_secs: self.max_age,
            username_claim: &self.username_claim,
            groups_claim: self.groups_claim.as_deref(),
        }
    }

    /// The redirection URI under `origin` (`core.web.origin`).
    pub fn redirect_uri(origin: &str) -> String {
        format!("{origin}{CALLBACK_PATH}")
    }

    /// The URL of the authorization request of a flow; `reauthenticate`
    /// asks the provider to authenticate the user again (`prompt=login`,
    /// `max_age=0`), whatever its own session.
    pub fn authorization_url(
        &self,
        origin: &str,
        state: &str,
        secrets: &FlowSecrets,
        reauthenticate: bool,
    ) -> String {
        // SECRET-EXPOSURE: only the S256 challenge of the verifier leaves.
        #[expect(clippy::disallowed_methods)]
        let challenge = oidc::pkce_challenge(secrets.verifier.expose_secret());
        let redirect = Self::redirect_uri(origin);
        let max_age = if reauthenticate {
            Some("0".to_owned())
        } else {
            self.max_age.map(|m| m.to_string())
        };
        let mut fields = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("scope", self.scopes.as_str()),
            ("state", state),
            ("nonce", secrets.nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(acr) = &self.acr_values {
            fields.push(("acr_values", acr));
        }
        if let Some(max_age) = &max_age {
            fields.push(("max_age", max_age));
        }
        if reauthenticate {
            fields.push(("prompt", "login"));
        }
        form::url(&self.authorization_endpoint, &fields)
    }

    /// The logout URL of the provider for a session that ends, if it has
    /// an end-session endpoint.
    pub fn logout_url(&self, origin: &str) -> Option<String> {
        let endpoint = self.end_session_endpoint.as_deref()?;
        let back = format!("{origin}/");
        Some(form::url(
            endpoint,
            &[
                ("client_id", self.client_id.as_str()),
                ("post_logout_redirect_uri", back.as_str()),
            ],
        ))
    }

    /// Exchanges `code` at the token endpoint; the ID token.
    ///
    /// # Errors
    ///
    /// [`SsoError`]: `SSO-E004` unreachable, `SSO-E003` refused.
    pub async fn exchange(
        &self,
        code: &str,
        verifier: &SecretString,
        origin: &str,
    ) -> Result<String, SsoError> {
        let redirect = Self::redirect_uri(origin);
        // SECRET-EXPOSURE: the verifier goes to the token endpoint only.
        #[expect(clippy::disallowed_methods)]
        let mut body = form::body(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", verifier.expose_secret()),
        ]);
        let answer = self
            .client
            .send(
                &self.token_endpoint,
                Body::Form {
                    form: &body,
                    authorization: Some(&self.authorization),
                },
                oidc::MAX_TOKEN_RESPONSE,
            )
            .await;
        zeroize::Zeroize::zeroize(&mut body);
        let (status, response) = answer.map_err(|e| {
            sso(
                SsoCode::Unreachable,
                format!("point de jeton {} : {e}", self.token_endpoint.url),
            )
        })?;
        if status != 200 {
            let error = oidc::token_error(&response).unwrap_or_default();
            return Err(sso(
                SsoCode::ProviderError,
                format!("point de jeton : statut {status} {error}"),
            ));
        }
        oidc::id_token_of_response(&response).map_err(oidc_error)
    }

    /// The keys: those of the file, then those of the endpoint, read at
    /// the first need and again when `refresh` (an unknown key), at most
    /// once per [`JWKS_RELOAD`].
    async fn keys(&self, refresh: bool) -> Result<JwkSet, SsoError> {
        let mut keys = self.keys.lock().await;
        let Some(endpoint) = &self.jwks_endpoint else {
            return Ok(self.file_keys.clone());
        };
        let due = keys
            .loaded
            .is_none_or(|t| refresh && t.elapsed() >= JWKS_RELOAD);
        if due {
            let (status, body) = self
                .client
                .send(endpoint, Body::Get, MAX_JWKS)
                .await
                .map_err(|e| sso(SsoCode::Unreachable, format!("JWKS {} : {e}", endpoint.url)))?;
            if status != 200 {
                return Err(sso(
                    SsoCode::Unreachable,
                    format!("JWKS {} : statut {status}", endpoint.url),
                ));
            }
            keys.set = JwkSet::parse(&body)
                .map_err(|e| sso(SsoCode::Unreachable, format!("JWKS {} : {e}", endpoint.url)))?;
            keys.loaded = Some(tokio::time::Instant::now());
            tracing::info!(event = "identity.jwks_loaded", source = %self.name, keys = keys.set.keys().len(), "clés du fournisseur OIDC lues");
        }
        let mut all = self.file_keys.keys().to_vec();
        all.extend(keys.set.keys().iter().cloned());
        Ok(JwkSet::new(all))
    }

    /// Runs `check` against the keys, reloading them once if no key fits.
    async fn with_keys<T>(
        &self,
        check: impl Fn(&JwkSet) -> Result<T, OidcError>,
    ) -> Result<T, SsoError> {
        match check(&self.keys(false).await?) {
            Err(OidcError::Jose(JoseError::UnknownKey)) => {
                check(&self.keys(true).await?).map_err(oidc_error)
            }
            other => other.map_err(oidc_error),
        }
    }

    /// Checks an ID token of a flow whose nonce is `nonce`, at `now`.
    ///
    /// # Errors
    ///
    /// [`SsoError`].
    pub async fn validate(&self, token: &str, nonce: &str, now: u64) -> Result<IdToken, SsoError> {
        self.validate_since(token, nonce, now, None).await
    }

    /// [`Self::validate`], and with `since` (the start of a
    /// re-authentication flow) an `auth_time` present and not before it,
    /// within the clock tolerance.
    ///
    /// # Errors
    ///
    /// [`SsoError`].
    pub async fn validate_since(
        &self,
        token: &str,
        nonce: &str,
        now: u64,
        since: Option<u64>,
    ) -> Result<IdToken, SsoError> {
        let mut rules = self.rules();
        if let Some(since) = since {
            rules.max_age_secs = Some(now.saturating_sub(since));
        }
        self.with_keys(|keys| oidc::validate_id_token(token, keys, &rules, nonce, now))
            .await
    }

    /// Checks a back-channel logout token at `now`.
    ///
    /// # Errors
    ///
    /// [`SsoError`].
    pub async fn validate_logout(&self, token: &str, now: u64) -> Result<LogoutToken, SsoError> {
        let rules = self.rules();
        self.with_keys(|keys| oidc::validate_logout_token(token, keys, &rules, now))
            .await
    }

    /// What an accepted ID token asserts: identifier, login name, groups of
    /// the core, admission.
    ///
    /// # Errors
    ///
    /// [`SsoError`] (`SSO-E009`) if the login name claim is absent or not a
    /// valid name.
    pub fn asserted(&self, token: &IdToken) -> Result<Asserted, SsoError> {
        let login = token
            .username
            .as_deref()
            .and_then(login_of)
            .ok_or_else(|| {
                sso(
                    SsoCode::User,
                    format!(
                        "revendication « {} » absente ou nom invalide",
                        self.username_claim
                    ),
                )
            })?;
        let mut groups: Vec<String> = self
            .groups
            .iter()
            .filter(|(claim, _)| token.groups.iter().any(|g| g == claim))
            .map(|(_, group)| group.clone())
            .collect();
        groups.sort();
        groups.dedup();
        Ok(Asserted {
            external_id: token.subject.clone(),
            display_name: display_of(token.display_name.as_deref(), &login),
            login,
            admitted: !self.require_group || !groups.is_empty(),
            groups,
        })
    }

    /// Whether `token` attests a strong authentication at the provider
    /// (`acr` in `strong_acr`, or an `amr` value in `strong_amr`).
    pub fn strong(&self, token: &IdToken) -> bool {
        token
            .acr
            .as_ref()
            .is_some_and(|acr| self.strong_acr.contains(acr))
            || token.amr.iter().any(|m| self.strong_amr.contains(m))
    }
}

/// The OIDC providers of the configuration.
#[derive(Debug, Default)]
pub struct OidcProviders {
    providers: Vec<Arc<OidcProvider>>,
}

impl OidcProviders {
    /// The providers of `configs`; their client secrets read from their
    /// files or from `credentials`.
    ///
    /// # Errors
    ///
    /// As [`OidcProvider::new`], and for a secret that cannot be read.
    pub fn load(
        configs: &[OidcSourceConfig],
        credentials: Option<&Path>,
    ) -> Result<Self, CoreError> {
        let mut providers = Vec::with_capacity(configs.len());
        for (i, config) in configs.iter().enumerate() {
            let secret = super::read_password(
                &format!("core.identity.oidc[{i}].client_secret"),
                &config.client_secret,
                credentials,
            )?;
            providers.push(Arc::new(OidcProvider::new(config, &secret)?));
        }
        Ok(Self { providers })
    }

    /// Providers already built (tests).
    pub fn from_providers(providers: Vec<Arc<OidcProvider>>) -> Self {
        Self { providers }
    }

    /// The providers.
    pub fn all(&self) -> &[Arc<OidcProvider>] {
        &self.providers
    }

    /// The provider named `name`.
    pub fn get(&self, name: &str) -> Option<&Arc<OidcProvider>> {
        self.providers.iter().find(|p| p.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_secrets_are_distinct_and_stable() {
        let browser = SecretBytes::from(vec![7u8; 32]);
        let a = flow_secrets(&browser).unwrap();
        let b = flow_secrets(&browser).unwrap();
        assert_eq!(a.nonce, b.nonce);
        assert_eq!(a.nonce.len(), 43);
        // SECRET-EXPOSURE: test compares derived values.
        #[expect(clippy::disallowed_methods)]
        let (va, vb) = (a.verifier.expose_secret(), b.verifier.expose_secret());
        assert_eq!(va, vb);
        assert_ne!(va, a.nonce.as_str());
        let other = flow_secrets(&SecretBytes::from(vec![8u8; 32])).unwrap();
        assert_ne!(other.nonce, a.nonce);
    }

    #[test]
    fn basic_authorization_encodes_both_parts() {
        let value = basic_authorization("client:1", &SecretString::from("p@ss w".to_owned()));
        // SECRET-EXPOSURE: test decodes the header it built.
        #[expect(clippy::disallowed_methods)]
        let text = value.expose_secret().to_owned();
        let decoded = STANDARD
            .decode(text.strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(decoded, b"client%3A1:p%40ss%20w");
    }
}
