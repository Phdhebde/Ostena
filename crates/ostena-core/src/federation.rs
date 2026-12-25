//! Ostena as the identity provider of web applications (ADR-0047):
//! `OpenID` Connect, the authorization code flow, and SAML 2.0.
//!
//! - [`clients`]: the applications that trust it, declared in the inventory
//!   (`ostena core federation`);
//! - [`flow`]: a request of an application, the choice of its account, the
//!   code, the tokens. An assertion only comes out of a grant
//!   ([`crate::access::federated`]);
//! - [`saml`]: what SAML 2.0 does otherwise;
//! - [`carried`]: the applications that an agent opens, whose assertion it
//!   carries itself;
//! - [`sessions`]: the end of what was opened, told to the application;
//! - [`listener`]: the routes that the servers of the applications call.

pub mod carried;
pub mod clients;
pub mod flow;
pub mod listener;
pub mod saml;
pub mod sessions;
pub(crate) mod start;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_authn::provider::{self, Endpoints};
use ostena_common::config::CoreFederationConfig;
use ostena_common::secret::SecretString;
use ostena_crypto::assertion_signer::AssertionSigner;
use ostena_crypto::sha256;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::api::Attempts;
use crate::audit::Recorder;
use crate::error::CoreError;
use crate::grant_keys::GrantAuthority;
use crate::identity::https;
use crate::policy::Policies;
use saml::Certificates;

/// The authorization endpoint, on the listener of the portal.
pub const AUTHORIZE_PATH: &str = "/api/v1/federation/oidc/authorize";
/// The discovery document.
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
/// The keys that verify the assertions.
pub const KEYS_PATH: &str = "/api/v1/federation/oidc/keys";
/// Where a code is exchanged.
pub const TOKEN_PATH: &str = "/api/v1/federation/oidc/token";
/// What an access token gives.
pub const USERINFO_PATH: &str = "/api/v1/federation/oidc/userinfo";

/// Requests of the servers of the applications, by source and minute.
const REQUESTS_PER_MINUTE: u32 = 600;

/// Why something is refused: a stable code. The application gets the error
/// of its protocol, without it; the person sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FedCode {
    /// Unknown application, or an address it did not declare.
    UnknownClient,
    /// A request out of the profile.
    Request,
    /// A request unknown, expired or already answered.
    Expired,
    /// The application did not prove who it is.
    ClientProof,
    /// A code unknown, expired, already used, or of another request.
    Code,
    /// An access token unknown or expired.
    Token,
    /// The application needs RSA, and no RSA key is configured.
    NoRsaKey,
    /// Too many requests wait for their person.
    Busy,
    /// The application is opened by an agent only.
    ByAgent,
}

impl FedCode {
    /// Every code, in order.
    pub const ALL: [Self; 9] = [
        Self::UnknownClient,
        Self::Request,
        Self::Expired,
        Self::ClientProof,
        Self::Code,
        Self::Token,
        Self::NoRsaKey,
        Self::Busy,
        Self::ByAgent,
    ];

    /// The code, e.g. `FED-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownClient => "FED-E001",
            Self::Request => "FED-E002",
            Self::Expired => "FED-E003",
            Self::ClientProof => "FED-E004",
            Self::Code => "FED-E005",
            Self::Token => "FED-E006",
            Self::NoRsaKey => "FED-E007",
            Self::Busy => "FED-E008",
            Self::ByAgent => "FED-E009",
        }
    }

    /// What the person reads.
    pub const fn label(self) -> &'static str {
        match self {
            Self::UnknownClient => "application inconnue, ou adresse de retour non déclarée",
            Self::Request => "demande de l'application refusée",
            Self::Expired => "demande expirée ou déjà utilisée : repartez de l'application",
            Self::ClientProof => "application non authentifiée",
            Self::Code => "code refusé",
            Self::Token => "jeton refusé",
            Self::NoRsaKey => "application à signature RSA, sans clé RSA configurée",
            Self::Busy => "trop de demandes en attente : réessayez dans un instant",
            Self::ByAgent => "cette application s'ouvre depuis le portail",
        }
    }
}

/// The keys of `[core.federation]`.
#[derive(Debug)]
pub struct FederationKeys {
    /// Signs for the applications.
    pub signer: AssertionSigner,
    /// Signs for those admitted to RSA (ADR-0009).
    pub rsa: Option<AssertionSigner>,
    /// Published without signing.
    pub published: Vec<AssertionSigner>,
}

impl FederationKeys {
    /// Every key: the one that signs first.
    pub fn all(&self) -> impl Iterator<Item = &AssertionSigner> {
        std::iter::once(&self.signer)
            .chain(&self.rsa)
            .chain(&self.published)
    }
}

/// The identity provider of a running core.
#[derive(Debug)]
pub struct Federation {
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    grants: Arc<GrantAuthority>,
    keys: Arc<FederationKeys>,
    /// What the SAML applications know them by.
    certificates: Certificates,
    /// What the applications know Ostena by.
    issuer: String,
    /// The origin of the portal.
    portal: String,
    /// Whether the servers of the applications have a listener of their own.
    separate: bool,
    /// The documents served as they are.
    jwks: String,
    discovery: String,
    /// The requests of the servers of the applications, by source.
    attempts: Attempts,
    /// Tells the applications of the end of a session; `None`: nobody.
    logout: Option<https::Client>,
}

/// What the identity provider needs of the running core.
#[derive(Debug)]
pub struct Parts {
    /// The database.
    pub pool: PgPool,
    /// The audit chain.
    pub recorder: Arc<Recorder>,
    /// The access decision point.
    pub policies: Arc<Policies>,
    /// Signs the grants.
    pub grants: Arc<GrantAuthority>,
    /// Sign the assertions.
    pub keys: Arc<FederationKeys>,
    /// The certificates of these keys.
    pub certificates: Certificates,
    /// Calls the applications.
    pub logout: Option<https::Client>,
}

impl Federation {
    /// The provider of `settings`, whose portal has the origin `portal`.
    pub fn new(settings: &CoreFederationConfig, portal: &str, parts: Parts) -> Self {
        let issuer = settings.issuer.as_deref().unwrap_or(portal).to_owned();
        let at = |path: &str| format!("{issuer}{path}");
        let discovery = provider::discovery(
            &Endpoints {
                issuer: &issuer,
                authorization: &format!("{portal}{AUTHORIZE_PATH}"),
                token: &at(TOKEN_PATH),
                userinfo: &at(USERINFO_PATH),
                keys: &at(KEYS_PATH),
            },
            parts.keys.rsa.is_some(),
        );
        let jwks = provider::jwks(parts.keys.all());
        Self {
            pool: parts.pool,
            recorder: parts.recorder,
            policies: parts.policies,
            grants: parts.grants,
            keys: parts.keys,
            certificates: parts.certificates,
            issuer,
            portal: portal.to_owned(),
            separate: settings.listen.is_some(),
            jwks,
            discovery,
            attempts: Attempts::new(REQUESTS_PER_MINUTE),
            logout: parts.logout,
        }
    }

    /// Whether the listener of the portal serves the servers of the
    /// applications too.
    pub fn on_the_portal(&self) -> bool {
        !self.separate
    }

    /// The key that signs for an application.
    fn signer(&self, rsa: bool) -> Option<&AssertionSigner> {
        if rsa {
            self.keys.rsa.as_ref()
        } else {
            Some(&self.keys.signer)
        }
    }
}

/// `prefix` and 256 random bits in base64url, with their SHA-256: with that
/// much entropy, nothing a slow hash would protect.
fn new_token(prefix: &str) -> Result<(SecretString, [u8; 32]), CoreError> {
    let random = |e: ostena_crypto::CryptoError| CoreError::Keys(format!("aléa : {e}"));
    let raw = Zeroizing::new(ostena_crypto::rand::array::<32>().map_err(random)?);
    let mut text = String::with_capacity(prefix.len() + 43);
    text.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(raw.as_slice(), &mut text);
    let digest = sha256::digest(text.as_bytes());
    Ok((SecretString::from(text), digest))
}

fn new_id() -> Result<Uuid, CoreError> {
    Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        for (n, code) in FedCode::ALL.iter().enumerate() {
            assert_eq!(code.as_str(), format!("FED-E{:03}", n + 1));
            assert_ne!(code.label(), "");
        }
    }
}
