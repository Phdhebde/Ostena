//! RDS AAD Auth: a Windows machine joined to Entra ID ([MS-RDPBCGR] 2.2.18
//! and 5.4.5.4, ADR-0049 section 3).
//!
//! - [`SignIn`] is the part played with Microsoft: the address where the
//!   user signs in (authorization code, PKCE), the reading of the answer the
//!   browser brings back, the request of an access token bound to the key of
//!   the session, and the checks of what comes back;
//! - [`EntraLogon`] is the part played with the machine: one signed
//!   assertion per connection, with the nonce of the machine and a fresh
//!   nonce of Entra ID ([`Nonces`]).
//!
//! This module makes no request: the agent does ([`form_of_nonce`],
//! [`SignIn::token_form`]). The tokens are never logged, nor given to the
//! browser or the core.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_authn::{form, oidc};
use ostena_common::secret::SecretString;
use ostena_crypto::pop::PopKey;
use serde_json::Value;

use crate::error::RdpError;

/// Largest answer of Entra ID read.
pub const MAX_ANSWER: usize = 64 * 1024;
/// Largest nonce, from the machine or from Entra ID.
const MAX_NONCE: usize = 4096;
/// Clock difference admitted on an identity token, in seconds.
const SKEW: u64 = 120;

/// The body that asks Entra ID for a nonce ([MS-RDPBCGR] 4.11.3).
#[must_use]
pub fn form_of_nonce() -> &'static str {
    "grant_type=srv_challenge"
}

fn failed(why: impl Into<String>) -> RdpError {
    RdpError::Entra(why.into())
}

/// The application the customer registered in its tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// `https://login.microsoftonline.com`, or the one of a national cloud.
    pub authority: String,
    /// Identifier of the tenant.
    pub tenant: String,
    /// Identifier of the application.
    pub client_id: String,
    /// Where the browser comes back: the page of the portal.
    pub redirect_uri: String,
}

impl Application {
    /// Where the tokens are asked for.
    #[must_use]
    pub fn token_url(&self) -> String {
        format!("{}/{}/oauth2/v2.0/token", self.authority, self.tenant)
    }

    /// Where the nonces are asked for.
    #[must_use]
    pub fn nonce_url(&self) -> String {
        format!("{}/{}/oauth2/token", self.authority, self.tenant)
    }
}

/// 256 random bits, in base64url.
fn random() -> Result<String, RdpError> {
    ostena_crypto::rand::array::<32>()
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| RdpError::Internal)
}

/// The sign-in of one session.
pub struct SignIn {
    application: Application,
    account: String,
    resource: String,
    key: PopKey,
    state: String,
    nonce: String,
    verifier: SecretString,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("application", &self.application)
            .field("account", &self.account)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// Who signed in, for the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// Identifier of the person in the tenant (`oid`), if given.
    pub object: Option<String>,
}

impl SignIn {
    /// Draws the key and the values of a sign-in of `account`
    /// (`name@domain`) on the machine `target`, its DNS name.
    ///
    /// # Errors
    ///
    /// [`RdpError::Internal`] when nothing can be drawn.
    pub fn new(application: Application, account: &str, target: &str) -> Result<Self, RdpError> {
        Ok(Self {
            application,
            account: account.to_owned(),
            resource: format!("ms-device-service://termsrv.wvd.microsoft.com/name/{target}"),
            key: PopKey::generate().map_err(|_| RdpError::Internal)?,
            state: random()?,
            nonce: random()?,
            verifier: SecretString::from(random()?),
        })
    }

    /// The access to the machine, and who signed in.
    fn scope(&self) -> String {
        format!("{}/user_impersonation openid profile", self.resource)
    }

    /// Where the user signs in. The answer comes back in the fragment of the
    /// address: it is never sent to the core.
    #[must_use]
    pub fn address(&self) -> String {
        // SECRET-EXPOSURE: only the digest of the PKCE verifier leaves.
        #[expect(clippy::disallowed_methods)]
        let challenge = oidc::pkce_challenge(self.verifier.expose_secret());
        let a = &self.application;
        form::url(
            &format!("{}/{}/oauth2/v2.0/authorize", a.authority, a.tenant),
            &[
                ("client_id", &a.client_id),
                ("response_type", "code"),
                ("response_mode", "fragment"),
                ("redirect_uri", &a.redirect_uri),
                ("scope", &self.scope()),
                ("state", &self.state),
                ("nonce", &self.nonce),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("login_hint", &self.account),
            ],
        )
    }

    /// The form that exchanges the code in `answer`, the fragment the page
    /// brings back, for an access token.
    ///
    /// # Errors
    ///
    /// [`RdpError::Entra`] for the answer to another sign-in, a refusal
    /// (its short code is named), or no code.
    pub fn token_form(&self, answer: &str) -> Result<SecretString, RdpError> {
        let fields = form::parse(answer, ostena_frame::MAX_SIGN_IN)
            .map_err(|_| failed("réponse de la page de connexion illisible"))?;
        let state = form::get(&fields, "state").unwrap_or_default();
        if !ostena_crypto::constant_time_eq(state.as_bytes(), self.state.as_bytes()) {
            return Err(failed("réponse d'une autre connexion"));
        }
        if let Some(error) = form::get(&fields, "error") {
            return Err(failed(format!(
                "connexion refusée par Microsoft ({})",
                short(error)
            )));
        }
        let code = form::get(&fields, "code")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| failed("réponse sans code"))?;
        // Minified, and the thumbprint alone ([MS-RDPBCGR] 4.11.4).
        let confirmation =
            URL_SAFE_NO_PAD.encode(format!(r#"{{"kid":"{}"}}"#, self.key.thumbprint()));
        let a = &self.application;
        // SECRET-EXPOSURE: the PKCE verifier, sent to the token endpoint.
        #[expect(clippy::disallowed_methods)]
        let verifier = self.verifier.expose_secret();
        Ok(SecretString::from(form::body(&[
            ("client_id", &a.client_id),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &a.redirect_uri),
            ("scope", &self.scope()),
            ("code_verifier", verifier),
            ("req_cnf", &confirmation),
        ])))
    }

    /// Checks the answer of the token endpoint, received at `now`: a token
    /// bound to the key, and the person expected.
    ///
    /// The identity token comes straight from Entra ID over TLS: its
    /// signature adds nothing (OpenID Connect Core 3.1.3.7, item 6), its
    /// claims are checked.
    ///
    /// # Errors
    ///
    /// [`RdpError::Entra`], naming what is wrong and never a token.
    pub fn accept(
        self,
        (status, body): (u16, &[u8]),
        now: u64,
        nonces: Arc<dyn Nonces>,
    ) -> Result<(EntraLogon, Person), RdpError> {
        if status != 200 {
            let error = oidc::token_error(body).unwrap_or_else(|| format!("HTTP {status}"));
            return Err(failed(format!("jeton refusé par Microsoft ({error})")));
        }
        let answer: Value = serde_json::from_slice(body)
            .map_err(|_| failed("réponse de Microsoft illisible (jeton)"))?;
        let text = |name: &str| answer.get(name).and_then(Value::as_str);
        // A bearer token would serve whoever holds it.
        if !text("token_type").is_some_and(|t| t.eq_ignore_ascii_case("pop")) {
            return Err(failed("jeton non lié à la clé de la session"));
        }
        let access_token = text("access_token")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| failed("réponse de Microsoft sans jeton d'accès"))?;
        let person = self.person(text("id_token"), now)?;
        Ok((
            EntraLogon {
                username: self.account,
                resource: self.resource,
                key: self.key,
                access_token: SecretString::from(access_token.to_owned()),
                nonces,
            },
            person,
        ))
    }

    fn person(&self, token: Option<&str>, now: u64) -> Result<Person, RdpError> {
        let unread = || failed("jeton d'identité absent ou illisible");
        let token = token.ok_or_else(unread)?;
        let mut parts = token.split('.');
        let (Some(_), Some(claims), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(unread());
        };
        let claims = URL_SAFE_NO_PAD.decode(claims).map_err(|_| unread())?;
        let claims: Value = serde_json::from_slice(&claims).map_err(|_| unread())?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let same = |name: &str, expected: &str| {
            text(name).is_some_and(|value| value.eq_ignore_ascii_case(expected))
        };
        if text("nonce") != Some(self.nonce.as_str())
            || !same("aud", &self.application.client_id)
            || !same("tid", &self.application.tenant)
        {
            return Err(failed("jeton d'identité d'une autre demande"));
        }
        let expires = claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
        if expires.saturating_add(SKEW) < now {
            return Err(failed("jeton d'identité expiré : heure de l'agent ?"));
        }
        if !same("preferred_username", &self.account) {
            return Err(failed(format!(
                "une autre personne que « {} » s'est connectée",
                self.account
            )));
        }
        Ok(Person {
            object: text("oid").map(short),
        })
    }
}

/// A short printable value of Microsoft, for a message or the journal.
fn short(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(64)
        .collect()
}

/// The nonce in an answer of Entra ID ([MS-RDPBCGR] 4.11.3).
///
/// # Errors
///
/// [`RdpError::Entra`] for another answer.
pub fn nonce_of((status, body): (u16, &[u8])) -> Result<String, RdpError> {
    if status != 200 {
        return Err(failed(format!(
            "nonce refusé par Microsoft (HTTP {status})"
        )));
    }
    serde_json::from_slice::<Value>(body)
        .ok()
        .as_ref()
        .and_then(|v| v.get("Nonce"))
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty() && n.len() <= MAX_NONCE)
        .map(str::to_owned)
        .ok_or_else(|| failed("réponse de Microsoft illisible (nonce)"))
}

/// The future of [`Nonces::fresh`].
pub type Fresh<'a> = Pin<Box<dyn Future<Output = Result<String, RdpError>> + Send + 'a>>;

/// Where the nonces of Entra ID come from: one for each connection.
pub trait Nonces: Send + Sync + 'static {
    /// A nonce never used.
    fn fresh(&self) -> Fresh<'_>;
}

/// What opens a machine joined to Entra ID, for one session.
pub struct EntraLogon {
    /// The person, `name@domain`.
    pub username: String,
    resource: String,
    key: PopKey,
    access_token: SecretString,
    nonces: Arc<dyn Nonces>,
}

impl std::fmt::Debug for EntraLogon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntraLogon")
            .field("username", &self.username)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

impl EntraLogon {
    /// A nonce of Entra ID, for one connection.
    ///
    /// # Errors
    ///
    /// [`RdpError::Entra`].
    pub async fn nonce(&self) -> Result<String, RdpError> {
        self.nonces.fresh().await
    }

    /// The assertion ([MS-RDPBCGR] 2.2.18.2.1) for the machine that gave
    /// `server_nonce`, at `now`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] for a nonce out of bounds,
    /// [`RdpError::Internal`] when the signature fails.
    pub fn assertion(
        &self,
        server_nonce: &str,
        entra_nonce: &str,
        now: u64,
    ) -> Result<SecretString, RdpError> {
        if server_nonce.len() > MAX_NONCE {
            return Err(RdpError::Protocol("nonce de la cible trop long".into()));
        }
        let jwk: Value = serde_json::from_str(&self.key.jwk()).map_err(|_| RdpError::Internal)?;
        // SECRET-EXPOSURE: the access token goes in the assertion, which the
        // machine alone receives, once its certificate is checked.
        #[expect(clippy::disallowed_methods)]
        let payload = serde_json::json!({
            "ts": now.to_string(),
            "at": self.access_token.expose_secret(),
            "u": self.resource,
            "nonce": server_nonce,
            "cnf": { "jwk": jwk },
            "client_claims": serde_json::json!({ "aad_nonce": entra_nonce }).to_string(),
        });
        let payload = zeroize::Zeroizing::new(payload.to_string());
        self.key
            .sign_compact(payload.as_bytes())
            .map(SecretString::from)
            .map_err(|_| RdpError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "7d3c5f0a-1111-4222-8333-444455556666";
    const CLIENT: &str = "0c1d2e3f-aaaa-4bbb-8ccc-ddddeeeeffff";
    const NOW: u64 = 1_800_000_000;

    struct Never;
    impl Nonces for Never {
        fn fresh(&self) -> Fresh<'_> {
            Box::pin(async { Ok("n".to_owned()) })
        }
    }

    fn sign_in() -> SignIn {
        let application = Application {
            authority: "https://login.example".into(),
            tenant: TENANT.into(),
            client_id: CLIENT.into(),
            redirect_uri: "https://portal.example/signin.html".into(),
        };
        SignIn::new(application, "ada@corp.example", "pc-1.corp.example").unwrap()
    }

    fn claims(s: &SignIn, edit: impl Fn(&mut Value)) -> String {
        let mut claims = serde_json::json!({
            "aud": CLIENT, "tid": TENANT, "nonce": s.nonce, "exp": NOW + 3600,
            "preferred_username": "Ada@corp.example", "oid": "o-1",
        });
        edit(&mut claims);
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    fn answer(id_token: &str, token_type: &str) -> Vec<u8> {
        serde_json::json!({
            "token_type": token_type, "access_token": "at-1", "id_token": id_token,
        })
        .to_string()
        .into_bytes()
    }

    // SECRET-EXPOSURE: test only.
    #[expect(clippy::disallowed_methods)]
    fn shown(s: &SecretString) -> &str {
        s.expose_secret()
    }

    #[test]
    fn the_address_asks_for_one_machine_and_one_person() {
        let s = sign_in();
        let address = s.address();
        let (base, query) = address.split_once('?').unwrap();
        assert_eq!(
            base,
            format!("https://login.example/{TENANT}/oauth2/v2.0/authorize")
        );
        let fields = form::parse(query, 8192).unwrap();
        let get = |n| form::get(&fields, n).unwrap();
        assert_eq!(
            get("scope"),
            "ms-device-service://termsrv.wvd.microsoft.com/name/pc-1.corp.example/\
             user_impersonation openid profile"
        );
        assert_eq!(get("login_hint"), "ada@corp.example");
        assert_eq!(get("response_mode"), "fragment");
        assert_eq!(
            get("code_challenge"),
            oidc::pkce_challenge(shown(&s.verifier))
        );
        assert!(!address.contains(shown(&s.verifier)));
        assert!(ostena_frame::payload::SignInText::address(&address).is_ok());
    }

    #[test]
    fn the_answer_must_be_the_one_of_this_sign_in() {
        let s = sign_in();
        let good = format!("code=c%2B1&state={}&session_state=x", s.state);
        let body = s.token_form(&good).unwrap();
        let fields = form::parse(shown(&body), 8192).unwrap();
        assert_eq!(form::get(&fields, "code"), Some("c+1"));
        let cnf = URL_SAFE_NO_PAD
            .decode(form::get(&fields, "req_cnf").unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(cnf).unwrap(),
            format!(r#"{{"kid":"{}"}}"#, s.key.thumbprint())
        );
        for (bad, why) in [
            ("code=c&state=other".to_owned(), "autre connexion"),
            ("code=c".to_owned(), "autre connexion"),
            (format!("state={}", s.state), "sans code"),
            (
                format!(
                    "error=access_denied&error_description=secret&state={}",
                    s.state
                ),
                "(access_denied)",
            ),
        ] {
            let e = s.token_form(&bad).err().unwrap().to_string();
            assert!(e.contains(why) && !e.contains("secret"), "{e}");
        }
    }

    #[test]
    fn only_a_bound_token_of_the_person_is_accepted() {
        let accept = |edit: &dyn Fn(&mut Value), kind: &str| {
            let s = sign_in();
            let body = answer(&claims(&s, edit), kind);
            s.accept((200, &body), NOW, Arc::new(Never))
        };
        let (logon, person) = accept(&|_| (), "pop").unwrap();
        assert_eq!(logon.username, "ada@corp.example");
        assert_eq!(person.object.as_deref(), Some("o-1"));
        assert!(!format!("{logon:?}").contains("at-1"));
        for (why, edit) in [
            ("autre personne", ("preferred_username", "eve@corp.example")),
            ("autre demande", ("tid", "other")),
            ("autre demande", ("aud", "other")),
            ("autre demande", ("nonce", "other")),
            ("expiré", ("exp", "")),
        ] {
            let e = accept(&|c| c[edit.0] = edit.1.into(), "pop").unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        }
        let e = accept(&|_| (), "Bearer").unwrap_err();
        assert!(e.to_string().contains("non lié"));
        let refused = br#"{"error":"invalid_grant","error_description":"secret"}"#;
        let e = sign_in()
            .accept((400, refused), NOW, Arc::new(Never))
            .unwrap_err();
        assert!(e.to_string().contains("invalid_grant") && !e.to_string().contains("secret"));
    }

    #[test]
    fn the_assertion_carries_what_the_specification_asks() {
        let s = sign_in();
        let thumbprint = s.key.thumbprint();
        let body = answer(&claims(&s, |_| ()), "pop");
        let (logon, _) = s.accept((200, &body), NOW, Arc::new(Never)).unwrap();
        let jws = logon.assertion("ts-nonce", "aad-nonce", NOW).unwrap();
        let parts: Vec<&str> = shown(&jws).split('.').collect();
        let part = |i: usize| -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[i]).unwrap()).unwrap()
        };
        assert_eq!(part(0)["alg"], "RS256");
        assert_eq!(part(0)["kid"], thumbprint.as_str());
        let payload = part(1);
        assert_eq!(payload["ts"], "1800000000");
        assert_eq!(payload["at"], "at-1");
        assert_eq!(payload["nonce"], "ts-nonce");
        assert_eq!(payload["cnf"]["jwk"]["kty"], "RSA");
        assert_eq!(payload["client_claims"], r#"{"aad_nonce":"aad-nonce"}"#);
        assert_eq!(
            payload["u"],
            "ms-device-service://termsrv.wvd.microsoft.com/name/pc-1.corp.example"
        );
        assert!(logon.assertion(&"n".repeat(5000), "a", NOW).is_err());
    }

    #[test]
    fn nonces_of_entra_id() {
        assert_eq!(nonce_of((200, br#"{"Nonce":"AwAB"}"#)).unwrap(), "AwAB");
        for bad in [&b"{}"[..], b"", br#"{"Nonce":""}"#, br#"{"Nonce":1}"#] {
            assert!(nonce_of((200, bad)).is_err());
        }
        assert!(nonce_of((503, br#"{"Nonce":"AwAB"}"#)).is_err());
    }
}
