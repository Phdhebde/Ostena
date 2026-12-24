//! Authentication to the application on behalf of the user (ADR-0030,
//! PR 7b2): the agent plays the account of the access with its secret,
//! which never reaches the browser.
//!
//! - **Basic** (RFC 7617): `Authorization: Basic base64(account:secret)` on
//!   every request relayed; the `Authorization` header of the browser is
//!   removed, and so is `WWW-Authenticate` from the responses (the browser
//!   would otherwise prompt for credentials the user must not type).
//! - **Header**: a named header, its value a fixed prefix then the secret,
//!   on every request; the header of the same name sent by the browser is
//!   removed. A header the proxy owns (`Host`, `Cookie`, connection
//!   headers, `Origin`, what describes the bastion…) cannot be named.
//! - **Form**: once at the start of the session, a `GET` of the login page
//!   (its cookies, often a pre-session one, go to the jar), then a `POST`
//!   of the form (`application/x-www-form-urlencoded`: the account and the
//!   secret in the fields named by the inventory) to the entry origin. The
//!   cookies set by the application stay in the jar of the agent. With
//!   `hidden_fields`, the page is read too ([`crate::form`]): its hidden
//!   fields (anti-CSRF token) and its submit button go with the form, and
//!   a login that fails closes the session to the browser.
//!
//! The secret is held in a [`SecretString`], zeroed when the session ends
//! (Basic, header) or as soon as the form left; the header values built from it are marked sensitive and built
//! per request, the form body in a zeroed buffer.

use base64::Engine as _;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use ostena_common::api::portal::WebAuth;
use ostena_common::secret::SecretString;
use zeroize::Zeroizing;

use crate::error::{Code, Denial, SpecError};
use crate::form::PageFields;

/// Headers an authentication header may never be: those the proxy owns,
/// removes or rewrites (ADR-0030, section 5).
const FORBIDDEN: [&str; 20] = [
    "host",
    "cookie",
    "cookie2",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
    "content-length",
    "content-type",
    "origin",
    "referer",
    "forwarded",
    "via",
    "x-real-ip",
    "accept-encoding",
];

/// Prefixes an authentication header may never start with.
const FORBIDDEN_PREFIXES: [&str; 4] = ["x-ostena-", "x-forwarded-", "sec-", "proxy-"];

/// Longest form field name, header name and prefix.
const MAX_NAME: usize = 64;

/// Checks the name of an authentication header.
///
/// # Errors
///
/// A French reason, for a name that is not a token of at most 64 bytes, or
/// that the proxy owns.
pub fn check_header_name(name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    if name.is_empty()
        || name.len() > MAX_NAME
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || HeaderName::from_bytes(name.as_bytes()).is_err()
    {
        return Err("nom d'en-tête [A-Za-z0-9-], 1 à 64 octets".into());
    }
    if FORBIDDEN.contains(&lower.as_str())
        || FORBIDDEN_PREFIXES.iter().any(|p| lower.starts_with(p))
    {
        return Err(format!("en-tête « {name} » réservé au proxy"));
    }
    Ok(())
}

/// Checks the path and the fields of a login form.
///
/// # Errors
///
/// A French reason, for a path that is not absolute, has a fragment or
/// leaves the allowed characters, or for fields that are not distinct
/// names of at most 64 bytes.
pub fn check_form(path: &str, username_field: &str, password_field: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 256
        || path.contains('#')
        || path.contains('\\')
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || hyper::Uri::try_from(path).is_err()
    {
        return Err("chemin du formulaire : /…, 256 octets au plus, sans fragment".into());
    }
    let field = |f: &str| {
        !f.is_empty()
            && f.len() <= MAX_NAME
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'[' | b']'))
    };
    if !field(username_field) || !field(password_field) || username_field == password_field {
        return Err("champs du formulaire : deux noms distincts [A-Za-z0-9_.[]-]".into());
    }
    Ok(())
}

/// How the engine authenticates to the application.
#[derive(Default)]
pub enum AppAuth {
    /// Nothing played.
    #[default]
    None,
    /// `Authorization: Basic` on every request.
    Basic {
        /// The account name (no `:`).
        user: String,
        /// Its secret.
        password: SecretString,
    },
    /// A header on every request.
    Header {
        /// The header name ([`check_header_name`]).
        name: String,
        /// Written before the secret.
        prefix: String,
        /// The secret.
        secret: SecretString,
    },
    /// A login form posted at the start of the session.
    Form {
        /// The path on the entry origin ([`check_form`]).
        path: String,
        /// The field of the account.
        username_field: String,
        /// The field of the secret.
        password_field: String,
        /// The hidden fields of the login page are read and sent.
        hidden_fields: bool,
        /// The account name.
        user: String,
        /// Its secret.
        password: SecretString,
    },
}

impl std::fmt::Debug for AppAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

impl Clone for AppAuth {
    fn clone(&self) -> Self {
        let copy = |s: &SecretString| {
            // SECRET-EXPOSURE: copied into another zeroed secret.
            #[expect(clippy::disallowed_methods)]
            SecretString::from(s.expose_secret().to_owned())
        };
        match self {
            Self::None => Self::None,
            Self::Basic { user, password } => Self::Basic {
                user: user.clone(),
                password: copy(password),
            },
            Self::Header {
                name,
                prefix,
                secret,
            } => Self::Header {
                name: name.clone(),
                prefix: prefix.clone(),
                secret: copy(secret),
            },
            Self::Form {
                path,
                username_field,
                password_field,
                hidden_fields,
                user,
                password,
            } => Self::Form {
                path: path.clone(),
                username_field: username_field.clone(),
                password_field: password_field.clone(),
                hidden_fields: *hidden_fields,
                user: user.clone(),
                password: copy(password),
            },
        }
    }
}

/// A secret that can go into a header value: printable ASCII or spaces,
/// nothing else (no CR, LF or NUL).
fn header_safe(text: &str) -> bool {
    text.bytes()
        .all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic())
}

impl AppAuth {
    /// The authentication declared by the inventory, `auth`, played with
    /// `account` and the secret given by `secret`, read only when the kind
    /// needs one.
    ///
    /// # Errors
    ///
    /// The error of `secret`.
    pub fn of<E>(
        auth: &WebAuth,
        account: &str,
        secret: impl FnOnce() -> Result<SecretString, E>,
    ) -> Result<Self, E> {
        Ok(match auth {
            WebAuth::None {} => Self::None,
            WebAuth::Basic {} => Self::Basic {
                user: account.to_owned(),
                password: secret()?,
            },
            WebAuth::Header { name, prefix } => Self::Header {
                name: name.clone(),
                prefix: prefix.clone(),
                secret: secret()?,
            },
            WebAuth::Form {
                path,
                username_field,
                password_field,
                hidden_fields,
            } => Self::Form {
                path: path.clone(),
                username_field: username_field.clone(),
                password_field: password_field.clone(),
                hidden_fields: *hidden_fields,
                user: account.to_owned(),
                password: secret()?,
            },
        })
    }

    /// Its name, in the logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic { .. } => "basic",
            Self::Header { .. } => "header",
            Self::Form { .. } => "form",
        }
    }

    pub(crate) fn validate(&self) -> Result<(), SpecError> {
        match self {
            Self::None => Ok(()),
            Self::Basic { user, password } => {
                // SECRET-EXPOSURE: checked, nothing kept.
                #[expect(clippy::disallowed_methods)]
                let secret_ok = !password.expose_secret().chars().any(char::is_control);
                if user.is_empty() || user.contains(':') || user.chars().any(char::is_control) {
                    return Err(SpecError(
                        "compte de l'authentification Basic invalide (« : » ou contrôle)".into(),
                    ));
                }
                if !secret_ok {
                    return Err(SpecError(
                        "secret de l'authentification Basic invalide".into(),
                    ));
                }
                Ok(())
            }
            Self::Header {
                name,
                prefix,
                secret,
            } => {
                check_header_name(name).map_err(SpecError)?;
                // SECRET-EXPOSURE: checked, nothing kept.
                #[expect(clippy::disallowed_methods)]
                let secret_ok = header_safe(secret.expose_secret());
                if prefix.len() > MAX_NAME || !header_safe(prefix) || !secret_ok {
                    return Err(SpecError(
                        "valeur de l'en-tête d'authentification invalide".into(),
                    ));
                }
                Ok(())
            }
            Self::Form {
                path,
                username_field,
                password_field,
                user,
                ..
            } => {
                check_form(path, username_field, password_field).map_err(SpecError)?;
                if user.is_empty() {
                    return Err(SpecError("compte du formulaire vide".into()));
                }
                Ok(())
            }
        }
    }

    /// Removes from a browser request what would stand for the
    /// authentication played, then adds it (Basic, header).
    pub(crate) fn apply(&self, headers: &mut HeaderMap) -> Result<(), Denial> {
        let bad = || Denial::new(Code::InvalidSpec, "authentification inapplicable");
        match self {
            Self::None | Self::Form { .. } => Ok(()),
            Self::Basic { user, password } => {
                headers.remove(header::AUTHORIZATION);
                let mut credentials = Zeroizing::new(Vec::with_capacity(user.len() + 64));
                credentials.extend_from_slice(user.as_bytes());
                credentials.push(b':');
                // SECRET-EXPOSURE: encoded into a sensitive header value,
                // the buffers zeroed.
                #[expect(clippy::disallowed_methods)]
                credentials.extend_from_slice(password.expose_secret().as_bytes());
                let mut text = Zeroizing::new(String::from("Basic "));
                base64::engine::general_purpose::STANDARD.encode_string(&*credentials, &mut text);
                let mut value = HeaderValue::from_str(&text).map_err(|_| bad())?;
                value.set_sensitive(true);
                headers.insert(header::AUTHORIZATION, value);
                Ok(())
            }
            Self::Header {
                name,
                prefix,
                secret,
            } => {
                let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| bad())?;
                headers.remove(&name);
                let mut text = Zeroizing::new(String::with_capacity(prefix.len() + 64));
                text.push_str(prefix);
                // SECRET-EXPOSURE: written into a sensitive header value,
                // the buffer zeroed.
                #[expect(clippy::disallowed_methods)]
                text.push_str(secret.expose_secret());
                let mut value = HeaderValue::from_str(&text).map_err(|_| bad())?;
                value.set_sensitive(true);
                headers.insert(name, value);
                Ok(())
            }
        }
    }

    /// Removes from a response of the application what would make the
    /// browser ask for credentials the bastion plays (Basic).
    pub(crate) fn strip_response(&self, headers: &mut HeaderMap) {
        if matches!(self, Self::Basic { .. }) {
            headers.remove(header::WWW_AUTHENTICATE);
        }
    }

    /// The login form of the session, if it has one.
    pub(crate) fn form(&self) -> Option<LoginForm<'_>> {
        let Self::Form {
            path,
            username_field,
            password_field,
            hidden_fields,
            ..
        } = self
        else {
            return None;
        };
        Some(LoginForm {
            path,
            username_field,
            password_field,
            hidden_fields: *hidden_fields,
        })
    }

    /// Takes the secret of a login form out: it serves once, then it is
    /// erased, while the rest of the session goes on.
    pub(crate) fn take_form_secret(&mut self) -> Option<SecretString> {
        match self {
            Self::Form { password, .. } => {
                let empty = SecretString::from(String::new());
                Some(std::mem::replace(password, empty))
            }
            _ => None,
        }
    }

    /// The body of the login form for `password`, with what its page adds (`page`: the
    /// hidden fields first, the submit button last, as in most pages).
    /// Empty for another kind.
    pub(crate) fn form_body(
        &self,
        password: &SecretString,
        page: &PageFields,
    ) -> Zeroizing<Vec<u8>> {
        let Self::Form {
            username_field,
            password_field,
            user,
            ..
        } = self
        else {
            return Zeroizing::default();
        };
        // SECRET-EXPOSURE: encoded into the zeroed body of the login form.
        #[expect(clippy::disallowed_methods)]
        let secret = password.expose_secret().as_bytes();
        let own = [
            (username_field.as_bytes(), user.as_bytes()),
            (password_field.as_bytes(), secret),
        ];
        let text = |(n, v): &'_ (String, String)| (n.len() + v.len()) * 3 + 2;
        // Never grown: a buffer left behind would hold the secret.
        let capacity = page
            .hidden
            .iter()
            .chain(&page.button)
            .map(text)
            .sum::<usize>()
            + own
                .iter()
                .map(|(n, v)| (n.len() + v.len()) * 3 + 2)
                .sum::<usize>();
        let mut body = Zeroizing::new(Vec::with_capacity(capacity));
        let hidden = page
            .hidden
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()));
        let button = page
            .button
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()));
        for (name, value) in hidden.chain(own).chain(button) {
            if !body.is_empty() {
                body.push(b'&');
            }
            form_encode(name, &mut body);
            body.push(b'=');
            form_encode(value, &mut body);
        }
        body
    }
}

/// The settings of a login form.
#[derive(Clone, Copy)]
pub(crate) struct LoginForm<'a> {
    pub(crate) path: &'a str,
    pub(crate) username_field: &'a str,
    pub(crate) password_field: &'a str,
    pub(crate) hidden_fields: bool,
}

/// `application/x-www-form-urlencoded` (WHATWG URL, § 5.2): unreserved
/// bytes as they are, space as `+`, every other byte `%XX`.
fn form_encode(bytes: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(b),
            b' ' => out.push(b'+'),
            _ => out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    #[test]
    fn basic_replaces_what_the_browser_sent() {
        let auth = AppAuth::Basic {
            user: "Aladdin".into(),
            password: secret("open sesame"),
        };
        auth.validate().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Zm9vOmJhcg=="),
        );
        auth.apply(&mut h).unwrap();
        let values: Vec<_> = h.get_all(header::AUTHORIZATION).iter().collect();
        assert_eq!(values.len(), 1);
        // RFC 7617, § 2.
        assert_eq!(values[0], "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert!(values[0].is_sensitive());
        let mut resp = HeaderMap::new();
        resp.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=x"),
        );
        auth.strip_response(&mut resp);
        assert!(resp.is_empty());
        assert_eq!(format!("{auth:?}"), "basic", "never the secret");
    }

    #[test]
    fn the_secret_is_read_only_when_needed() {
        let never = || -> Result<SecretString, &str> { Err("not read") };
        let auth = AppAuth::of(&WebAuth::None {}, "adm", never).unwrap();
        assert_eq!(auth.kind(), "none");
        assert_eq!(
            AppAuth::of(&WebAuth::Basic {}, "adm", never).unwrap_err(),
            "not read"
        );
        let form = WebAuth::Form {
            path: "/login".into(),
            username_field: "user".into(),
            password_field: "pass".into(),
            hidden_fields: false,
        };
        let mut auth = AppAuth::of(&form, "adm", || Ok::<_, ()>(secret("p"))).unwrap();
        auth.validate().unwrap();
        let password = auth.take_form_secret().unwrap();
        let form = auth.form().unwrap();
        assert_eq!(form.path, "/login");
        assert_eq!(
            &auth.form_body(&password, &PageFields::default())[..],
            b"user=adm&pass=p"
        );
        let page = PageFields {
            hidden: vec![("t[k]".into(), "a&b".into()), ("e".into(), String::new())],
            button: Some(("login".into(), "1".into())),
        };
        let body = auth.form_body(&password, &page);
        assert_eq!(&body[..], b"t%5Bk%5D=a%26b&e=&user=adm&pass=p&login=1");
        assert!(body.len() <= body.capacity());
        // Nothing of it is left in the session.
        let left = auth.take_form_secret().unwrap();
        assert_eq!(
            &auth.form_body(&left, &PageFields::default())[..],
            b"user=adm&pass="
        );
        let header = WebAuth::Header {
            name: "X-Key".into(),
            prefix: String::new(),
        };
        let auth = AppAuth::of(&header, "adm", || Ok::<_, ()>(secret("k"))).unwrap();
        assert_eq!(auth.kind(), "header");
        let mut auth = auth;
        assert!(auth.take_form_secret().is_none(), "kept: on every request");
    }

    #[test]
    fn a_header_replaces_its_namesake() {
        let auth = AppAuth::Header {
            name: "X-Api-Key".into(),
            prefix: "Bearer ".into(),
            secret: secret("s3cr3t"),
        };
        auth.validate().unwrap();
        let mut h = HeaderMap::new();
        h.append("x-api-key", HeaderValue::from_static("forged"));
        h.append("x-api-key", HeaderValue::from_static("forged2"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("kept"));
        auth.apply(&mut h).unwrap();
        let values: Vec<_> = h.get_all("x-api-key").iter().collect();
        assert_eq!(values, ["Bearer s3cr3t"]);
        assert_eq!(h.get(header::AUTHORIZATION).unwrap(), "kept");
        let mut resp = HeaderMap::new();
        resp.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        auth.strip_response(&mut resp);
        assert_eq!(resp.len(), 1);
    }

    #[test]
    fn what_cannot_be_played_is_refused() {
        for name in [
            "Host",
            "cookie",
            "Content-Length",
            "Origin",
            "X-Ostena-Grant",
            "Sec-Fetch-Site",
            "proxy-x",
            "X-Forwarded-For",
            "",
            "X Key",
            "Ключ",
        ] {
            assert!(check_header_name(name).is_err(), "{name}");
        }
        assert!(check_header_name("Authorization").is_ok());
        for bad in [
            AppAuth::Basic {
                user: "a:b".into(),
                password: secret("x"),
            },
            AppAuth::Basic {
                user: "a".into(),
                password: secret("x\ny"),
            },
            AppAuth::Header {
                name: "X-Key".into(),
                prefix: String::new(),
                secret: secret("a\r\nInjected: 1"),
            },
            AppAuth::Form {
                path: "//evil.example/login".into(),
                username_field: "u".into(),
                password_field: "p".into(),
                hidden_fields: false,
                user: "a".into(),
                password: secret("x"),
            },
            AppAuth::Form {
                path: "/login#x".into(),
                username_field: "u".into(),
                password_field: "p".into(),
                hidden_fields: false,
                user: "a".into(),
                password: secret("x"),
            },
            AppAuth::Form {
                path: "/login".into(),
                username_field: "u".into(),
                password_field: "u".into(),
                hidden_fields: false,
                user: "a".into(),
                password: secret("x"),
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_form_is_url_encoded() {
        let auth = AppAuth::Form {
            path: "/login?next=/ui".into(),
            username_field: "user".into(),
            password_field: "pass[word]".into(),
            hidden_fields: false,
            user: "admin@corp".into(),
            password: secret("a b&c=d%é"),
        };
        auth.validate().unwrap();
        let body = auth.form_body(&secret("a b&c=d%é"), &PageFields::default());
        assert_eq!(auth.form().unwrap().path, "/login?next=/ui");
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "user=admin%40corp&pass%5Bword%5D=a+b%26c%3Dd%25%C3%A9"
        );
        assert!(AppAuth::None.form().is_none());
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("kept"));
        auth.apply(&mut h).unwrap();
        assert_eq!(h.len(), 1);
    }

    proptest! {
        #[test]
        fn form_encoding_is_reversible(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut out = Vec::new();
            form_encode(&bytes, &mut out);
            prop_assert!(out.iter().all(u8::is_ascii_graphic));
            prop_assert!(!out.contains(&b'&') && !out.contains(&b'='));
            let mut back = Vec::new();
            let mut i = 0;
            while i < out.len() {
                match out[i] {
                    b'+' => { back.push(b' '); i += 1; }
                    b'%' => {
                        let hex = std::str::from_utf8(&out[i + 1..i + 3]).unwrap();
                        back.push(u8::from_str_radix(hex, 16).unwrap());
                        i += 3;
                    }
                    b => { back.push(b); i += 1; }
                }
            }
            prop_assert_eq!(back, bytes);
        }
    }
}
