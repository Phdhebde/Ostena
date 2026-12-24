//! The login form played by the bastion at the start of a session
//! (ADR-0030, PR 7b2 and amendment of 2026-12-23).
//!
//! The secret is sent once per session at most, to the path of the
//! inventory on the pinned entry origin. With `hidden_fields`, the page is
//! read first ([`crate::form`]), the answer is checked (an application that
//! refuses an account often answers `200` with its login page again), and a
//! failure closes the session to the browser: the user does not know the
//! password, and must not be led to type one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use ostena_common::secret::SecretString;
use zeroize::Zeroizing;

use super::{Trace, WebSession, jar_host, unix_secs};
use crate::auth::LoginForm;
use crate::error::{Code, Denial};
use crate::form::{MAX_PAGE, PageFields, asks_for_password, login_form, resolve};
use crate::journal::Kind;
use crate::upstream::{Pinning, UpstreamBody};

/// Most pages asked for after the form, to see where the application leads:
/// its answers to the form redirect once or twice.
const MAX_HOPS: usize = 4;

/// The body of the login form, zeroed when hyper drops it.
struct SecretBody(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for SecretBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// What the browser shows when the login failed: no text of the
/// application, no script.
pub(super) fn explain(code: Code) -> String {
    let why = match code {
        Code::Login => {
            "L'application a refusé le compte de cet accès, ou n'a pas confirmé la connexion. \
             Ostena n'essaie qu'une fois, pour ne pas verrouiller le compte. Prévenez \
             l'administrateur du bastion : le mot de passe déposé n'est peut-être plus le bon."
        }
        Code::LoginPage => {
            "La page de connexion de l'application n'a pas la forme attendue. Le mot de passe \
             n'a pas été envoyé. Prévenez l'administrateur du bastion."
        }
        Code::LoginSuspended => {
            "L'application vient de refuser le compte de cet accès. Pour ne pas le verrouiller, \
             Ostena attend quelques minutes avant un nouvel essai. Prévenez l'administrateur du \
             bastion si le refus se répète."
        }
        _ => {
            "L'application n'a pas pu être jointe, ou sa réponse n'est pas utilisable. Fermez \
             cet onglet, puis rouvrez l'application depuis le portail. Si le défaut persiste, \
             prévenez l'administrateur du bastion."
        }
    };
    format!(
        "<!doctype html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <title>Connexion automatique impossible</title></head>\n\
         <body><h1>Connexion automatique impossible</h1>\n<p>{why}</p>\n\
         <p>Ne saisissez aucun mot de passe : il ne vous sera pas demandé.</p>\n\
         <p>Code : {code}</p></body></html>\n"
    )
}

/// What an answer tells.
enum Answer {
    /// A page that no longer asks for the password.
    Page,
    /// A redirect to this path of the entry origin.
    Redirect(String),
}

impl<P: Pinning> WebSession<P> {
    /// Plays the login form of the session, if it has one (PR 7b2): a `GET`
    /// of the login page, then the `POST` of the form to the entry origin,
    /// each journaled (`login`); the cookies they set go to the jar. With
    /// `hidden_fields`, the page is read and the answer followed to a page
    /// that no longer asks for the password. To be called once: the
    /// requests of the browser wait for its end.
    ///
    /// # Errors
    ///
    /// The [`Denial`] of a request that could not be sent,
    /// [`Code::LoginPage`] when the page is not the form expected (the
    /// secret was not sent), or [`Code::Login`] when the application does
    /// not accept the form.
    pub async fn login(&self) -> Result<(), Denial> {
        let Some(form) = self.auth.form() else {
            return Ok(());
        };
        // Erased at the end of this call, whatever its result.
        let result = match self.take_form_secret() {
            Some(secret) => self.play(form, secret).await,
            None => Err(Denial::new(Code::InvalidSpec, "connexion déjà jouée")),
        };
        self.login_over.send_replace(true);
        result
    }

    fn take_form_secret(&self) -> Option<SecretString> {
        self.form_secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    async fn play(&self, form: LoginForm<'_>, secret: SecretString) -> Result<(), Denial> {
        if form.hidden_fields {
            let result = self.login_from_page(form, secret).await;
            if let Err(denial) = &result {
                let _ = self.login_refused.set(denial.clone());
            }
            return result;
        }
        let mut trace = login_trace(&Method::GET, form.path);
        let sent = self.send_login(&mut trace, Method::GET, form.path, None);
        let result = sent.await.map(drop);
        self.journal_login(&trace, result)?;
        let body = self.auth.form_body(&secret, &PageFields::default());
        drop(secret);
        let mut trace = login_trace(&Method::POST, form.path);
        let sent = self.send_login(&mut trace, Method::POST, form.path, Some(body));
        let result = sent.await.and_then(|resp| {
            let status = resp.status();
            if status.is_success() || status.is_redirection() {
                Ok(())
            } else {
                Err(refused(status))
            }
        });
        self.journal_login(&trace, result)
    }

    /// Does not play the login form, the application having just refused
    /// this account: the session is closed to the browser, which is told
    /// why ([`Code::LoginSuspended`]).
    pub fn suspend_login(&self) {
        drop(self.take_form_secret());
        let _ = self.login_refused.set(Denial::new(
            Code::LoginSuspended,
            "connexion automatique suspendue après un refus récent",
        ));
        self.login_over.send_replace(true);
    }

    /// Whether the login form left with the secret.
    pub fn secret_sent(&self) -> bool {
        self.secret_sent.load(Ordering::Relaxed)
    }

    async fn login_from_page(
        &self,
        form: LoginForm<'_>,
        secret: SecretString,
    ) -> Result<(), Denial> {
        let mut trace = login_trace(&Method::GET, form.path);
        let page = self.read_form(&mut trace, form).await;
        let page = self.journal_login(&trace, page)?;

        let body = self.auth.form_body(&secret, &page);
        drop(secret);
        let mut trace = login_trace(&Method::POST, form.path);
        let answer = self
            .login_answer(&mut trace, Method::POST, form, form.path, Some(body))
            .await;
        let mut answer = self.journal_login(&trace, answer)?;
        for _ in 0..MAX_HOPS {
            let Answer::Redirect(path) = answer else {
                return Ok(());
            };
            let mut trace = login_trace(&Method::GET, &path);
            let next = self
                .login_answer(&mut trace, Method::GET, form, &path, None)
                .await;
            answer = self.journal_login(&trace, next)?;
        }
        match answer {
            Answer::Page => Ok(()),
            Answer::Redirect(_) => Err(Denial::new(
                Code::Login,
                "redirections sans fin après le formulaire de connexion",
            )),
        }
    }

    /// The login page, and what its form adds.
    async fn read_form(
        &self,
        trace: &mut LoginTrace,
        form: LoginForm<'_>,
    ) -> Result<PageFields, Denial> {
        let refuse = |why: String| Denial::new(Code::LoginPage, why);
        let resp = self.send_login(trace, Method::GET, form.path, None).await?;
        if resp.status() != StatusCode::OK || !is_html(&resp) {
            return Err(refuse(format!(
                "page de connexion inattendue ({}) : page HTML et statut 200 attendus",
                resp.status().as_u16()
            )));
        }
        let (page, whole) = self.read_page(resp).await?;
        if !whole {
            return Err(refuse(format!(
                "page de connexion de plus de {MAX_PAGE} octets"
            )));
        }
        login_form(
            &page,
            self.upstreams[0].origin(),
            form.path,
            form.username_field,
            form.password_field,
        )
        .map_err(|e| refuse(format!("page de connexion refusée : {e}")))
    }

    /// Sends the form, or asks for the page it leads to, and reads the
    /// answer: a page that asks for the password again is a refusal.
    async fn login_answer(
        &self,
        trace: &mut LoginTrace,
        method: Method,
        form: LoginForm<'_>,
        path: &str,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Answer, Denial> {
        let posted = body.is_some();
        let resp = self.send_login(trace, method, path, body).await?;
        let status = resp.status();
        match status {
            // 307 and 308 would send the secret again.
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER => {
                let mut locations = resp.headers().get_all(header::LOCATION).iter();
                let location = match (locations.next(), locations.next()) {
                    (Some(l), None) => l.to_str().ok(),
                    _ => None,
                };
                location
                    .and_then(|l| resolve(l, self.upstreams[0].origin(), path))
                    .map(Answer::Redirect)
                    .ok_or_else(|| {
                        Denial::new(
                            Code::RedirectDenied,
                            "redirection hors de l'application après le formulaire de connexion",
                        )
                    })
            }
            StatusCode::UNAUTHORIZED => Err(refused(status)),
            _ if posted && !status.is_success() => Err(refused(status)),
            _ if status.is_redirection() => Err(refused(status)),
            _ => {
                let page = if is_html(&resp) {
                    // The start is enough: the form of a login page.
                    self.read_page(resp).await?.0
                } else {
                    Vec::new()
                };
                if asks_for_password(&page, form.password_field) {
                    return Err(Denial::new(
                        Code::Login,
                        format!(
                            "l'application demande encore le mot de passe ({})",
                            status.as_u16()
                        ),
                    ));
                }
                Ok(Answer::Page)
            }
        }
    }

    /// The first [`MAX_PAGE`] bytes of the body, and whether it is whole.
    async fn read_page(&self, resp: Response<Incoming>) -> Result<(Vec<u8>, bool), Denial> {
        let mut body = resp.into_body();
        let mut page = Vec::new();
        let read = async {
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| Denial::new(Code::Upstream, format!("{e}")))?;
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                let room = MAX_PAGE - page.len();
                page.extend_from_slice(&data[..data.len().min(room)]);
                if data.len() > room {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let whole = tokio::time::timeout(self.limits.response_timeout, read)
            .await
            .map_err(|_| Denial::new(Code::Upstream, "page hors délai"))??;
        Ok((page, whole))
    }

    /// Journals a request of the login, whatever its result.
    fn journal_login<T>(&self, trace: &LoginTrace, result: Result<T, Denial>) -> Result<T, Denial> {
        let denial = result.as_ref().err();
        let status = trace
            .status
            .or_else(|| denial.map(|d| d.code.status()))
            .unwrap_or(StatusCode::OK);
        self.journal
            .record(&self.event(&trace.request, Kind::Login, status.as_u16(), 0, denial));
        result
    }

    /// One request of the login to the entry origin; the cookies of its
    /// answer go to the jar.
    async fn send_login(
        &self,
        trace: &mut LoginTrace,
        method: Method,
        path: &str,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Response<Incoming>, Denial> {
        let upstream = &self.upstreams[0];
        let origin = upstream.origin();
        let uri = Uri::try_from(path)
            .map_err(|_| Denial::new(Code::InvalidSpec, "chemin du formulaire invalide"))?;
        let value = |s: &str| {
            HeaderValue::from_str(s).map_err(|_| Denial::new(Code::InvalidSpec, "en-tête invalide"))
        };
        let mut headers = hyper::HeaderMap::new();
        headers.insert(header::HOST, value(&origin.authority())?);
        headers.insert(header::ACCEPT, HeaderValue::from_static("text/html"));
        let host = jar_host(origin.host());
        let now = unix_secs();
        if let Some(cookies) = self.jar.header(&host, uri.path(), now) {
            headers.insert(header::COOKIE, value(&cookies)?);
        }
        let secret = body.is_some();
        let body: UpstreamBody = match body {
            Some(form) => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                // Same origin as the login page, as a browser posting it.
                headers.insert(header::ORIGIN, value(&origin.to_string())?);
                headers.insert(header::REFERER, value(&format!("{origin}{}", uri.path()))?);
                trace
                    .request
                    .bytes_in
                    .store(form.len() as u64, Ordering::Relaxed);
                Full::new(Bytes::from_owner(SecretBody(form)))
                    .map_err(|never| match never {})
                    .boxed_unsync()
            }
            None => Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync(),
        };
        let mut request = Request::new(body);
        *request.method_mut() = method;
        *request.uri_mut() = uri.clone();
        *request.version_mut() = Version::HTTP_11;
        *request.headers_mut() = headers;
        // A new connection each time: none is reused, nothing is sent twice.
        let mut sender = upstream.connect(&*self.scope).await?;
        if secret {
            self.secret_sent.store(true, Ordering::Relaxed);
        }
        let resp = tokio::time::timeout(self.limits.response_timeout, sender.send_request(request))
            .await
            .map_err(|_| Denial::new(Code::Upstream, "réponse hors délai"))?
            .map_err(|e| Denial::new(Code::Upstream, format!("{origin}: {e}")))?;
        trace.status = Some(resp.status());
        for value in resp.headers().get_all(header::SET_COOKIE) {
            if let Ok(v) = value.to_str() {
                self.jar.store(&host, uri.path(), v, now);
            }
        }
        Ok(resp)
    }
}

/// What the journal says of one request of the login.
struct LoginTrace {
    request: Trace,
    /// The status of the application, once it answered.
    status: Option<StatusCode>,
}

fn login_trace(method: &Method, path: &str) -> LoginTrace {
    LoginTrace {
        request: Trace {
            started: Instant::now(),
            method: method.to_string(),
            path: path.split('?').next().unwrap_or("/").to_owned(),
            index: Some(0),
            bytes_in: Arc::new(AtomicU64::new(0)),
            over: Arc::default(),
        },
        status: None,
    }
}

fn refused(status: StatusCode) -> Denial {
    Denial::new(
        Code::Login,
        format!("formulaire de connexion refusé ({})", status.as_u16()),
    )
}

/// An HTML page this reader can take: `text/html`, not compressed (nothing
/// else was asked for).
fn is_html(resp: &Response<Incoming>) -> bool {
    let plain = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_none_or(|e| e.as_bytes().eq_ignore_ascii_case(b"identity"));
    plain
        && resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|t| t.to_str().ok())
            .and_then(|t| t.split(';').next())
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"))
}
