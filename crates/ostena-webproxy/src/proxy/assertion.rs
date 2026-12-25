//! The application redirects the browser to Ostena, its identity provider
//! ([`crate::identity`]): the engine has the core answer, takes the answer
//! to the application, and gives the browser what the application says
//! then.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};

use super::{Trace, WebSession, jar_host, unix_secs};
use crate::error::{Code, Denial};
use crate::form::resolve;
use crate::identity::{Identity, taken_by};
use crate::journal::Kind;
use crate::upstream::{Pinning, UpstreamBody};
use crate::url::{AppOrigin, UrlRef, classify};

/// What the application learns of the browser, as in its other requests.
const OF_THE_BROWSER: [HeaderName; 4] = [
    header::USER_AGENT,
    header::ACCEPT,
    header::ACCEPT_LANGUAGE,
    header::ACCEPT_ENCODING,
];

/// The answer of the application to the assertion.
pub(super) struct SignedIn {
    pub(super) index: usize,
    pub(super) response: Response<Incoming>,
    pub(super) sender: SendRequest<UpstreamBody>,
}

/// The headers kept from the request of the browser.
pub(super) fn of_the_browser(headers: &HeaderMap) -> HeaderMap {
    OF_THE_BROWSER
        .into_iter()
        .filter_map(|name| headers.get(&name).cloned().map(|value| (name, value)))
        .collect()
}

impl<P: Pinning> WebSession<P> {
    /// The query for Ostena, when `response`, to a request by `method`,
    /// sends the browser there.
    pub(super) fn asked(
        &self,
        method: &Method,
        response: &Response<Incoming>,
    ) -> Option<(&Identity, String)> {
        let identity = self.identity.as_ref()?;
        // 307 and 308 would post the request again.
        let followed = match response.status() {
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER => true,
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => {
                *method == Method::GET
            }
            _ => false,
        };
        let mut locations = response.headers().get_all(header::LOCATION).iter();
        let (true, Some(location), None) = (followed, locations.next(), locations.next()) else {
            return None;
        };
        let query = identity.query(location.to_str().ok()?)?;
        Some((identity, query.to_owned()))
    }

    /// Has the core answer `query`, and takes the answer to the
    /// application. `page` is the origin that the browser is on.
    pub(super) async fn sign_in(
        &self,
        (identity, query): (&Identity, String),
        browser: HeaderMap,
        page: usize,
    ) -> Result<SignedIn, Denial> {
        let assertion = identity.ask(false, query).await?;
        let (index, path) = taken_by(&assertion, &self.mapping)?;
        let method = if assertion.form.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        let trace = Trace {
            started: Instant::now(),
            method: method.to_string(),
            path: path.split('?').next().unwrap_or("/").to_owned(),
            index: Some(index),
            bytes_in: Arc::new(AtomicU64::new(0)),
            over: Arc::default(),
        };
        let from = identity.url.as_str();
        let sent = self
            .take(&trace, (index, &path), assertion.form, browser, from)
            .await;
        let status = match &sent {
            Ok((response, _)) => response.status(),
            Err(denial) => denial.code.status(),
        };
        let denial = sent.as_ref().err();
        self.journal
            .record(&self.event(&trace, Kind::Login, status.as_u16(), 0, denial));
        let (mut response, sender) = sent?;
        if matches!(
            status,
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
        ) {
            // The request of the browser is not that of the agent.
            *response.status_mut() = StatusCode::SEE_OTHER;
        }
        let origin = self.upstreams[index].origin();
        relocate(response.headers_mut(), origin, &path, index == page)?;
        Ok(SignedIn {
            index,
            response,
            sender,
        })
    }

    /// Sends the assertion on a new connection: nothing is sent twice.
    async fn take(
        &self,
        trace: &Trace,
        (index, path): (usize, &str),
        form: Option<String>,
        mut headers: HeaderMap,
        from: &str,
    ) -> Result<(Response<Incoming>, SendRequest<UpstreamBody>), Denial> {
        let upstream = &self.upstreams[index];
        let origin = upstream.origin();
        let invalid = || Denial::new(Code::Assertion, "adresse de retour illisible");
        let uri = Uri::try_from(path).map_err(|_| invalid())?;
        let value = |s: &str| HeaderValue::from_str(s).map_err(|_| invalid());
        headers.insert(header::HOST, value(&origin.authority())?);
        let host = jar_host(origin.host());
        let now = unix_secs();
        if let Some(cookies) = self.jar.header(&host, uri.path(), now) {
            headers.insert(header::COOKIE, value(&cookies)?);
        }
        self.auth.apply(&mut headers)?;
        let mut request = Request::new(match form {
            Some(form) => {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                // As a browser that posts it from the page of Ostena.
                let authority = from.split('/').nth(2).unwrap_or_default();
                headers.insert(header::ORIGIN, value(&format!("https://{authority}"))?);
                trace.bytes_in.store(form.len() as u64, Ordering::Relaxed);
                Full::new(Bytes::from(form))
            }
            None => Full::new(Bytes::new()),
        });
        if headers.contains_key(header::CONTENT_TYPE) {
            *request.method_mut() = Method::POST;
        }
        *request.uri_mut() = uri.clone();
        *request.version_mut() = Version::HTTP_11;
        *request.headers_mut() = headers;
        let request = request.map(|body| body.map_err(|never| match never {}).boxed_unsync());
        let mut sender = upstream.connect(&*self.scope).await?;
        let response =
            tokio::time::timeout(self.limits.response_timeout, sender.send_request(request))
                .await
                .map_err(|_| Denial::new(Code::Upstream, "réponse hors délai"))?
                .map_err(|e| Denial::new(Code::Upstream, format!("{origin}: {e}")))?;
        self.keep_cookies(&response, &host, uri.path(), now);
        Ok((response, sender))
    }
}

/// The browser never saw the address of return, `path` on `origin`: a
/// `Location` relative to it is made whole, unless it means the same from
/// the page of the browser.
fn relocate(
    headers: &mut HeaderMap,
    origin: &AppOrigin,
    path: &str,
    same_origin: bool,
) -> Result<(), Denial> {
    let Some(location) = headers.get(header::LOCATION).and_then(|l| l.to_str().ok()) else {
        return Ok(());
    };
    let relative = matches!(classify(location), Ok(UrlRef::Relative));
    if !relative || (same_origin && location.starts_with('/')) {
        return Ok(());
    }
    let refused = || Denial::new(Code::RedirectDenied, "Location illisible");
    let target = resolve(location, origin, path).ok_or_else(refused)?;
    let fragment = location.find('#').map_or("", |at| &location[at..]);
    let whole = HeaderValue::from_str(&format!("{origin}{target}{fragment}"));
    headers.insert(header::LOCATION, whole.map_err(|_| refused())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_answer_is_read_from_the_address_of_return() {
        let origin = AppOrigin::parse("https://app.lan.example").unwrap();
        for (location, same, expected) in [
            ("/home#/x", true, "/home#/x"),
            ("/home#/x", false, "https://app.lan.example/home#/x"),
            ("home", true, "https://app.lan.example/login/home"),
            ("?a=b", true, "https://app.lan.example/login/cb?a=b"),
            (
                "https://app.lan.example/a",
                false,
                "https://app.lan.example/a",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::LOCATION, HeaderValue::from_static(location));
            relocate(&mut headers, &origin, "/login/cb?code=c", same).unwrap();
            assert_eq!(headers[header::LOCATION], expected);
        }
    }
}
