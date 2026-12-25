//! The rights of a session on the requests of its browser, which stops each
//! one twice (domain `Fetch` of its protocol): before it leaves, and when
//! its response arrives.
//!
//! This is the same control as the proxy of mode 1, with one difference
//! (ADR-0013, amendment of 2026-12-25): the browser applies it. A page that
//! took hold of the browser itself could escape it, never the perimeter
//! proxy, which only knows the origins.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hyper::Method;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use super::files;
use crate::error::{Code, Denial};
use crate::headers::is_safe;
use crate::identity::{Assertion, Identity, posting_page};
use crate::journal::{Journal, Kind, WebEvent, now_ms};
use crate::rights::{is_download, is_upload, path_allowed};
use crate::url::{AppOrigin, UrlRef, classify};

/// Requests followed at once, for their duration only.
const MAX_FOLLOWED: usize = 1024;

/// Added to each response of a read-only session.
const READ_ONLY_POLICY: &str = "worker-src 'none'; frame-src 'self'";

/// What a session may do.
#[derive(Debug, Clone)]
pub struct Rules {
    /// Identifier of the session, in the journal.
    pub session: String,
    /// The allowed origins.
    pub origins: Vec<AppOrigin>,
    /// Only `GET`, `HEAD` and `OPTIONS`, no WebSocket.
    pub read_only: bool,
    /// Allowed path prefixes; none: every path.
    pub paths: Vec<String>,
    /// A request may carry a file.
    pub upload: bool,
    /// A response may be a file.
    pub download: bool,
    /// The application trusts Ostena as its identity provider.
    pub identity: Option<Identity>,
}

/// Follows the requests of a session.
pub struct Control {
    rules: Rules,
    journal: Arc<dyn Journal>,
    /// The requests in progress, by tab and number, and when they left.
    left: HashMap<(String, String), (Instant, WebEvent)>,
    /// The address that takes the assertion just given: asked once, whatever
    /// the paths and the methods of the session.
    returning: Option<String>,
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

/// What the browser is told, a command of its protocol.
pub type Decision = (&'static str, Value);

/// A response that is a file, stopped in the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The stopped request.
    pub request: Value,
    /// The frame that would have displayed it: its tab, for a page.
    pub frame: String,
    /// Its name, valid.
    pub name: String,
    /// Its size, or [`ostena_frame::payload::UNKNOWN_SIZE`].
    pub size: u64,
}

/// What to do with a stopped request.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Tell the browser this.
    Go(Decision),
    /// Tell the browser this, and the person that they may not: a page of
    /// this frame was a file.
    Denied(Decision, String),
    /// Take the file, then stop the request.
    File(Taken),
    /// Have Ostena answer the application, then [`Control::answer`].
    Assert(Asked),
}

/// A request of the application to Ostena, stopped in the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    request: Value,
    /// By `POST`.
    pub post: bool,
    /// Its query, or its form.
    pub parameters: String,
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

/// Headers as an object (request) or a list (response).
fn headers(value: &Value) -> HeaderMap {
    let mut out = HeaderMap::new();
    let mut add = |name: &str, value: &str| {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            out.append(name, value);
        }
    };
    match value {
        Value::Object(all) => {
            for (name, value) in all {
                add(name, value.as_str().unwrap_or_default());
            }
        }
        Value::Array(all) => {
            for header in all {
                add(text(header, "name"), text(header, "value"));
            }
        }
        _ => {}
    }
    out
}

/// At the end of the session, whatever ends it: the requests in progress.
impl Drop for Control {
    fn drop(&mut self) {
        let mut left: Vec<_> = std::mem::take(&mut self.left).into_values().collect();
        left.sort_by_key(|(left, _)| *left);
        for (left, event) in left {
            self.unanswered(left, event);
        }
    }
}

fn since(left: Instant) -> u64 {
    u64::try_from(left.elapsed().as_millis()).unwrap_or(u64::MAX)
}

impl Control {
    /// The control of a session, which writes each request in `journal`.
    pub fn new(rules: Rules, journal: Arc<dyn Journal>) -> Self {
        Self {
            rules,
            journal,
            left: HashMap::new(),
            returning: None,
        }
    }

    /// What to ask the browser for: every request, at its two stops.
    pub fn enable() -> Decision {
        (
            "Fetch.enable",
            json!({ "patterns": [
                { "urlPattern": "*", "requestStage": "Request" },
                { "urlPattern": "*", "requestStage": "Response" },
            ] }),
        )
    }

    /// Whether the session may ask `url` again, to save what it names.
    pub fn may_fetch(&self, url: &str) -> bool {
        let Ok(UrlRef::Https { host, port, rest }) = classify(url) else {
            return false;
        };
        let path = rest.split(['?', '#']).next().unwrap_or_default();
        let path = if path.is_empty() { "/" } else { path };
        let known = self.rules.origins.iter().any(|o| o.matches(&host, port));
        self.refuse_request(known, "GET", path, &Value::Null)
            .is_ok()
    }

    /// Decides on a `Fetch.requestPaused` of the tab `tab`.
    pub fn decide(&mut self, tab: &str, params: &Value) -> Outcome {
        let go = |method, params| Outcome::Go((method, params));
        let id = params["requestId"].clone();
        let request = &params["request"];
        let url = text(request, "url");
        // Made by the page itself: nothing leaves the browser.
        if ["data:", "blob:", "about:"]
            .iter()
            .any(|scheme| url.starts_with(scheme))
        {
            return go("Fetch.continueRequest", json!({ "requestId": id }));
        }
        let status = params["responseStatusCode"].as_u64();
        let error = params["responseErrorReason"].as_str();
        let target = classify(url).ok().and_then(|url| match url {
            UrlRef::Https { host, port, rest } => {
                let path = rest.split(['?', '#']).next().unwrap_or_default();
                let path = if path.is_empty() { "/" } else { path };
                Some((host, port, path.to_owned()))
            }
            UrlRef::Relative => None,
        });
        let origin = target.as_ref().and_then(|(host, port, _)| {
            self.rules
                .origins
                .iter()
                .find(|origin| origin.matches(host, *port))
        });
        // An origin that is not allowed is named, a doubtful one is not.
        let shown = origin.map_or_else(
            || {
                target.as_ref().map_or_else(String::new, |(host, port, _)| {
                    format!("https://{host}:{port}")
                })
            },
            ToString::to_string,
        );
        let path = target.map_or_else(String::new, |(_, _, path)| path);
        let method = text(request, "method");
        let mut event = WebEvent {
            ts_ms: now_ms(),
            session: self.rules.session.clone(),
            kind: Kind::Request,
            origin: shown,
            method: method.chars().take(32).collect(),
            path,
            status: 0,
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            code: None,
            scope_code: None,
            sha256: None,
        };
        // The same at both stops; `networkId` is only there with `Network`.
        let key = (tab.to_owned(), text(params, "requestId").to_owned());
        if status.is_none() && error.is_none() {
            if let Some(asked) = self.asked(method, url, params) {
                return Outcome::Assert(asked);
            }
            let own = self
                .returning
                .take_if(|returning| Some(returning.as_str()) == url.split('#').next());
            if own.is_none() || origin.is_none() {
                let refused = self.refuse_request(origin.is_some(), method, &event.path, request);
                if let Err(denial) = refused {
                    return Outcome::Go(self.refuse(event, &denial, &id));
                }
            }
            let now = Instant::now();
            if self.left.len() >= MAX_FOLLOWED {
                // Written at once, and again with its response: never lost.
                self.unanswered(now, event);
            } else if let Some((left, before)) = self.left.insert(key, (now, event)) {
                self.unanswered(left, before);
            }
            return go("Fetch.continueRequest", json!({ "requestId": id }));
        }
        event.duration_ms = self.left.remove(&key).map_or(0, |(left, _)| since(left));
        self.answered(event, params)
    }

    /// Writes a request that left and whose response did not come: the
    /// application may have acted on it.
    fn unanswered(&self, left: Instant, mut event: WebEvent) {
        event.ts_ms = now_ms();
        event.duration_ms = since(left);
        event.status = Code::Upstream.status().as_u16();
        event.code = Some(Code::Upstream.as_str());
        self.journal.record(&event);
    }

    fn asked(&self, method: &str, url: &str, params: &Value) -> Option<Asked> {
        let query = self.rules.identity.as_ref()?.query(url)?;
        let post = method == "POST";
        Some(Asked {
            request: params["requestId"].clone(),
            post,
            parameters: if post {
                text(&params["request"], "postData").to_owned()
            } else {
                query.to_owned()
            },
        })
    }

    /// Who answers the applications.
    pub fn identity(&self) -> Option<Identity> {
        self.rules.identity.clone()
    }

    /// Gives the browser the answer of Ostena to `asked`.
    pub fn answer(&mut self, asked: &Asked, given: Result<Assertion, Denial>) -> Decision {
        let taken = given.and_then(|assertion| {
            let known = matches!(
                classify(&assertion.url),
                Ok(UrlRef::Https { host, port, .. })
                    if self.rules.origins.iter().any(|o| o.matches(&host, port))
            );
            if known {
                Ok(assertion)
            } else {
                Err(Denial::new(
                    Code::Assertion,
                    "adresse de retour hors des origines de l'application",
                ))
            }
        });
        let url = self.rules.identity.as_ref().map_or("", |i| i.url.as_str());
        let host = url.split('/').nth(2).unwrap_or_default();
        let (status, kind, location, page) = match &taken {
            Ok(Assertion { url, form: None }) => (302, "text/plain", Some(url), String::new()),
            Ok(Assertion {
                url,
                form: Some(form),
            }) => (200, "text/html", None, posting_page(url, form)),
            Err(denial) => (
                denial.code.status().as_u16(),
                "text/plain",
                None,
                format!("{} {}\n", denial.code, denial.reason),
            ),
        };
        let denial = taken.as_ref().err();
        if let Some(denial) = denial {
            tracing::warn!(
                event = "web.assertion_refused",
                session = %self.rules.session,
                code = denial.code.as_str(),
                "{}", denial.reason
            );
        }
        self.journal.record(&WebEvent {
            ts_ms: now_ms(),
            session: self.rules.session.clone(),
            kind: if denial.is_some() {
                Kind::Denied
            } else {
                Kind::Login
            },
            origin: format!("https://{host}"),
            method: if asked.post { "POST" } else { "GET" }.into(),
            path: url.split(host).nth(1).unwrap_or_default().to_owned(),
            status,
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            code: denial.map(|d| d.code.as_str()),
            scope_code: None,
            sha256: None,
        });
        let mut headers = vec![
            json!({ "name": "Content-Type", "value": format!("{kind}; charset=utf-8") }),
            json!({ "name": "Cache-Control", "value": "no-store" }),
            json!({ "name": "Referrer-Policy", "value": "origin" }),
        ];
        if let Some(location) = location {
            headers.push(json!({ "name": "Location", "value": location }));
        }
        self.returning = taken
            .ok()
            .and_then(|a| a.url.split('#').next().map(ToOwned::to_owned));
        (
            "Fetch.fulfillRequest",
            json!({
                "requestId": asked.request,
                "responseCode": status,
                "responseHeaders": headers,
                "body": STANDARD.encode(page),
            }),
        )
    }

    /// Decides on the response to a request.
    fn answered(&self, mut event: WebEvent, params: &Value) -> Outcome {
        let go = |method, params| Outcome::Go((method, params));
        let id = params["requestId"].clone();
        let status = params["responseStatusCode"].as_u64();
        let Some(status) = status.and_then(|s| u16::try_from(s).ok()) else {
            // The network failed: the browser tells the page.
            event.kind = Kind::Denied;
            event.status = Code::Connect.status().as_u16();
            event.code = Some(Code::Connect.as_str());
            self.journal.record(&event);
            return go("Fetch.continueRequest", json!({ "requestId": id }));
        };
        let headers = headers(&params["responseHeaders"]);
        let page = text(params, "resourceType") == "Document";
        let attached = is_download(&headers);
        if (attached || page && !files::is_displayed(&headers)) && !self.rules.download {
            let denial = Denial::new(Code::DownloadDenied, "fichier à enregistrer");
            let decision = self.refuse(event, &denial, &id);
            return if page {
                // As if nothing was clicked: the page before stays.
                let stop = json!({ "requestId": id, "errorReason": "Aborted" });
                Outcome::Denied((decision.0, stop), text(params, "frameId").to_owned())
            } else {
                Outcome::Go(decision)
            };
        }
        event.status = status;
        self.journal.record(&event);
        // What a script fetches stays in its page, which offers to save it
        // in its own way.
        if page && (200..300).contains(&status) && (attached || !files::is_displayed(&headers)) {
            return Outcome::File(Taken {
                request: id,
                frame: text(params, "frameId").to_owned(),
                name: files::response_name(&headers, &event.path),
                size: files::response_size(&headers),
            });
        }
        if !self.rules.read_only {
            return go("Fetch.continueRequest", json!({ "requestId": id }));
        }
        // A WebSocket does not stop here. The bridge takes it away from the
        // pages: nothing may run where it cannot.
        let mut headers = match params["responseHeaders"].clone() {
            Value::Array(headers) => headers,
            _ => Vec::new(),
        };
        headers.push(json!({
            "name": "Content-Security-Policy",
            "value": READ_ONLY_POLICY,
        }));
        go(
            "Fetch.continueResponse",
            json!({ "requestId": id, "responseCode": status, "responseHeaders": headers }),
        )
    }

    fn refuse_request(
        &self,
        known: bool,
        method: &str,
        path: &str,
        request: &Value,
    ) -> Result<(), Denial> {
        if !known {
            return Err(Denial::new(Code::ForeignOrigin, "origine non autorisée"));
        }
        if !path_allowed(path, &self.rules.paths) {
            return Err(Denial::new(Code::PathDenied, "chemin non autorisé"));
        }
        let safe = Method::from_bytes(method.as_bytes()).is_ok_and(|method| is_safe(&method));
        if self.rules.read_only && !safe {
            return Err(Denial::new(Code::ReadOnly, "lecture seule"));
        }
        if !self.rules.upload && is_upload(&headers(&request["headers"])) {
            return Err(Denial::new(Code::UploadDenied, "envoi de fichier"));
        }
        Ok(())
    }

    fn refuse(&self, mut event: WebEvent, denial: &Denial, id: &Value) -> Decision {
        event.kind = Kind::Denied;
        event.status = denial.code.status().as_u16();
        event.code = Some(denial.code.as_str());
        self.journal.record(&event);
        (
            "Fetch.failRequest",
            json!({ "requestId": id, "errorReason": "BlockedByClient" }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::MemoryJournal;

    fn control(read_only: bool, paths: &[&str]) -> (Control, Arc<MemoryJournal>) {
        let journal = Arc::new(MemoryJournal::default());
        let rules = Rules {
            session: "s".into(),
            origins: vec![AppOrigin::parse("https://app.lan.example").unwrap()],
            read_only,
            paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            upload: false,
            download: false,
            identity: None,
        };
        (Control::new(rules, journal.clone()), journal)
    }

    fn lines(journal: &MemoryJournal) -> Vec<Value> {
        let lines = journal.lines();
        lines
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn asked(method: &str, url: &str) -> Value {
        json!({
            "requestId": "r1",
            "request": { "method": method, "url": url, "headers": {} },
        })
    }

    fn told(control: &mut Control, params: &Value) -> Decision {
        match control.decide("", params) {
            Outcome::Go(decision) | Outcome::Denied(decision, _) => decision,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_request_is_journaled_once_with_its_status() {
        let (mut control, journal) = control(false, &[]);
        let mut request = asked("POST", "https://app.lan.example/a/b?token=1#x");
        assert_eq!(told(&mut control, &request).0, "Fetch.continueRequest");
        assert_eq!(journal.lines(), Vec::<String>::new());
        request["responseStatusCode"] = 201.into();
        request["responseHeaders"] = json!([]);
        assert_eq!(told(&mut control, &request).0, "Fetch.continueRequest");
        let lines = lines(&journal);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["path"], "/a/b", "never the query");
        assert_eq!(lines[0]["status"], 201);
        assert_eq!(lines[0]["kind"], "request");
        assert!(control.left.is_empty());
    }

    #[test]
    fn what_the_rights_do_not_give_is_refused() {
        for (read_only, paths, method, url, code) in [
            (
                false,
                &[][..],
                "GET",
                "https://other.example/",
                Code::ForeignOrigin,
            ),
            (
                false,
                &[],
                "GET",
                "http://app.lan.example/",
                Code::ForeignOrigin,
            ),
            (
                false,
                &[],
                "GET",
                "https://app.lan.example:444/",
                Code::ForeignOrigin,
            ),
            (false, &[], "GET", "file:///etc/passwd", Code::ForeignOrigin),
            (false, &[], "GET", "", Code::ForeignOrigin),
            (
                true,
                &[],
                "POST",
                "https://app.lan.example/",
                Code::ReadOnly,
            ),
            (true, &[], "", "https://app.lan.example/", Code::ReadOnly),
            (
                false,
                &["/ui"],
                "GET",
                "https://app.lan.example/admin",
                Code::PathDenied,
            ),
            (
                false,
                &["/ui"],
                "GET",
                "https://app.lan.example",
                Code::PathDenied,
            ),
        ] {
            let (mut control, journal) = control(read_only, paths);
            assert_eq!(
                told(&mut control, &asked(method, url)).0,
                "Fetch.failRequest",
                "{url}"
            );
            assert_eq!(lines(&journal)[0]["code"], code.as_str(), "{url}");
        }
        let (mut control, journal) = control(false, &[]);
        let mut upload = asked("POST", "https://app.lan.example/");
        upload["request"]["headers"] = json!({ "Content-Type": "multipart/form-data; boundary=x" });
        assert_eq!(told(&mut control, &upload).0, "Fetch.failRequest");
        let mut download = asked("GET", "https://app.lan.example/f");
        download["responseStatusCode"] = 200.into();
        download["responseHeaders"] =
            json!([{ "name": "content-disposition", "value": "attachment; filename=f" }]);
        assert_eq!(told(&mut control, &download).0, "Fetch.failRequest");
        let lines = lines(&journal);
        assert_eq!(lines[0]["code"], "WPX-E013");
        assert_eq!(lines[1]["code"], "WPX-E014");
    }

    #[test]
    fn a_page_that_is_a_file_is_taken_with_the_right() {
        let (mut control, journal) = control(false, &[]);
        let mut response = asked("GET", "https://app.lan.example/d/a%20b.pdf");
        response["frameId"] = "F".into();
        response["resourceType"] = "Document".into();
        response["responseStatusCode"] = 200.into();
        response["responseHeaders"] = json!([
            { "name": "Content-Type", "value": "application/pdf" },
            { "name": "Content-Length", "value": "12" },
        ]);
        let refused = control.decide("", &response);
        assert!(matches!(refused, Outcome::Denied(_, frame) if frame == "F"));
        control.rules.download = true;
        let taken = Taken {
            request: "r1".into(),
            frame: "F".into(),
            name: "a b.pdf".into(),
            size: 12,
        };
        assert_eq!(control.decide("", &response), Outcome::File(taken));
        // The answer of a script, and an error, are the business of the page.
        response["resourceType"] = "XHR".into();
        assert_eq!(told(&mut control, &response).0, "Fetch.continueRequest");
        response["resourceType"] = "Document".into();
        response["responseStatusCode"] = 404.into();
        assert_eq!(told(&mut control, &response).0, "Fetch.continueRequest");
        let codes: Vec<_> = lines(&journal)
            .iter()
            .map(|l| l["status"].clone())
            .collect();
        assert_eq!(codes, [403, 200, 200, 404]);

        control.rules.upload = true;
        let mut upload = asked("POST", "https://app.lan.example/");
        upload["request"]["headers"] = json!({ "Content-Type": "multipart/form-data; boundary=x" });
        assert_eq!(told(&mut control, &upload).0, "Fetch.continueRequest");

        assert!(control.may_fetch("https://app.lan.example/f?x=1"));
        control.rules.paths = vec!["/ui".into()];
        for url in [
            "https://app.lan.example/f",
            "https://other.example/ui",
            "blob:https://app.lan.example/ui",
        ] {
            assert!(!control.may_fetch(url), "{url}");
        }
    }

    #[test]
    fn a_request_without_response_is_written_at_the_end() {
        let (mut control, journal) = control(false, &[]);
        let mut post = asked("POST", "https://app.lan.example/delete?id=1");
        post["requestId"] = "r1".into();
        let mut get = asked("GET", "https://app.lan.example/list");
        get["requestId"] = "r2".into();
        told(&mut control, &post);
        told(&mut control, &get);
        get["responseStatusCode"] = 200.into();
        told(&mut control, &get);
        assert_eq!(lines(&journal).len(), 1, "only what is answered");
        drop(control);
        let lines = lines(&journal);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["kind"], "request");
        assert_eq!(lines[1]["method"], "POST");
        assert_eq!(lines[1]["path"], "/delete");
        assert_eq!(lines[1]["status"], 502);
        assert_eq!(lines[1]["code"], "WPX-E008");
    }

    #[test]
    fn a_request_beyond_those_followed_is_written_at_once() {
        let (mut control, journal) = control(false, &[]);
        for i in 0..=MAX_FOLLOWED {
            let mut request = asked("GET", &format!("https://app.lan.example/{i}"));
            request["requestId"] = i.to_string().into();
            told(&mut control, &request);
        }
        let last = lines(&journal);
        assert_eq!(last.len(), 1);
        assert_eq!(last[0]["path"], format!("/{MAX_FOLLOWED}"));
        drop(control);
        assert_eq!(lines(&journal).len(), MAX_FOLLOWED + 1);
    }

    #[test]
    fn read_only_closes_the_websockets() {
        let (mut control, _) = control(true, &[]);
        let mut response = asked("GET", "https://app.lan.example/");
        response["responseStatusCode"] = 200.into();
        response["responseHeaders"] = json!([{ "name": "A", "value": "b" }]);
        let (method, params) = told(&mut control, &response);
        assert_eq!(method, "Fetch.continueResponse");
        assert_eq!(params["responseHeaders"][0]["name"], "A");
        assert_eq!(params["responseHeaders"][1]["value"], READ_ONLY_POLICY);
        let inside = asked("GET", "data:text/plain,x");
        assert_eq!(told(&mut control, &inside).0, "Fetch.continueRequest");
    }
    #[test]
    fn ostena_answers_the_application_once() {
        struct Nobody;
        impl crate::identity::Provider for Nobody {
            fn ask(&self, _: bool, _: String) -> crate::identity::Asking<'_> {
                Box::pin(std::future::ready(Err(String::new())))
            }
        }
        let (mut control, journal) = control(true, &["/ui"]);
        let ask =
            |method: &str, more: &str| asked(method, &format!("https://bastion.example/sso{more}"));
        // An application that does not trust Ostena.
        let refused = told(&mut control, &ask("GET", "?a=b"));
        assert_eq!(refused.0, "Fetch.failRequest");
        control.rules.identity = Some(Identity {
            url: "https://bastion.example/sso".into(),
            provider: Arc::new(Nobody),
        });
        let mut asking = |params: &Value| match control.decide("", params) {
            Outcome::Assert(asked) => asked,
            other => panic!("{other:?}"),
        };
        let mut posted = ask("POST", "");
        posted["request"]["postData"] = "SAMLRequest=x".into();
        let by_post = asking(&posted);
        assert!(by_post.post && by_post.parameters == "SAMLRequest=x");
        let by_get = asking(&ask("GET", "?a=b#c"));
        assert!(!by_get.post && by_get.parameters == "a=b");

        let given = |url: &str, form: Option<&str>| {
            Ok(Assertion {
                url: url.into(),
                form: form.map(Into::into),
            })
        };
        let elsewhere = given("https://other.example/cb", None);
        let (method, params) = control.answer(&by_get, elsewhere);
        assert_eq!(method, "Fetch.fulfillRequest");
        assert_eq!(params["responseCode"], 502);
        let (_, params) = control.answer(&by_get, given("https://app.lan.example/cb?code=1", None));
        assert_eq!(params["responseCode"], 302);
        assert_eq!(
            params["responseHeaders"][3]["value"],
            "https://app.lan.example/cb?code=1"
        );
        // Out of the paths of the session, once.
        let back = asked("GET", "https://app.lan.example/cb?code=1");
        assert_eq!(told(&mut control, &back).0, "Fetch.continueRequest");
        assert_eq!(told(&mut control, &back).0, "Fetch.failRequest");
        // Read-only: this form only.
        let form = given("https://app.lan.example/acs", Some("SAMLResponse=y"));
        let (_, params) = control.answer(&by_post, form);
        assert_eq!(params["responseCode"], 200);
        let page = STANDARD.decode(params["body"].as_str().unwrap()).unwrap();
        assert!(String::from_utf8(page).unwrap().contains("SAMLResponse"));
        let other = asked("POST", "https://app.lan.example/other");
        assert_eq!(told(&mut control, &other).0, "Fetch.failRequest");
        let back = asked("POST", "https://app.lan.example/acs");
        assert_eq!(told(&mut control, &back).0, "Fetch.continueRequest");
        let lines = lines(&journal);
        let logins: Vec<_> = lines.iter().filter(|l| l["kind"] == "login").collect();
        assert_eq!(logins.len(), 2);
        assert_eq!(logins[0]["path"], "/sso");
        assert_eq!(logins[0]["origin"], "https://bastion.example");
        assert!(lines.iter().any(|l| l["code"] == "WPX-E020"));
        assert!(!journal.lines().concat().contains("code=1"));
    }
}
