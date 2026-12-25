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

use hyper::Method;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use super::files;
use crate::error::{Code, Denial};
use crate::headers::is_safe;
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
}

/// Follows the requests of a session.
pub struct Control {
    rules: Rules,
    journal: Arc<dyn Journal>,
    /// When the requests in progress left.
    left: HashMap<String, Instant>,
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

impl Control {
    /// The control of a session, which writes each request in `journal`.
    pub fn new(rules: Rules, journal: Arc<dyn Journal>) -> Self {
        Self {
            rules,
            journal,
            left: HashMap::new(),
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

    /// Decides on a `Fetch.requestPaused`.
    pub fn decide(&mut self, params: &Value) -> Outcome {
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
        let key = params["networkId"].as_str().unwrap_or_default();
        if status.is_none() && error.is_none() {
            let refused = self.refuse_request(origin.is_some(), method, &event.path, request);
            if let Err(denial) = refused {
                return Outcome::Go(self.refuse(event, &denial, &id));
            }
            if !key.is_empty() && self.left.len() < MAX_FOLLOWED {
                self.left.insert(key.to_owned(), Instant::now());
            }
            return go("Fetch.continueRequest", json!({ "requestId": id }));
        }
        event.duration_ms = self.left.remove(key).map_or(0, |left| {
            u64::try_from(left.elapsed().as_millis()).unwrap_or(u64::MAX)
        });
        self.answered(event, params)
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
            "networkId": "n1",
            "request": { "method": method, "url": url, "headers": {} },
        })
    }

    fn told(control: &mut Control, params: &Value) -> Decision {
        match control.decide(params) {
            Outcome::Go(decision) | Outcome::Denied(decision, _) => decision,
            Outcome::File(taken) => panic!("{taken:?}"),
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
        let refused = control.decide(&response);
        assert!(matches!(refused, Outcome::Denied(_, frame) if frame == "F"));
        control.rules.download = true;
        let taken = Taken {
            request: "r1".into(),
            frame: "F".into(),
            name: "a b.pdf".into(),
            size: 12,
        };
        assert_eq!(control.decide(&response), Outcome::File(taken));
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
}
