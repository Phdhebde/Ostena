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

    /// Decides on a `Fetch.requestPaused`.
    pub fn decide(&mut self, params: &Value) -> Decision {
        let id = params["requestId"].clone();
        let request = &params["request"];
        let url = text(request, "url");
        // Made by the page itself: nothing leaves the browser.
        if ["data:", "blob:", "about:"]
            .iter()
            .any(|scheme| url.starts_with(scheme))
        {
            return ("Fetch.continueRequest", json!({ "requestId": id }));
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
        };
        let key = params["networkId"].as_str().unwrap_or_default();
        if status.is_none() && error.is_none() {
            let refused = self.refuse_request(origin.is_some(), method, &event.path, request);
            if let Err(denial) = refused {
                return self.refuse(event, &denial, &id);
            }
            if !key.is_empty() && self.left.len() < MAX_FOLLOWED {
                self.left.insert(key.to_owned(), Instant::now());
            }
            return ("Fetch.continueRequest", json!({ "requestId": id }));
        }
        event.duration_ms = self.left.remove(key).map_or(0, |left| {
            u64::try_from(left.elapsed().as_millis()).unwrap_or(u64::MAX)
        });
        let Some(status) = status.and_then(|s| u16::try_from(s).ok()) else {
            // The network failed: the browser tells the page.
            event.kind = Kind::Denied;
            event.status = Code::Connect.status().as_u16();
            event.code = Some(Code::Connect.as_str());
            self.journal.record(&event);
            return ("Fetch.continueRequest", json!({ "requestId": id }));
        };
        if is_download(&headers(&params["responseHeaders"])) {
            let denial = Denial::new(Code::DownloadDenied, "fichier à enregistrer");
            return self.refuse(event, &denial, &id);
        }
        event.status = status;
        self.journal.record(&event);
        if !self.rules.read_only {
            return ("Fetch.continueRequest", json!({ "requestId": id }));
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
        (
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
        if is_upload(&headers(&request["headers"])) {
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

    #[test]
    fn a_request_is_journaled_once_with_its_status() {
        let (mut control, journal) = control(false, &[]);
        let mut request = asked("POST", "https://app.lan.example/a/b?token=1#x");
        assert_eq!(control.decide(&request).0, "Fetch.continueRequest");
        assert_eq!(journal.lines(), Vec::<String>::new());
        request["responseStatusCode"] = 201.into();
        request["responseHeaders"] = json!([]);
        assert_eq!(control.decide(&request).0, "Fetch.continueRequest");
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
                control.decide(&asked(method, url)).0,
                "Fetch.failRequest",
                "{url}"
            );
            assert_eq!(lines(&journal)[0]["code"], code.as_str(), "{url}");
        }
        let (mut control, journal) = control(false, &[]);
        let mut upload = asked("POST", "https://app.lan.example/");
        upload["request"]["headers"] = json!({ "Content-Type": "multipart/form-data; boundary=x" });
        assert_eq!(control.decide(&upload).0, "Fetch.failRequest");
        let mut download = asked("GET", "https://app.lan.example/f");
        download["responseStatusCode"] = 200.into();
        download["responseHeaders"] =
            json!([{ "name": "content-disposition", "value": "attachment; filename=f" }]);
        assert_eq!(control.decide(&download).0, "Fetch.failRequest");
        let lines = lines(&journal);
        assert_eq!(lines[0]["code"], "WPX-E013");
        assert_eq!(lines[1]["code"], "WPX-E014");
    }

    #[test]
    fn read_only_closes_the_websockets() {
        let (mut control, _) = control(true, &[]);
        let mut response = asked("GET", "https://app.lan.example/");
        response["responseStatusCode"] = 200.into();
        response["responseHeaders"] = json!([{ "name": "A", "value": "b" }]);
        let (method, params) = control.decide(&response);
        assert_eq!(method, "Fetch.continueResponse");
        assert_eq!(params["responseHeaders"][0]["name"], "A");
        assert_eq!(params["responseHeaders"][1]["value"], READ_ONLY_POLICY);
        let inside = asked("GET", "data:text/plain,x");
        assert_eq!(control.decide(&inside).0, "Fetch.continueRequest");
    }
}
