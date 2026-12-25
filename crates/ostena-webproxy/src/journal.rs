//! The `web-jsonl-v1` journal: one JSON line per request, without any body
//! or header value (ADR-0030, section 7; format in
//! `docs/formats/web-jsonl-v1.md`).

use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

/// Version tag of every line.
pub const FORMAT: &str = "web-jsonl-v1";

/// Longest path written; longer ones are cut and marked.
pub const MAX_PATH: usize = 1024;

/// What an event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request relayed to the application and its response.
    Request,
    /// A request refused by the bastion, never relayed.
    Denied,
    /// A WebSocket accepted by the application.
    WsOpen,
    /// The end of a WebSocket, with its volumes.
    WsClose,
    /// A request of the login form, sent by the bastion itself (PR 7b2).
    Login,
    /// A file that went through the page of the portal, in an isolated
    /// browser (ADR-0013): `method` says which way, `path` its name.
    File,
}

impl Kind {
    /// The `kind` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Denied => "denied",
            Self::WsOpen => "ws_open",
            Self::WsClose => "ws_close",
            Self::Login => "login",
            Self::File => "file",
        }
    }
}

/// One event of the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebEvent {
    /// Unix time in milliseconds, when the event is complete.
    pub ts_ms: u64,
    /// Session identifier.
    pub session: String,
    /// What it describes.
    pub kind: Kind,
    /// The allowed origin of the application, empty if not routed.
    pub origin: String,
    /// The method.
    pub method: String,
    /// The path, without the query or the fragment.
    pub path: String,
    /// The status answered to the browser (101 for a WebSocket).
    pub status: u16,
    /// Body bytes received from the browser.
    pub bytes_in: u64,
    /// Body bytes sent to the browser.
    pub bytes_out: u64,
    /// From the request received to the last byte sent, in milliseconds.
    pub duration_ms: u64,
    /// `WPX-E…` for a refusal.
    pub code: Option<&'static str>,
    /// `SCP-E…` when the scope control refused.
    pub scope_code: Option<&'static str>,
    /// SHA-256 of a [`Kind::File`].
    pub sha256: Option<[u8; 32]>,
}

impl WebEvent {
    /// The JSON line, without its final newline. Fields always in the same
    /// order; strings escaped (RFC 8259).
    pub fn to_json_line(&self) -> String {
        let mut s = String::with_capacity(256);
        let _ = write!(
            s,
            "{{\"v\":\"{FORMAT}\",\"ts_ms\":{},\"session\":{},\"kind\":\"{}\",\"origin\":{},\"method\":{},\"path\":{},\"status\":{},\"bytes_in\":{},\"bytes_out\":{},\"duration_ms\":{}",
            self.ts_ms,
            json_str(&self.session),
            self.kind.as_str(),
            json_str(&self.origin),
            json_str(&self.method),
            json_str(&truncate(&self.path)),
            self.status,
            self.bytes_in,
            self.bytes_out,
            self.duration_ms,
        );
        if let Some(code) = self.code {
            let _ = write!(s, ",\"code\":{}", json_str(code));
        }
        if let Some(code) = self.scope_code {
            let _ = write!(s, ",\"scope_code\":{}", json_str(code));
        }
        if let Some(sha256) = self.sha256 {
            s.push_str(",\"sha256\":\"");
            for byte in sha256 {
                let _ = write!(s, "{byte:02x}");
            }
            s.push('"');
        }
        s.push('}');
        s
    }
}

fn truncate(path: &str) -> String {
    if path.len() <= MAX_PATH {
        return path.to_owned();
    }
    let mut end = MAX_PATH;
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &path[..end])
}

fn json_str(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(s, "\\u{:04x}", u32::from(c));
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// How a session ended, as its last line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Closed by the user or the core.
    Closed,
    /// Its maximum length or its idle delay is reached.
    Expired,
    /// Revoked.
    Revoked,
    /// The agent stops.
    Shutdown,
    /// An error, the journal itself included.
    Error,
}

impl End {
    /// The `reason` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Shutdown => "shutdown",
            Self::Error => "error",
        }
    }
}

/// The last line of the journal of `session`, without its final newline:
/// it tells a complete journal from a cut one.
pub fn end_line(ts_ms: u64, session: &str, end: End) -> String {
    format!(
        "{{\"v\":\"{FORMAT}\",\"ts_ms\":{ts_ms},\"session\":{},\"kind\":\"end\",\"reason\":\"{}\"}}",
        json_str(session),
        end.as_str()
    )
}

/// Where the events go: the agent sends them to the core with the session
/// recording (ADR-0030, PR 7).
pub trait Journal: Send + Sync {
    /// Records one event. Must not block.
    fn record(&self, event: &WebEvent);
}

/// Keeps nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoJournal;

impl Journal for NoJournal {
    fn record(&self, _: &WebEvent) {}
}

/// Keeps the lines in memory, bounded (tests, diagnostics).
#[derive(Debug, Default)]
pub struct MemoryJournal {
    lines: Mutex<Vec<String>>,
}

impl MemoryJournal {
    /// Most lines kept; older ones are dropped.
    pub const MAX_LINES: usize = 10_000;

    /// The lines recorded so far.
    pub fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Journal for MemoryJournal {
    fn record(&self, event: &WebEvent) {
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.len() >= Self::MAX_LINES {
            lines.remove(0);
        }
        lines.push(event.to_json_line());
    }
}

/// Now, in Unix milliseconds.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> WebEvent {
        WebEvent {
            ts_ms: 1,
            session: "s-1".into(),
            kind: Kind::Denied,
            origin: "https://a.example".into(),
            method: "GET".into(),
            path: "/a\"b\\c\u{1}".into(),
            status: 502,
            bytes_in: 0,
            bytes_out: 9,
            duration_ms: 3,
            code: Some("WPX-E005"),
            scope_code: Some("SCP-E007"),
            sha256: None,
        }
    }

    #[test]
    fn line_format() {
        assert_eq!(
            event().to_json_line(),
            r#"{"v":"web-jsonl-v1","ts_ms":1,"session":"s-1","kind":"denied","origin":"https://a.example","method":"GET","path":"/a\"b\\c\u0001","status":502,"bytes_in":0,"bytes_out":9,"duration_ms":3,"code":"WPX-E005","scope_code":"SCP-E007"}"#
        );
        let mut e = event();
        e.kind = Kind::Request;
        e.code = None;
        e.scope_code = None;
        e.path = "/".repeat(MAX_PATH + 5);
        let line = e.to_json_line();
        assert!(!line.contains("code"));
        assert!(line.contains('…'));
    }

    #[test]
    fn the_lines_are_what_the_reader_of_the_core_takes() {
        use ostena_recorder::web::{JournalReader, Kind as Read, Limits};
        let mut stream = String::new();
        for kind in [
            Kind::Request,
            Kind::Denied,
            Kind::WsOpen,
            Kind::WsClose,
            Kind::Login,
        ] {
            let mut e = event();
            e.kind = kind;
            stream.push_str(&e.to_json_line());
            stream.push('\n');
        }
        stream.push_str(&end_line(9, "s-1", End::Revoked));
        stream.push('\n');
        let mut reader = JournalReader::new(Limits::default(), "s-1");
        reader.feed(stream.as_bytes());
        let mut kinds = Vec::new();
        while let Some(line) = reader.next_line().unwrap() {
            kinds.push(line.event.kind);
        }
        reader.finish().unwrap();
        assert_eq!(
            kinds,
            [
                Read::Request,
                Read::Denied,
                Read::WsOpen,
                Read::WsClose,
                Read::Login,
                Read::End
            ]
        );
        assert_eq!(reader.end(), Some(ostena_recorder::EndReason::Revoked));
    }

    #[test]
    fn memory_journal_is_bounded() {
        let j = MemoryJournal::default();
        for _ in 0..MemoryJournal::MAX_LINES + 3 {
            j.record(&event());
        }
        assert_eq!(j.lines().len(), MemoryJournal::MAX_LINES);
    }
}
