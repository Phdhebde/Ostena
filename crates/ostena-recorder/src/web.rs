//! Reader of the journal of a web application session (`web-jsonl-v1`,
//! ADR-0030, format in `docs/formats/web-jsonl-v1.md`), as the core
//! receives it from the agent on the recording stream.
//!
//! The stream is JSON Lines: one flat object per line, ended by `\n`. The
//! reader is strict, so that what the core seals is what the format says:
//!
//! - each line is UTF-8, at most [`MAX_LINE`] bytes, a JSON object whose
//!   values are strings or unsigned integers (RFC 8259, no nesting, no
//!   duplicate key);
//! - the fields of the format are all there with their type, `v` is
//!   [`FORMAT`], `session` is the session of the stream, `kind` is one of
//!   its kinds, and a refusal (`denied`) carries its `code`;
//! - fields it does not know are accepted, as the format asks of a reader,
//!   if they are strings or unsigned integers.
//!
//! The units it returns are the bytes received, line by line: the core
//! writes them as they are. The journal ends with exactly one `end` line,
//! which names the end of the session, and nothing after it: a journal cut
//! between two lines is incomplete, never taken for a complete one.

use crate::error::RecorderError;
use crate::event::EndReason;

/// Version tag of every line.
pub const FORMAT: &str = "web-jsonl-v1";

/// Longest line, its newline included: the longest path (1 024 bytes, each
/// escaped on 6 at worst) and the other fields, with margin.
pub const MAX_LINE: usize = 16 * 1024;

/// Limits of one journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest journal.
    pub max_bytes: u64,
}

impl Default for Limits {
    /// 256 MiB: what the portal serves of a recording (ADR-0023, § 7),
    /// about a million requests.
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

/// What an event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request relayed to the application.
    Request,
    /// A request refused by the bastion.
    Denied,
    /// A WebSocket accepted.
    WsOpen,
    /// The end of a WebSocket.
    WsClose,
    /// A request of the login form, sent by the bastion itself.
    Login,
    /// A file that went through the page of the portal (isolated browser).
    File,
    /// The end of the journal, last line.
    End,
}

impl Kind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "request" => Some(Self::Request),
            "denied" => Some(Self::Denied),
            "ws_open" => Some(Self::WsOpen),
            "ws_close" => Some(Self::WsClose),
            "login" => Some(Self::Login),
            "file" => Some(Self::File),
            "end" => Some(Self::End),
            _ => None,
        }
    }
}

/// What the core keeps of one line: its counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// The `kind` field.
    pub kind: Kind,
    /// The `status` field.
    pub status: u16,
    /// The `bytes_in` field.
    pub bytes_in: u64,
    /// The `bytes_out` field.
    pub bytes_out: u64,
    /// For the `end` line: the end of the session.
    pub end: Option<EndReason>,
}

/// One line read: its bytes as received (newline included) and its event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The bytes of the line, `\n` included.
    pub raw: Vec<u8>,
    /// What it says.
    pub event: Event,
}

/// Reads a `web-jsonl-v1` stream fed in pieces.
#[derive(Debug)]
pub struct JournalReader {
    limits: Limits,
    session: String,
    buf: Vec<u8>,
    pos: usize,
    received: u64,
    lines: u64,
    bytes_out: u64,
    end: Option<EndReason>,
}

impl JournalReader {
    /// A reader for the journal of `session` (its identifier, as each line
    /// must name it).
    pub fn new(limits: Limits, session: &str) -> Self {
        Self {
            limits,
            session: session.to_owned(),
            buf: Vec::new(),
            pos: 0,
            received: 0,
            lines: 0,
            bytes_out: 0,
            end: None,
        }
    }

    /// Adds received bytes.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.received += bytes.len() as u64;
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes received and not yet in a returned line.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Lines returned so far.
    pub fn lines(&self) -> u64 {
        self.lines
    }

    /// Sum of the `bytes_out` of the lines returned so far.
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out
    }

    /// The end of the session, once the `end` line is read.
    pub fn end(&self) -> Option<EndReason> {
        self.end
    }

    /// The next complete line, `None` until more bytes are fed.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Limit`] beyond the size of the journal or of a
    /// line, [`RecorderError::Malformed`] for a line that is not a valid
    /// event of this session.
    pub fn next_line(&mut self) -> Result<Option<Line>, RecorderError> {
        if self.received > self.limits.max_bytes {
            return Err(RecorderError::Limit("taille maximale du journal web"));
        }
        let rest = &self.buf[self.pos..];
        if self.end.is_some() {
            if rest.is_empty() {
                return Ok(None);
            }
            return Err(RecorderError::Malformed(
                "octets après la fin du journal web",
            ));
        }
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            if rest.len() >= MAX_LINE {
                return Err(RecorderError::Limit("ligne du journal web trop longue"));
            }
            return Ok(None);
        };
        if end + 1 > MAX_LINE {
            return Err(RecorderError::Limit("ligne du journal web trop longue"));
        }
        let event = parse_line(&rest[..end], &self.session)?;
        let raw = rest[..=end].to_vec();
        self.pos += end + 1;
        self.lines += 1;
        self.bytes_out = self.bytes_out.saturating_add(event.bytes_out);
        self.end = event.end;
        Ok(Some(Line { raw, event }))
    }

    /// Checks that the stream ended with its `end` line.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Incomplete`] for a journal without its end line.
    pub fn finish(&self) -> Result<(), RecorderError> {
        if self.end.is_none() {
            return Err(RecorderError::Incomplete("journal web sans ligne de fin"));
        }
        if self.pending() > 0 {
            return Err(RecorderError::Incomplete("ligne du journal web inachevée"));
        }
        Ok(())
    }
}

/// A value of a flat object.
#[derive(Debug, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(u64),
}

/// Parses one line (without its newline) as an event of `session`.
///
/// # Errors
///
/// [`RecorderError::Malformed`] when it is not one.
pub fn parse_line(line: &[u8], session: &str) -> Result<Event, RecorderError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| RecorderError::Malformed("ligne du journal web hors UTF-8"))?;
    let fields = parse_object(text)?;
    let text_of = |name: &str| match fields.iter().find(|(k, _)| k == name) {
        Some((_, Value::Text(t))) => Ok(t.as_str()),
        _ => Err(RecorderError::Malformed(
            "champ texte absent du journal web",
        )),
    };
    let number_of = |name: &str| match fields.iter().find(|(k, _)| k == name) {
        Some((_, Value::Number(n))) => Ok(*n),
        _ => Err(RecorderError::Malformed(
            "champ entier absent du journal web",
        )),
    };
    if text_of("v")? != FORMAT {
        return Err(RecorderError::Malformed("version du journal web inconnue"));
    }
    if text_of("session")? != session {
        return Err(RecorderError::Malformed(
            "ligne du journal web d'une autre session",
        ));
    }
    let kind = Kind::parse(text_of("kind")?)
        .ok_or(RecorderError::Malformed("type d'événement web inconnu"))?;
    number_of("ts_ms")?;
    if kind == Kind::End {
        let end = match text_of("reason")? {
            "closed" => EndReason::Closed,
            "expired" => EndReason::Expired,
            "revoked" => EndReason::Revoked,
            "shutdown" => EndReason::Shutdown,
            "error" => EndReason::Error,
            _ => return Err(RecorderError::Malformed("fin de session web inconnue")),
        };
        return Ok(Event {
            kind,
            status: 0,
            bytes_in: 0,
            bytes_out: 0,
            end: Some(end),
        });
    }
    number_of("duration_ms")?;
    text_of("origin")?;
    text_of("method")?;
    text_of("path")?;
    let status = u16::try_from(number_of("status")?)
        .ok()
        .filter(|s| (100..=599).contains(s))
        .ok_or(RecorderError::Malformed("statut HTTP invalide"))?;
    let code = fields.iter().find(|(k, _)| k == "code");
    match code {
        None if kind == Kind::Denied => {
            return Err(RecorderError::Malformed("refus sans code"));
        }
        Some((_, Value::Number(_))) => {
            return Err(RecorderError::Malformed("code de refus non textuel"));
        }
        _ => {}
    }
    if let Some((_, Value::Number(_))) = fields.iter().find(|(k, _)| k == "scope_code") {
        return Err(RecorderError::Malformed("code de périmètre non textuel"));
    }
    Ok(Event {
        kind,
        status,
        bytes_in: number_of("bytes_in")?,
        bytes_out: number_of("bytes_out")?,
        end: None,
    })
}

/// Most fields of one line.
const MAX_FIELDS: usize = 64;

struct Cursor<'a> {
    text: &'a str,
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += c.len_utf8();
        Some(c)
    }

    fn spaces(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, c: char) -> Result<(), RecorderError> {
        if self.bump() == Some(c) {
            Ok(())
        } else {
            Err(RecorderError::Malformed("ligne du journal web hors JSON"))
        }
    }

    fn hex4(&mut self) -> Result<u32, RecorderError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = self
                .bump()
                .and_then(|c| c.to_digit(16))
                .ok_or(RecorderError::Malformed("échappement \\u invalide"))?;
            v = (v << 4) | d;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, RecorderError> {
        self.expect('"')?;
        let mut out = String::new();
        loop {
            match self
                .bump()
                .ok_or(RecorderError::Malformed("chaîne inachevée"))?
            {
                '"' => return Ok(out),
                '\\' => {
                    let c = match self
                        .bump()
                        .ok_or(RecorderError::Malformed("chaîne inachevée"))?
                    {
                        '"' => '"',
                        '\\' => '\\',
                        '/' => '/',
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => {
                            let high = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&high) {
                                self.expect('\\')?;
                                self.expect('u')?;
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(RecorderError::Malformed(
                                        "paire de substitution invalide",
                                    ));
                                }
                                0x1_0000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                            } else {
                                high
                            };
                            char::from_u32(code)
                                .ok_or(RecorderError::Malformed("échappement \\u invalide"))?
                        }
                        _ => return Err(RecorderError::Malformed("échappement invalide")),
                    };
                    out.push(c);
                }
                c if u32::from(c) < 0x20 => {
                    return Err(RecorderError::Malformed(
                        "caractère de contrôle dans une chaîne",
                    ));
                }
                c => out.push(c),
            }
        }
    }

    fn number(&mut self) -> Result<u64, RecorderError> {
        let start = self.at;
        while matches!(self.peek(), Some('0'..='9')) {
            self.at += 1;
        }
        let digits = &self.text[start..self.at];
        if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
            return Err(RecorderError::Malformed("entier invalide"));
        }
        if matches!(self.peek(), Some('.' | 'e' | 'E')) {
            return Err(RecorderError::Malformed("nombre non entier"));
        }
        digits
            .parse()
            .map_err(|_| RecorderError::Malformed("entier hors limites"))
    }
}

/// The values of the fields `names` of an object already checked, numbers as
/// they are written; reads up to the first value that is neither a string
/// nor an integer. For the search (ADR-0046), which judges nothing.
pub(crate) fn flat_strings<const N: usize>(
    text: &str,
    names: &[&str; N],
) -> Option<[Option<String>; N]> {
    let mut c = Cursor { text, at: 0 };
    let mut found = [const { None }; N];
    c.expect('{').ok()?;
    loop {
        let key = c.string().ok()?;
        c.expect(':').ok()?;
        let value = match c.peek()? {
            '"' => c.string().ok()?,
            '0'..='9' => c.number().ok()?.to_string(),
            _ => break,
        };
        if let Some(i) = names.iter().position(|n| *n == key) {
            found[i] = Some(value);
        }
        if c.bump() != Some(',') {
            break;
        }
    }
    Some(found)
}

/// `"a","b"`, and nothing else.
pub(crate) fn two_strings(text: &str) -> Option<[String; 2]> {
    let mut c = Cursor { text, at: 0 };
    let first = c.string().ok()?;
    c.expect(',').ok()?;
    let second = c.string().ok()?;
    c.peek().is_none().then_some([first, second])
}

/// A flat JSON object: string keys, string or unsigned integer values.
fn parse_object(text: &str) -> Result<Vec<(String, Value)>, RecorderError> {
    let mut c = Cursor { text, at: 0 };
    let mut fields: Vec<(String, Value)> = Vec::new();
    c.spaces();
    c.expect('{')?;
    c.spaces();
    if c.peek() == Some('}') {
        c.bump();
    } else {
        loop {
            c.spaces();
            let key = c.string()?;
            c.spaces();
            c.expect(':')?;
            c.spaces();
            let value = match c.peek() {
                Some('"') => Value::Text(c.string()?),
                Some('0'..='9') => Value::Number(c.number()?),
                _ => {
                    return Err(RecorderError::Malformed(
                        "valeur du journal web ni chaîne ni entier",
                    ));
                }
            };
            if fields.iter().any(|(k, _)| *k == key) {
                return Err(RecorderError::Malformed("champ répété"));
            }
            if fields.len() == MAX_FIELDS {
                return Err(RecorderError::Malformed("trop de champs"));
            }
            fields.push((key, value));
            c.spaces();
            match c.bump() {
                Some(',') => {}
                Some('}') => break,
                _ => return Err(RecorderError::Malformed("ligne du journal web hors JSON")),
            }
        }
    }
    c.spaces();
    if c.at != text.len() {
        return Err(RecorderError::Malformed("octets après l'objet"));
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SESSION: &str = "5f0c0000-0000-4000-8000-000000000001";

    fn line(extra: &str) -> String {
        format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000000123,\"session\":\"{SESSION}\",\"kind\":\"request\",\"origin\":\"https://bmc.lan.example\",\"method\":\"GET\",\"path\":\"/ui/index.html\",\"status\":200,\"bytes_in\":0,\"bytes_out\":5120,\"duration_ms\":4{extra}}}\n"
        )
    }

    fn end_line() -> String {
        format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000000999,\"session\":\"{SESSION}\",\"kind\":\"end\",\"reason\":\"closed\"}}\n"
        )
    }

    fn read_all(stream: &[u8], chunk: usize) -> (Vec<Line>, Result<(), RecorderError>) {
        let mut reader = JournalReader::new(Limits::default(), SESSION);
        let mut out = Vec::new();
        for piece in stream.chunks(chunk.max(1)) {
            reader.feed(piece);
            loop {
                match reader.next_line() {
                    Ok(Some(l)) => out.push(l),
                    Ok(None) => break,
                    Err(e) => return (out, Err(e)),
                }
            }
        }
        let end = reader.finish();
        (out, end)
    }

    #[test]
    fn the_examples_of_the_format_are_read() {
        let denied = format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1,\"session\":\"{SESSION}\",\"kind\":\"denied\",\"origin\":\"https://meta.lan.example\",\"method\":\"GET\",\"path\":\"/\",\"status\":502,\"bytes_in\":0,\"bytes_out\":9,\"duration_ms\":1,\"code\":\"WPX-E005\",\"scope_code\":\"SCP-E011\"}}\n"
        );
        let stream = format!("{}{denied}{}", line(""), end_line());
        let (lines, outcome) = read_all(stream.as_bytes(), 7);
        outcome.unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].event.end, Some(EndReason::Closed));
        assert_eq!(lines[0].event.kind, Kind::Request);
        assert_eq!(lines[0].event.bytes_out, 5120);
        assert_eq!(lines[1].event.kind, Kind::Denied);
        assert_eq!(lines[1].event.status, 502);
        let raw: Vec<u8> = lines.iter().flat_map(|l| l.raw.clone()).collect();
        assert_eq!(raw, stream.as_bytes());
    }

    #[test]
    fn unknown_fields_are_accepted_and_escapes_decoded() {
        let (lines, end) = read_all(
            line(",\"later\":\"\\u00e9\\ud83d\\ude00\\n\",\"n\":0").as_bytes(),
            3,
        );
        assert_eq!(end.unwrap_err().code(), "REC-E005", "no end line");
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn what_the_format_refuses_is_refused() {
        for bad in [
            line("").replace("web-jsonl-v1", "web-jsonl-v2"),
            line("").replace(SESSION, "another"),
            line("").replace("\"request\"", "\"other\""),
            line("").replace("\"status\":200", "\"status\":99"),
            line("").replace("\"status\":200", "\"status\":\"200\""),
            line("").replace("\"bytes_in\":0", "\"bytes_in\":-1"),
            line("").replace("\"bytes_in\":0", "\"bytes_in\":01"),
            line("").replace("\"bytes_in\":0", "\"bytes_in\":1.5"),
            line("").replace("\"bytes_in\":0", "\"bytes_in\":18446744073709551616"),
            line("").replace(",\"path\":\"/ui/index.html\"", ""),
            line("").replace("\"request\"", "\"denied\""),
            line(",\"code\":5"),
            line(",\"x\":{}"),
            line(",\"x\":true"),
            line(",\"x\":null"),
            line(",\"v\":\"web-jsonl-v1\""),
            line("").replace("/ui/index.html", "/ui\u{1}"),
            line("").replace("/ui/index.html", "\\x"),
            line("").replace("/ui/index.html", "\\ud800"),
            line("").replace('}', "} x"),
            end_line().replace("closed", "other"),
            end_line().replace(",\"reason\":\"closed\"", ""),
            "[]\n".to_owned(),
            "\n".to_owned(),
        ] {
            let (lines, end) = read_all(bad.as_bytes(), 64);
            assert_eq!(lines, [], "{bad}");
            assert_eq!(end.unwrap_err().code(), "REC-E001", "{bad}");
        }
        let (_, end) = read_all(b"{\"v\":\xff}\n", 64);
        assert_eq!(end.unwrap_err().code(), "REC-E001");
    }

    #[test]
    fn limits_and_cuts() {
        let long = format!("{{\"x\":\"{}\"}}\n", "a".repeat(MAX_LINE));
        assert_eq!(
            read_all(long.as_bytes(), 1000).1.unwrap_err().code(),
            "REC-E003"
        );
        let full = line("");
        let cut = &full.as_bytes()[..full.len() - 1];
        let (lines, end) = read_all(cut, 64);
        assert_eq!(lines, []);
        assert_eq!(end.unwrap_err().code(), "REC-E005");
        let mut small = JournalReader::new(Limits { max_bytes: 10 }, SESSION);
        small.feed(full.as_bytes());
        assert_eq!(small.next_line().unwrap_err().code(), "REC-E003");
        assert_eq!(read_all(b"", 1).1.unwrap_err().code(), "REC-E005");
        let after = format!("{}{}", end_line(), line(""));
        let (lines, outcome) = read_all(after.as_bytes(), 64);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            outcome.unwrap_err().code(),
            "REC-E001",
            "nothing after the end"
        );
    }

    proptest! {
        #[test]
        fn chunking_does_not_matter(paths in proptest::collection::vec("[ -~é]{0,40}", 1..6), chunk in 1usize..200) {
            let mut stream = String::new();
            for p in &paths {
                let escaped = p.replace('\\', "\\\\").replace('"', "\\\"");
                stream.push_str(&line("").replace("/ui/index.html", &escaped));
            }
            stream.push_str(&end_line());
            let (lines, end) = read_all(stream.as_bytes(), chunk);
            prop_assert!(end.is_ok());
            prop_assert_eq!(lines.len(), paths.len() + 1);
            let raw: Vec<u8> = lines.iter().flat_map(|l| l.raw.clone()).collect();
            prop_assert_eq!(raw, stream.into_bytes());
        }
    }
}
