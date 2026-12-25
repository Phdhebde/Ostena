//! The HTTP/1.1 requests of the RD Gateway: a minimal and strict parser of
//! the request head, the classification of the request into a transport,
//! and the few responses the gateway sends (ADR-0028, section 5).
//!
//! `hyper` is not used: the methods of [MS-TSGU] are not standard
//! (`RDG_OUT_DATA`, `RDG_IN_DATA`), the bodies have no length in either
//! direction, and the agent does not link an HTTP server.
//!
//! What the parser enforces: a head of at most [`MAX_HEAD`] bytes and
//! [`MAX_HEADERS`] headers, lines ended by CRLF only, `HTTP/1.1` only, a
//! token as method and header names, no folded header, no control
//! character in a value, a single `Host`, and no request that carries both
//! `Content-Length` and `Transfer-Encoding` or repeats one of them.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ostena_common::secret::SecretString;
use zeroize::Zeroize;

use crate::TsgError;

/// Largest request head, in bytes.
pub const MAX_HEAD: usize = 8 * 1024;
/// Most header lines.
pub const MAX_HEADERS: usize = 64;
/// The path of the gateway (compared without regard to case; a query is
/// ignored).
pub const PATH: &str = "/remoteDesktopGateway/";
/// Method of the channel from the gateway to the client (and of the
/// WebSocket upgrade).
pub const OUT_DATA: &str = "RDG_OUT_DATA";
/// Method of the channel from the client to the gateway.
pub const IN_DATA: &str = "RDG_IN_DATA";

/// A parsed request head; borrows the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head<'a> {
    /// The method.
    pub method: &'a str,
    /// The request target.
    pub target: &'a str,
    /// The header lines, names as received.
    pub headers: Vec<(&'a str, &'a [u8])>,
    /// Length of the head, final CRLF included: the body starts there.
    pub len: usize,
}

impl<'a> Head<'a> {
    /// The values of the header `name` (without regard to case).
    pub fn values<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'a [u8]> + 's {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    /// The single value of `name`, `None` if absent.
    ///
    /// # Errors
    ///
    /// `TSG-E001` if it is repeated.
    pub fn single(&self, name: &str) -> Result<Option<&'a [u8]>, TsgError> {
        let mut values = self.values(name);
        let first = values.next();
        if values.next().is_some() {
            return Err(TsgError::http(format!("en-tête {name} répété")));
        }
        Ok(first)
    }
}

/// The lines of a head, cut at each CRLF.
#[derive(Clone)]
struct CrLfLines<'a> {
    rest: Option<&'a [u8]>,
}

impl<'a> Iterator for CrLfLines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.rest?;
        if let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
            self.rest = Some(&rest[i + 2..]);
            Some(&rest[..i])
        } else {
            self.rest = None;
            Some(rest)
        }
    }
}

/// A token character (RFC 9110, § 5.6.2).
fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| tchar(*b))
}

/// A head cut out of `input`: its first line, its header lines and its
/// length; `None` while its end is not there.
type Cut<'a> = Option<(&'a [u8], CrLfLines<'a>, usize)>;

fn cut_head(input: &[u8]) -> Result<Cut<'_>, TsgError> {
    let window = &input[..input.len().min(MAX_HEAD)];
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        if input.len() >= MAX_HEAD {
            return Err(TsgError::http("en-tête trop long"));
        }
        // A bare LF already received: refused at once.
        if let Some(i) = window.iter().position(|b| *b == b'\n')
            && (i == 0 || window[i - 1] != b'\r')
        {
            return Err(TsgError::http("fin de ligne sans CR"));
        }
        return Ok(None);
    };
    // Lines are cut at CRLF; a CR or LF left inside a line is a bare one.
    let mut lines = CrLfLines {
        rest: Some(&input[..end]),
    };
    let first = lines.next().unwrap_or_default();
    let bare = |l: &[u8]| l.contains(&b'\r') || l.contains(&b'\n');
    if bare(first) || lines.clone().any(bare) {
        return Err(TsgError::http("fin de ligne sans CR"));
    }
    Ok(Some((first, lines, end + 4)))
}

/// The header lines, as names (ASCII tokens) and trimmed values.
fn header_lines(lines: CrLfLines<'_>) -> Result<Vec<(&str, &[u8])>, TsgError> {
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() == MAX_HEADERS {
            return Err(TsgError::http("trop d'en-têtes"));
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or_else(|| TsgError::http("en-tête sans deux-points"))?;
        let name = &line[..colon];
        if !token(name) {
            // Also refuses a folded line (starting with a space).
            return Err(TsgError::http("nom d'en-tête invalide"));
        }
        let value = line[colon + 1..].trim_ascii();
        if value
            .iter()
            .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
        {
            return Err(TsgError::http("caractère de contrôle dans un en-tête"));
        }
        // Token characters are ASCII.
        let name = std::str::from_utf8(name).map_err(|_| TsgError::http("nom d'en-tête"))?;
        headers.push((name, value));
    }
    Ok(headers)
}

/// Parses the request head at the start of `input`; `None` while its end
/// is not there.
///
/// # Errors
///
/// `TSG-E001` on the first violation, or if no head ends within
/// [`MAX_HEAD`] bytes.
pub fn parse_head(input: &[u8]) -> Result<Option<Head<'_>>, TsgError> {
    let Some((request, lines, len)) = cut_head(input)? else {
        return Ok(None);
    };
    let mut parts = request.split(|b| *b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TsgError::http("ligne de requête invalide"));
    };
    if !token(method) {
        return Err(TsgError::http("méthode invalide"));
    }
    if target.first() != Some(&b'/') || !target.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(TsgError::http("cible de requête invalide"));
    }
    if version != b"HTTP/1.1" {
        return Err(TsgError::http("version HTTP autre que 1.1"));
    }
    let headers = header_lines(lines)?;
    // Token and visible characters are ASCII.
    let method = std::str::from_utf8(method).map_err(|_| TsgError::http("méthode"))?;
    let target = std::str::from_utf8(target).map_err(|_| TsgError::http("cible"))?;
    let head = Head {
        method,
        target,
        headers,
        len,
    };
    if head.values("host").count() != 1 {
        return Err(TsgError::http("en-tête Host absent ou répété"));
    }
    Ok(Some(head))
}

/// How the body of the IN channel is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// `Content-Length`: the stream ends after that many bytes.
    Length(u64),
}

/// The transport a request opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// WebSocket upgrade: both directions on this connection. The
    /// `Sec-WebSocket-Key` as received.
    WebSocket(String),
    /// HTTP transport, channel from the gateway to the client.
    Out,
    /// HTTP transport, channel from the client to the gateway.
    In(Body),
}

/// The HTTP credentials of a request.
pub enum HttpAuth {
    /// None: the tunnel must then carry a PAA cookie.
    None,
    /// Basic over TLS (`basic = true`): the password is the grant.
    Basic {
        /// The user name, as typed (logged).
        user: String,
        /// The password: the grant.
        password: SecretString,
    },
}

impl std::fmt::Debug for HttpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Basic { user, password } => f
                .debug_struct("Basic")
                .field("user", user)
                .field("password", &password.redacted())
                .finish(),
        }
    }
}

/// What the gateway admits ([`classify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpPolicy {
    /// The WebSocket transport (`websocket`, true by default).
    pub websocket: bool,
    /// HTTP Basic (`basic`, false by default).
    pub basic: bool,
}

/// A request of the RD Gateway.
#[derive(Debug)]
pub struct Request {
    /// The transport.
    pub transport: Transport,
    /// `RDG-Connection-Id`, upper case and without braces; required by the
    /// HTTP transport to pair its two connections.
    pub connection_id: Option<String>,
    /// The credentials.
    pub auth: HttpAuth,
}

/// The canonical form of a GUID, `{…}` or bare: upper case, no braces.
fn guid(value: &[u8]) -> Option<String> {
    let inner = value
        .strip_prefix(b"{")
        .and_then(|v| v.strip_suffix(b"}"))
        .unwrap_or(value);
    if inner.len() != 36 {
        return None;
    }
    for (i, b) in inner.iter().enumerate() {
        let dash = matches!(i, 8 | 13 | 18 | 23);
        if dash != (*b == b'-') || (!dash && !b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(String::from_utf8_lossy(inner).to_ascii_uppercase())
}

/// The credentials of `Authorization`.
fn credentials(head: &Head<'_>, policy: HttpPolicy) -> Result<HttpAuth, TsgError> {
    let Some(value) = head.single("authorization")? else {
        return Ok(HttpAuth::None);
    };
    let (scheme, rest) = value
        .iter()
        .position(|b| *b == b' ')
        .map_or((value, &[][..]), |i| {
            (&value[..i], value[i + 1..].trim_ascii())
        });
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return Err(TsgError::Refused(format!(
            "authentification HTTP {} refusée",
            String::from_utf8_lossy(&scheme[..scheme.len().min(16)])
        )));
    }
    if !policy.basic {
        return Err(TsgError::Refused(
            "authentification HTTP Basic désactivée (basic = false)".into(),
        ));
    }
    let mut decoded = STANDARD
        .decode(rest)
        .map_err(|_| TsgError::http("identifiants Basic illisibles"))?;
    let parsed = std::str::from_utf8(&decoded).ok().and_then(|text| {
        let (user, password) = text.split_once(':')?;
        if password.is_empty() || user.chars().any(char::is_control) || user.len() > 256 {
            return None;
        }
        Some((user.to_owned(), SecretString::from(password.to_owned())))
    });
    decoded.zeroize();
    let (user, password) = parsed.ok_or_else(|| TsgError::http("identifiants Basic invalides"))?;
    Ok(HttpAuth::Basic { user, password })
}

/// The length of a body without content: absent or zero, no chunks.
fn no_body(head: &Head<'_>) -> Result<(), TsgError> {
    if head.single("transfer-encoding")?.is_some() {
        return Err(TsgError::http("corps inattendu (Transfer-Encoding)"));
    }
    match head.single("content-length")? {
        None | Some(b"0") => Ok(()),
        Some(_) => Err(TsgError::http("corps inattendu (Content-Length)")),
    }
}

/// The framing of the IN channel body.
fn body(head: &Head<'_>) -> Result<Body, TsgError> {
    let te = head.single("transfer-encoding")?;
    let cl = head.single("content-length")?;
    match (te, cl) {
        (Some(_), Some(_)) => Err(TsgError::http(
            "Content-Length et Transfer-Encoding ensemble",
        )),
        (Some(te), None) if te.eq_ignore_ascii_case(b"chunked") => Ok(Body::Chunked),
        (Some(_), None) => Err(TsgError::http("Transfer-Encoding autre que chunked")),
        (None, Some(cl)) => {
            if cl.is_empty() || cl.len() > 19 || !cl.iter().all(u8::is_ascii_digit) {
                return Err(TsgError::http("Content-Length invalide"));
            }
            // At most 19 digits: fits in u64.
            let n = std::str::from_utf8(cl)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| TsgError::http("Content-Length invalide"))?;
            Ok(Body::Length(n))
        }
        (None, None) => Err(TsgError::http("canal IN sans corps")),
    }
}

/// Whether the target is the gateway path (a query is ignored).
fn gateway_path(target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    path.eq_ignore_ascii_case(PATH)
}

/// Classifies a request head into a transport, under `policy`.
///
/// # Errors
///
/// - `TSG-E001`: unknown method or path, WebSocket upgrade refused by
///   [`ostena_ws::handshake`], body where none is expected, IN channel
///   without a framed body, HTTP transport without `RDG-Connection-Id`;
/// - `TSG-E002`: RPC over HTTP, WebSocket disabled, an HTTP authentication
///   other than Basic, Basic disabled.
pub fn classify(head: &Head<'_>, policy: HttpPolicy) -> Result<Request, TsgError> {
    if head.method.starts_with("RPC_") {
        return Err(TsgError::Refused(
            "transport RPC sur HTTP non pris en charge".into(),
        ));
    }
    if !gateway_path(head.target) {
        return Err(TsgError::http("chemin autre que celui de la passerelle"));
    }
    let upgrade = head
        .values("upgrade")
        .any(|v| v.trim_ascii().eq_ignore_ascii_case(b"websocket"));
    let transport = match head.method {
        "GET" | OUT_DATA if upgrade => {
            if !policy.websocket {
                return Err(TsgError::Refused(
                    "transport WebSocket désactivé (websocket = false)".into(),
                ));
            }
            no_body(head)?;
            let up = ostena_ws::handshake::check("GET", true, head.headers.iter().copied())
                .map_err(|e| TsgError::http(format!("montée WebSocket : {e}")))?;
            Transport::WebSocket(up.key.to_owned())
        }
        OUT_DATA => {
            no_body(head)?;
            Transport::Out
        }
        IN_DATA => Transport::In(body(head)?),
        _ => return Err(TsgError::http("méthode inconnue")),
    };
    let connection_id = match head.single("rdg-connection-id")? {
        Some(v) => Some(guid(v).ok_or_else(|| TsgError::http("RDG-Connection-Id invalide"))?),
        None => None,
    };
    if connection_id.is_none() && !matches!(transport, Transport::WebSocket(_)) {
        return Err(TsgError::http("RDG-Connection-Id absent"));
    }
    let auth = credentials(head, policy)?;
    Ok(Request {
        transport,
        connection_id,
        auth,
    })
}

/// The head of a response, from an RD Gateway the agent goes through
/// ([`crate::upstream`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead<'a> {
    /// The status code.
    pub status: u16,
    /// The header lines, names as received.
    pub headers: Vec<(&'a str, &'a [u8])>,
    /// Length of the head, final CRLF included.
    pub len: usize,
}

impl ResponseHead<'_> {
    /// Whether one of the headers `name` is exactly `value`, without regard
    /// to case.
    pub fn is(&self, name: &str, value: &[u8]) -> bool {
        self.headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case(name) && v.eq_ignore_ascii_case(value))
    }

    /// Whether the header `name` is there.
    pub fn has(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name))
    }
}

/// Parses the response head at the start of `input`; `None` while its end
/// is not there.
///
/// # Errors
///
/// As [`parse_head`].
pub fn parse_response(input: &[u8]) -> Result<Option<ResponseHead<'_>>, TsgError> {
    let Some((line, lines, len)) = cut_head(input)? else {
        return Ok(None);
    };
    // `HTTP/1.1 101 text`; the text, and its space, may be missing.
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .filter(|rest| rest.get(3).is_none_or(|b| *b == b' '))
        .and_then(|rest| rest.get(..3))
        .filter(|code| code.iter().all(u8::is_ascii_digit))
        .and_then(|code| std::str::from_utf8(code).ok()?.parse().ok())
        .ok_or_else(|| TsgError::http("ligne de réponse invalide"))?;
    Ok(Some(ResponseHead {
        status,
        headers: header_lines(lines)?,
        len,
    }))
}

/// The answer to a WebSocket upgrade; `accept` is
/// `ostena_crypto::websocket::accept_key` of the key.
pub fn switching_protocols(accept: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

/// The answer to `RDG_OUT_DATA`: the body is the stream of packets from
/// the gateway, without length, until the connection ends.
pub const OUT_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
    Cache-Control: no-cache\r\nPragma: no-cache\r\n\r\n";

/// The answer that refuses a request, before the connection is closed.
pub fn refusal(error: &TsgError) -> Vec<u8> {
    let status = match error {
        TsgError::Http(_) => "400 Bad Request",
        TsgError::Timeout(_) => "408 Request Timeout",
        _ => "403 Forbidden",
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\nX-Ostena-Code: {}\r\n\r\n",
        error.code()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests;
