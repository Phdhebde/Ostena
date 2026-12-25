//! What the agent, the isolated browser service and its sandboxes say to
//! each other: one JSON message with its length, each way, then the Chrome
//! `DevTools` Protocol as it is, messages ended by a zero byte.

use std::io;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::url::{AppOrigin, UrlRef, classify};

/// Largest message, the authorities of the customer included.
pub const MAX_MESSAGE: usize = 512 * 1024;
/// Version of these messages; both ends are the same binary.
pub const VERSION: u8 = 1;
/// Name of the socket of the service, in `webiso.socket_dir`.
pub const SOCKET: &str = "browser.sock";
/// Method of the last message, written by the service itself.
pub const ENDED: &str = "Ostena.ended";

/// Bounds of the window, in pixels.
const SIDE: std::ops::RangeInclusive<u16> = 200..=4096;
/// Origins, keys or authorities of one session.
const MAX_ITEMS: usize = 64;

/// The agent asks for a browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    /// [`VERSION`].
    pub version: u8,
    /// Allowed `https` origins. The perimeter proxy enforces them; the
    /// policy of the browser says them too.
    pub origins: Vec<String>,
    /// Pinned keys: SHA-256 of the public key, in base64.
    pub pins: Vec<String>,
    /// Authorities of the customer: DER, in base64.
    pub authorities: Vec<String>,
    /// TLS 1.2 admitted, for an application declared so.
    pub tls12: bool,
    /// Unix socket of the perimeter proxy, owned by the agent.
    pub egress: PathBuf,
    /// Where the application asks Ostena who is there (ADR-0047): the agent
    /// answers, nothing goes there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Size of the window.
    pub width: u16,
    /// Size of the window.
    pub height: u16,
}

impl Open {
    /// The allowed origins, if the whole request is well formed: nothing in
    /// it can then be read as another option of the browser.
    ///
    /// # Errors
    ///
    /// What is wrong, in French.
    pub fn check(&self) -> Result<Vec<AppOrigin>, String> {
        if self.version != VERSION {
            return Err(format!("version {} du dialogue", self.version));
        }
        if self.origins.is_empty()
            || [&self.origins, &self.pins, &self.authorities]
                .iter()
                .any(|list| list.len() > MAX_ITEMS)
        {
            return Err("nombre d'origines, de clés ou d'autorités".into());
        }
        let origins = self
            .origins
            .iter()
            .map(|text| AppOrigin::parse(text).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let bytes = |text: &String| STANDARD.decode(text).map_or(0, |bytes| bytes.len());
        if self.pins.iter().any(|pin| bytes(pin) != 32) {
            return Err("empreinte de clé".into());
        }
        if self.authorities.iter().any(|der| bytes(der) == 0) {
            return Err("certificat d'autorité".into());
        }
        if !self.egress.is_absolute() {
            return Err("socket du proxy de périmètre".into());
        }
        let address = |url: &String| {
            url.len() <= 1024
                && url
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"?#*\"".contains(&b))
                && matches!(classify(url), Ok(UrlRef::Https { .. }))
        };
        if !self.identity.as_ref().is_none_or(address) {
            return Err("adresse du fournisseur d'identité".into());
        }
        if !SIDE.contains(&self.width) || !SIDE.contains(&self.height) {
            return Err("taille de la fenêtre".into());
        }
        Ok(origins)
    }
}

/// The service answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// The browser starts: its protocol follows.
    Started {
        /// Version of the browser.
        browser: String,
        /// Older than `webiso.max_browser_age_days`.
        outdated: bool,
    },
    /// No browser.
    Refused {
        /// Why, in French.
        reason: String,
    },
}

/// What a sandbox runs, from the service to `ostena webiso jail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sandbox {
    /// The browser.
    pub program: PathBuf,
    /// Its arguments.
    pub arguments: Vec<String>,
    /// Its policy, and the files where it reads it.
    pub policy: String,
    /// Those files.
    pub policy_paths: Vec<PathBuf>,
    /// Unix socket of the perimeter proxy.
    pub egress: PathBuf,
    /// Size of the private directory.
    pub home_mib: u32,
    /// `webiso.allow_jit`.
    pub allow_jit: bool,
}

/// Why a browser is no longer there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// The agent closed the session.
    Closed,
    /// The browser stopped, or never started.
    Stopped,
    /// It reached its bound of memory.
    Memory,
}

/// Parameters of the message [`ENDED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// Why.
    pub cause: Cause,
    /// Most memory used, in MiB; absent without cgroup.
    pub peak_mib: Option<u64>,
}

/// Bytes of `message`, its length first.
///
/// # Errors
///
/// A message above [`MAX_MESSAGE`].
pub fn encode(message: &impl Serialize) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::other("message trop long"))?;
    let mut out = length.to_be_bytes().to_vec();
    out.extend(body);
    Ok(out)
}

/// Writes one message.
///
/// # Errors
///
/// As [`encode`], or a connection that fails.
pub async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    stream.write_all(&encode(message)?).await?;
    stream.flush().await
}

/// Length of a message, from its first four bytes.
///
/// # Errors
///
/// Above [`MAX_MESSAGE`].
pub fn length(head: [u8; 4]) -> io::Result<usize> {
    usize::try_from(u32::from_be_bytes(head))
        .ok()
        .filter(|length| *length <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "message trop long"))
}

/// Reads one message.
///
/// # Errors
///
/// A length above [`MAX_MESSAGE`], another content than expected, or a
/// connection that fails.
pub async fn receive<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let mut body = vec![0; length(head)?];
    stream.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> Open {
        Open {
            version: VERSION,
            origins: vec!["https://app.lan.example:8443".into()],
            pins: vec![STANDARD.encode([7; 32])],
            authorities: vec![STANDARD.encode(b"der")],
            tls12: false,
            // Absolute on every system.
            egress: std::env::temp_dir().join("1.sock"),
            identity: Some("https://bastion.example/sso".into()),
            width: 1280,
            height: 800,
        }
    }

    #[test]
    fn a_request_is_checked_whole() {
        assert_eq!(open().check().unwrap().len(), 1);
        let wrong: [fn(&mut Open); 13] = [
            |o| o.version = 2,
            |o| o.origins.clear(),
            |o| o.origins = vec!["https://a.lan.example".into(); 65],
            |o| o.origins = vec!["http://app.lan.example".into()],
            |o| o.origins = vec!["https://app.lan.example/x --no-sandbox".into()],
            |o| o.pins = vec!["AAAA".into()],
            |o| o.pins = vec!["--no-sandbox".into()],
            |o| o.authorities = vec!["\"".into()],
            |o| o.egress = "relative.sock".into(),
            |o| o.identity = Some("https://*".into()),
            |o| o.identity = Some("/sso".into()),
            |o| o.width = 0,
            |o| o.height = 5000,
        ];
        for change in wrong {
            let mut open = open();
            change(&mut open);
            assert!(open.check().is_err(), "{open:?}");
        }
    }

    #[tokio::test]
    async fn a_message_is_bounded() {
        let mut bytes = Vec::new();
        send(&mut bytes, &open()).await.unwrap();
        let read: Open = receive(&mut bytes.as_slice()).await.unwrap();
        assert_eq!(read, open());
        assert!(
            receive::<Open>(&mut &bytes[..bytes.len() - 1])
                .await
                .is_err()
        );
        assert!(receive::<Answer>(&mut bytes.as_slice()).await.is_err());
        assert!(encode(&"a".repeat(MAX_MESSAGE)).is_err());
        assert!(length(u32::MAX.to_be_bytes()).is_err());
    }
}
