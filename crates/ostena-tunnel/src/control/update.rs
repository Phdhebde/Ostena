//! The update of an agent through the tunnel (ADR-0063). The core offers a
//! signed release; the agent verifies it, fetches the packages of its own
//! system piece by piece, and hands them over to the installer of the
//! machine. The serial of the release names the update everywhere: neither a
//! new connection nor another core loses it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{AgentMessage, CoreMessage, invalid, text};
use crate::error::TunnelError;

/// Bytes of a package in one [`super::CoreMessage::UpdateChunk`].
pub const UPDATE_CHUNK: usize = 32 * 1024;
/// Longest detail of an update, in bytes.
pub const MAX_UPDATE_DETAIL: usize = 1000;
/// Longest version, in bytes.
const MAX_VERSION: usize = 64;
/// Longest name of a package, in bytes.
const MAX_NAME: usize = 255;
/// Longest manifest and description of an update, in bytes: four entries.
const MAX_SIGNED_TEXT: usize = 2048;
/// Longest signature line, in bytes.
const MAX_SIGNATURE: usize = 8 * 1024;

/// What the installer of the machine did last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOutcome {
    /// The serial that was offered to it, if it could read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// `AGU-E…`; absent: installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// What went wrong, for the administrator.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// When, in Unix seconds.
    pub finished_at: u64,
}

/// Where an agent stands about its updates: told at every connection, then
/// when it changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateStatus {
    /// The installed version, if it comes from a package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// The name of its system in a release; absent: none is packaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Why it cannot be updated this way, `AGU-E…`; absent: it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The same, in words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// The last run of the installer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<UpdateOutcome>,
}

/// The progress of an update, until the agent restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStep {
    /// The signature is good: the packages are being fetched.
    Downloading,
    /// The installer has them.
    Installing,
    /// The agent refuses it; `code` says why.
    Refused,
}

/// `text`, on one line and cut to what a message carries.
#[must_use]
pub fn update_detail(text: &str) -> String {
    let clean: String = (text.chars())
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    clean[..clean.floor_char_boundary(MAX_UPDATE_DETAIL)].to_owned()
}

/// `AGU-E` and three digits.
fn code(value: Option<&String>) -> Result<(), TunnelError> {
    match value {
        Some(code)
            if code.len() != 8
                || !code.starts_with("AGU-E")
                || !code[5..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            Err(invalid("code de mise à jour inconnu"))
        }
        _ => Ok(()),
    }
}

/// A serial: positive, and one the database can hold.
fn serial(value: u64) -> Result<(), TunnelError> {
    if value == 0 || i64::try_from(value).is_err() {
        return Err(invalid("série hors limites"));
    }
    Ok(())
}

fn check_status(status: &UpdateStatus) -> Result<(), TunnelError> {
    if let Some(version) = &status.version {
        text("version", version, MAX_VERSION)?;
    }
    if let Some(value) = status.serial {
        serial(value)?;
    }
    if let Some(platform) = &status.platform {
        text("platform", platform, MAX_VERSION)?;
    }
    code(status.code.as_ref())?;
    text("detail", &status.detail, MAX_UPDATE_DETAIL)?;
    if let Some(last) = &status.last {
        if let Some(value) = last.serial {
            serial(value)?;
        }
        code(last.code.as_ref())?;
        text("detail", &last.detail, MAX_UPDATE_DETAIL)?;
        if i64::try_from(last.finished_at).is_err() {
            return Err(invalid("finished_at hors limites"));
        }
    }
    Ok(())
}

/// The name of a package and where a piece of it starts.
fn piece(name: &str, offset: u64) -> Result<(), TunnelError> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._+~-".contains(&b);
    if name.is_empty() || name.len() > MAX_NAME || !name.bytes().all(plain) {
        return Err(invalid("nom de paquet inattendu"));
    }
    if !offset.is_multiple_of(UPDATE_CHUNK as u64) {
        return Err(invalid("position de morceau inattendue"));
    }
    Ok(())
}

/// The bytes of a piece; empty when the core refuses it.
///
/// # Errors
///
/// [`TunnelError::Protocol`]: not base64url, or too long.
pub fn chunk_data(data: &str) -> Result<Vec<u8>, TunnelError> {
    let refused = || invalid("morceau : base64url d'au plus 32 Kio attendu");
    // Before decoding anything.
    if data.len() > UPDATE_CHUNK.div_ceil(3) * 4 {
        return Err(refused());
    }
    let bytes = URL_SAFE_NO_PAD.decode(data).map_err(|_| refused())?;
    if bytes.len() > UPDATE_CHUNK {
        return Err(refused());
    }
    Ok(bytes)
}

/// The encoding that [`chunk_data`] reads.
#[must_use]
pub fn encode_chunk(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The signed texts of an offer. What they say is verified by who trusts the
/// key: only their form is checked here.
fn offer(manifest: &str, signature: &str, description: &str) -> Result<(), TunnelError> {
    let lines = |t: &str, max: usize| {
        !t.is_empty() && t.len() <= max && t.bytes().all(|b| b == b'\n' || (32..127).contains(&b))
    };
    if lines(manifest, MAX_SIGNED_TEXT)
        && lines(description, MAX_SIGNED_TEXT)
        && lines(signature, MAX_SIGNATURE)
    {
        Ok(())
    } else {
        Err(invalid("offre de mise à jour mal formée"))
    }
}

/// The update messages of an agent; any other is not checked here.
pub(super) fn check_agent(message: &AgentMessage) -> Result<(), TunnelError> {
    match message {
        AgentMessage::UpdateStatus { status } => check_status(status),
        AgentMessage::UpdateFetch {
            serial: of,
            name,
            offset,
        } => {
            serial(*of)?;
            piece(name, *offset)
        }
        AgentMessage::UpdateProgress {
            serial: of,
            code: refusal,
            detail,
            ..
        } => {
            serial(*of)?;
            code(refusal.as_ref())?;
            text("detail", detail, MAX_UPDATE_DETAIL)
        }
        _ => Ok(()),
    }
}

/// The same for the core.
pub(super) fn check_core(message: &CoreMessage) -> Result<(), TunnelError> {
    match message {
        CoreMessage::UpdateOffer {
            serial: of,
            manifest,
            signature,
            description,
        } => {
            serial(*of)?;
            offer(manifest, signature, description)
        }
        CoreMessage::UpdateChunk {
            serial: of,
            name,
            offset,
            data,
        } => {
            serial(*of)?;
            piece(name, *offset)?;
            chunk_data(data).map(drop)
        }
        _ => Ok(()),
    }
}
