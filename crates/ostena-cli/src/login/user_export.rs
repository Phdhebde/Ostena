//! `ostena audit user-export`: the data the core holds on a person (right
//! of access, GDPR art. 15; plan M3, R6).
//!
//! The request (`POST /v1/audit/user-export`) is signed by the key of the
//! session of `ostena login`, and the core answers a user of the audit role
//! only, after recording the export (`user.data_exported`, with the SHA-256
//! of the document). The document is written to a new file (mode 0600,
//! never overwritten); the command prints its SHA-256, to compare with the
//! record in the chain.

use std::path::Path;
use std::process::ExitCode;

use hyper::StatusCode;
use hyper::body::Bytes;
use ostena_common::api::login::{self, MAX_USER_EXPORT, USER_EXPORT_PATH, UserExportRequest};
use ostena_platform::private_file::{self, Reader};

use super::hosts::SessionSigner;
use super::{LoginError, directory, fail, post, refusal, runtime, say, unix_now};

/// What was exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Exported {
    /// Size of the document, bytes.
    pub(crate) size: usize,
    /// SHA-256 of the document, hexadecimal.
    pub(crate) sha256: String,
}

/// Unix seconds of a date `YYYY-MM-DD` (UTC midnight), or of Unix seconds
/// given as such.
pub(crate) fn since_of(text: &str) -> Result<u64, LoginError> {
    let bad = || LoginError::Usage(format!("--since : date AAAA-MM-JJ attendue : « {text} »"));
    if text.bytes().all(|b| b.is_ascii_digit()) && !text.is_empty() {
        return text.parse().map_err(|_| bad());
    }
    let mut parts = text.splitn(3, '-');
    let (Some(y), Some(m), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    if y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return Err(bad());
    }
    let (y, m, d): (i64, i64, i64) = (
        y.parse().map_err(|_| bad())?,
        m.parse().map_err(|_| bad())?,
        d.parse().map_err(|_| bad())?,
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month = usize::try_from(m - 1).map_err(|_| bad())?;
    if y < 1970 || !(1..=12).contains(&m) || d < 1 || d > days_in[month] {
        return Err(bad());
    }
    // Days from the civil date (proleptic Gregorian calendar).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400).map_err(|_| bad())
}

/// Asks the core for the document of `name`, with the session of `dir`.
///
/// # Errors
///
/// [`LoginError`].
pub(crate) async fn user_export_in(
    dir: &Path,
    name: &str,
    since: Option<u64>,
) -> Result<Vec<u8>, LoginError> {
    let name = name.trim().to_ascii_lowercase();
    if !login::is_username(&name) {
        return Err(LoginError::Usage(format!(
            "identifiant invalide : « {name} »"
        )));
    }
    let signer = SessionSigner::load(dir)?;
    let now = unix_now();
    let request = UserExportRequest {
        protocol: login::PROTOCOL,
        login_session: signer.session.clone(),
        certificate: signer.certificate.clone(),
        issued_at: now,
        signature: signer.sign(&login::user_export_message(
            &signer.session,
            now,
            since,
            &name,
        ))?,
        name,
        since,
    };
    let body = serde_json::to_vec(&request).map_err(|e| LoginError::Usage(e.to_string()))?;
    let (status, answer) = post(
        &signer.settings.cores,
        &signer.root,
        USER_EXPORT_PATH,
        Bytes::from(body),
        MAX_USER_EXPORT,
    )
    .await?;
    if status != StatusCode::OK {
        return Err(refusal(status, &answer));
    }
    // A JSON object of the expected format, or nothing is written.
    let format = serde_json::from_slice::<serde_json::Value>(&answer)
        .ok()
        .and_then(|v| v.get("format").and_then(|f| f.as_str().map(str::to_owned)));
    if format.as_deref() != Some("ostena-user-export/1") {
        return Err(LoginError::Response(
            "document d'export d'un format inconnu".into(),
        ));
    }
    Ok(answer)
}

/// Writes `document` to `out`, a new private file.
pub(crate) fn write_document(out: &Path, document: &[u8]) -> Result<Exported, LoginError> {
    private_file::create(out, document, Reader::CurrentProcess)
        .map_err(|e| LoginError::Files(format!("{} : {e}", out.display())))?;
    let sha256 = ostena_crypto::sha256::digest(document).iter().fold(
        String::with_capacity(64),
        |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        },
    );
    Ok(Exported {
        size: document.len(),
        sha256,
    })
}

/// `ostena audit user-export NAME --out FILE [--since DATE]`.
pub(crate) fn user_export(
    dir: Option<&Path>,
    name: &str,
    out: &Path,
    since: Option<&str>,
) -> ExitCode {
    let run = || -> Result<Exported, LoginError> {
        if out.exists() {
            return Err(LoginError::Files(format!(
                "{} existe déjà : jamais écrasé",
                out.display()
            )));
        }
        let since = since.map(since_of).transpose()?;
        let dir = directory(dir)?;
        let document = runtime()
            .map_err(|e| LoginError::Usage(e.to_string()))?
            .block_on(user_export_in(&dir, name, since))?;
        write_document(out, &document)
    };
    match run() {
        Ok(e) => {
            say(&format!(
                "{}\t{} octets\tsha256 {}",
                out.display(),
                e.size,
                e.sha256
            ));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}
