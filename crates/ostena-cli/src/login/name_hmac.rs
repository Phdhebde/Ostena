//! `ostena audit hmac`: the keyed hash of a login name, as `login.refused`
//! writes it for a name that matches no account (ADR-0016, amendment of
//! 2026-12-07).
//!
//! The key stays in the core: the request (`POST /v1/audit/name-hmac`) is
//! signed by the key of the session of `ostena login`, and the core answers
//! a user of the audit role only, after recording the request
//! (`audit.name_hmac_computed`). The name is put in lower case, as `ostena
//! login` sends it; without argument it is read from the terminal without
//! echo (or from standard input), so that it stays out of the shell
//! history.

use std::path::Path;
use std::process::ExitCode;

use hyper::StatusCode;
use hyper::body::Bytes;
use ostena_common::api::login::{self, NAME_HMAC_PATH, NameHmacRequest, NameHmacResponse};

use super::hosts::SessionSigner;
use super::{LoginError, directory, fail, post, refusal, runtime, say, unix_now};

/// Asks the core for the keyed hash of `name`, with the session of `dir`.
///
/// # Errors
///
/// [`LoginError`].
pub(crate) async fn name_hmac_in(dir: &Path, name: &str) -> Result<NameHmacResponse, LoginError> {
    let name = name.trim().to_ascii_lowercase();
    if !login::is_username(&name) {
        return Err(LoginError::Usage(
            "identifiant invalide : un refus ne consigne que des identifiants valides".into(),
        ));
    }
    let signer = SessionSigner::load(dir)?;
    let now = unix_now();
    let request = NameHmacRequest {
        protocol: login::PROTOCOL,
        login_session: signer.session.clone(),
        certificate: signer.certificate.clone(),
        issued_at: now,
        signature: signer.sign(&login::name_hmac_message(&signer.session, now, &name))?,
        name,
    };
    let body = serde_json::to_vec(&request).map_err(|e| LoginError::Usage(e.to_string()))?;
    let (status, answer) = post(
        &signer.settings.cores,
        &signer.root,
        NAME_HMAC_PATH,
        Bytes::from(body),
        login::MAX_BODY,
    )
    .await?;
    if status != StatusCode::OK {
        return Err(refusal(status, &answer));
    }
    NameHmacResponse::parse(&answer).map_err(|e| LoginError::Response(e.to_string()))
}

/// `ostena audit hmac [NAME] [--stdin]`.
pub(crate) fn name_hmac(dir: Option<&Path>, name: Option<&str>, stdin: bool) -> ExitCode {
    let run = || -> Result<NameHmacResponse, LoginError> {
        let input = |e: &std::io::Error| LoginError::Usage(format!("saisie : {e}"));
        let typed = if let Some(name) = name {
            name.to_owned()
        } else {
            let secret = if stdin {
                ostena_platform::tty::read_stdin_line().map_err(|e| input(&e))?
            } else {
                ostena_platform::tty::read_hidden("Identifiant : ").map_err(|e| input(&e))?
            };
            // SECRET-EXPOSURE: the name to hash is sent to the core, never
            // printed nor logged.
            #[expect(clippy::disallowed_methods)]
            let typed = secret.expose_secret().to_owned();
            typed
        };
        let dir = directory(dir)?;
        runtime()
            .map_err(|e| LoginError::Usage(e.to_string()))?
            .block_on(name_hmac_in(&dir, &typed))
    };
    match run() {
        Ok(r) => {
            say(&format!(
                "name_hmac {}\nkid {}\nlength {}",
                r.name_hmac, r.kid, r.length
            ));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}
