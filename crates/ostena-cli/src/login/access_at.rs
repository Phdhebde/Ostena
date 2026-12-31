//! `ostena audit access-at`: who had access to a resource, or what a
//! person had access to, at a past instant (ADR-0040).
//!
//! The question (`POST /v1/audit/access-at`) is signed by the key of the
//! session of `ostena login`, and the core answers a user of the audit role
//! only, after recording the reading (`access_history.read`).
//!
//! `--json` prints the document as received: its SHA-256 is the one of the
//! record. Without it, one line per access, tab separated, then the rules
//! they name.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use hyper::StatusCode;
use hyper::body::Bytes;
use ostena_common::api::history::{
    ACCESS_AT_FORMAT, ACCESS_AT_PATH, AccessAt, AccessAtRequest, AccessQuestion, MAX_ACCESS_AT,
    RuleAt, StateAt, access_at_message,
};
use ostena_common::api::login;
use ostena_common::logging::utc_text;

use super::hosts::SessionSigner;
use super::user_export::since_of;
use super::{LoginError, directory, fail, post, refusal, runtime, say, unix_now};

/// Exit code of an instant the core has no history of.
const UNKNOWN: u8 = 2;

/// Unix seconds of `YYYY-MM-DDTHH:MM[:SS]` followed by `Z` or `±HH:MM` (a
/// space may replace the `T`), or of Unix seconds given as such. The offset
/// is required: an instant is never read in a zone nobody named.
pub(crate) fn instant_of(text: &str) -> Result<u64, LoginError> {
    let bad = || {
        LoginError::Usage(format!(
            "--at : instant AAAA-MM-JJTHH:MM[:SS] suivi de Z ou d'un décalage (+01:00) attendu : \
             « {text} »"
        ))
    };
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().map_err(|_| bad());
    }
    let (date, rest) = text.split_once(['T', ' ']).ok_or_else(bad)?;
    // Unix seconds are not a date here.
    if !date.contains('-') {
        return Err(bad());
    }
    let day = since_of(date).map_err(|_| bad())?;
    let (time, offset) = if let Some(time) = rest.strip_suffix('Z') {
        (time, 0)
    } else {
        let at = rest.rfind(['+', '-']).ok_or_else(bad)?;
        let (time, offset) = rest.split_at(at);
        let (h, m) = offset[1..].split_once(':').ok_or_else(bad)?;
        let seconds = two(h, 15).ok_or_else(bad)? * 3600 + two(m, 60).ok_or_else(bad)? * 60;
        (
            time,
            if offset.starts_with('-') {
                -seconds
            } else {
                seconds
            },
        )
    };
    let mut parts = time.split(':');
    let h = parts.next().and_then(|h| two(h, 24)).ok_or_else(bad)?;
    let m = parts.next().and_then(|m| two(m, 60)).ok_or_else(bad)?;
    let s = match parts.next() {
        Some(s) => two(s, 60).ok_or_else(bad)?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(bad());
    }
    day.checked_add_signed(h * 3600 + m * 60 + s - offset)
        .ok_or_else(bad)
}

/// Two digits, below `limit`.
fn two(text: &str, limit: i64) -> Option<i64> {
    (text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
        .filter(|v| *v < limit)
}

/// Asks the core `question`, with the session of `dir`: the document, as
/// received and read.
///
/// # Errors
///
/// [`LoginError`].
pub(crate) async fn access_at_in(
    dir: &Path,
    question: AccessQuestion,
) -> Result<(Vec<u8>, AccessAt), LoginError> {
    question
        .check()
        .map_err(|e| LoginError::Usage(e.to_string()))?;
    let signer = SessionSigner::load(dir)?;
    let now = unix_now();
    let request = AccessAtRequest {
        protocol: login::PROTOCOL,
        login_session: signer.session.clone(),
        certificate: signer.certificate.clone(),
        issued_at: now,
        signature: signer.sign(&access_at_message(&signer.session, now, &question))?,
        question,
    };
    let body = serde_json::to_vec(&request).map_err(|e| LoginError::Usage(e.to_string()))?;
    let (status, answer) = post(
        &signer.settings.cores,
        &signer.root,
        ACCESS_AT_PATH,
        Bytes::from(body),
        MAX_ACCESS_AT,
    )
    .await?;
    if status != StatusCode::OK {
        return Err(refusal(status, &answer));
    }
    // The answer of this question, in the expected format.
    let read = serde_json::from_slice::<AccessAt>(&answer)
        .ok()
        .filter(|a| a.format == ACCESS_AT_FORMAT && a.question == request.question)
        .ok_or_else(|| LoginError::Response("réponse d'un format inconnu".into()))?;
    Ok((answer, read))
}

const fn state(state: StateAt) -> &'static str {
    match state {
        StateAt::Absent => "n'existait pas encore",
        StateAt::Active => "actif",
        StateAt::Disabled => "désactivé",
    }
}

fn list(names: &[String]) -> String {
    if names.is_empty() {
        "-".into()
    } else {
        names.join(",")
    }
}

fn date(secs: i64) -> String {
    u64::try_from(secs).map_or_else(|_| "-".into(), utc_text)
}

/// The answer, as text.
pub(crate) fn text(answer: &AccessAt) -> String {
    let mut out = format!("instant\t{}\n", utc_text(answer.question.at));
    if !answer.known {
        let _ = writeln!(
            out,
            "historique inconnu avant le {} : le core ne sait pas répondre pour cet instant, \
             ce qui ne veut pas dire que personne n'avait accès",
            utc_text(answer.known_since)
        );
        return out;
    }
    if let Some(erased) = answer.erased_since {
        let _ = writeln!(
            out,
            "attention\tdes comptes ont été effacés depuis (dernier effacement : {}) : des \
             personnes peuvent manquer",
            utc_text(erased)
        );
    }
    if let Some(p) = &answer.user {
        let _ = writeln!(
            out,
            "personne\t{}\t{}\tgroupes {}\trôles {}",
            p.name,
            state(p.state),
            list(&p.groups),
            list(&p.roles)
        );
    }
    if let Some(r) = &answer.resource {
        let _ = writeln!(
            out,
            "ressource\t{}\t{}\tfuseau {}",
            r.name,
            state(r.state),
            r.time_zone.as_deref().unwrap_or("-")
        );
    }
    for e in &answer.entries {
        let _ = write!(
            out,
            "{}\t{}@{}\t{}\t",
            e.user, e.account, e.resource, e.protocol
        );
        if e.allowed {
            let _ = write!(out, "autorisé\tfonctions {}", list(&e.functions));
            if let Some(secs) = e.max_session_secs {
                let _ = write!(out, "\tsession {secs} s");
            }
            if let Some(mib) = e.max_file_mib {
                let _ = write!(out, "\tfichiers {mib} Mio");
            }
            if let Some(until) = e.window_until {
                let _ = write!(out, "\tfenêtre jusqu'au {}", utc_text(until));
            }
        } else {
            let _ = write!(out, "refusé {}", e.code.as_deref().unwrap_or("-"));
        }
        if let Some(rule) = &e.rule {
            let _ = write!(out, "\trègle {rule}");
        }
        if let Some(rule) = &e.restricted_by {
            let _ = write!(out, "\tréduit par {rule}");
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "total\t{} accès{}",
        answer.total,
        if answer.truncated {
            format!(
                ", les {} premiers seulement : préciser la question",
                answer.entries.len()
            )
        } else {
            String::new()
        }
    );
    for (id, r) in &answer.rules {
        rule(&mut out, id, r);
    }
    out
}

fn rule(out: &mut String, id: &str, r: &RuleAt) {
    let _ = write!(
        out,
        "règle\t{id}\t{} {}\t{} -> {}\tdu {} au {}",
        if r.kind == "right" { "droit" } else { "règle" },
        r.effect,
        r.subject,
        r.target,
        date(r.valid_from),
        r.valid_until.map_or_else(|| "(sans fin)".into(), date),
    );
    if let Some(schedule) = &r.schedule {
        let _ = write!(out, "\tfenêtre {schedule}");
    }
    if let Some(network) = &r.network {
        let _ = write!(out, "\tdepuis le réseau {network}");
    }
    if let Some(at) = r.revoked_at {
        let _ = write!(out, "\trévoquée le {}", date(at));
    }
    if let Some(q) = &r.request {
        let _ = write!(
            out,
            "\tdemande {} approuvée par {}",
            q.id,
            list(&q.approvers)
        );
    }
    if let Some(id) = &r.emergency {
        let _ = write!(out, "\taccès d'urgence {id}, sans approbateur");
    }
    out.push('\n');
}

/// `ostena audit access-at --at INSTANT …`.
pub(crate) fn access_at(
    dir: Option<&Path>,
    at: &str,
    (user, resource, account): (Option<&str>, Option<&str>, Option<&str>),
    refused: bool,
    json: bool,
) -> ExitCode {
    let lower = |name: Option<&str>| name.map(|n| n.trim().to_ascii_lowercase());
    let run = || -> Result<(Vec<u8>, AccessAt), LoginError> {
        let question = AccessQuestion {
            at: instant_of(at)?,
            user: lower(user),
            resource: lower(resource),
            account: account.map(str::to_owned),
            refused,
        };
        let dir = directory(dir)?;
        runtime()
            .map_err(|e| LoginError::Usage(e.to_string()))?
            .block_on(access_at_in(&dir, question))
    };
    match run() {
        Ok((document, answer)) => {
            if json {
                say(&String::from_utf8_lossy(&document));
            } else {
                say(text(&answer).trim_end());
            }
            if answer.known {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(UNKNOWN)
            }
        }
        Err(e) => fail(&e),
    }
}
