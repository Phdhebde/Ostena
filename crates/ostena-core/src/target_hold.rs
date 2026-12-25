//! Accounts kept from anyone else while a target may still hold a Windows
//! session (ADR-0026, section 8).
//!
//! Where the agent cannot log a session off, the target does it by its own
//! policy, a minute after the disconnection. Whoever connects before with the
//! same account would take the session over: the core refuses anyone else
//! until then. The same person only finds their own windows again.

use sqlx::{Postgres, Transaction};

use crate::error::CoreError;
use crate::store::i64_of;

/// After a session that ended cleanly: the target saw the disconnection.
pub(crate) const HOLD_SECS: u64 = 120;
/// After a session that failed: the target may first have to notice, by its
/// keep-alives, that nobody is there any more.
pub(crate) const HOLD_AFTER_ERROR_SECS: u64 = 300;

/// The name of `account` alone, folded, without the domain or realm it may
/// be written with: `CORP\adm` and `adm@corp.example` are one account here.
/// Two accounts that only differ by their domain wait for each other.
fn bare(account: &str) -> String {
    let name = account.rsplit_once('\\').map_or(account, |(_, name)| name);
    name.split_once('@')
        .map_or(name, |(name, _)| name)
        .to_lowercase()
}

/// How long to hold after a session the agent reported ended for `reason`,
/// which starts with a code of the product when it failed.
fn hold_secs(reason: &str) -> u64 {
    let mut bytes = reason.bytes();
    let coded = bytes
        .by_ref()
        .take(3)
        .filter(u8::is_ascii_uppercase)
        .count()
        == 3
        && bytes.next() == Some(b'-')
        && bytes.next() == Some(b'E');
    if coded || reason.contains("error") {
        HOLD_AFTER_ERROR_SECS
    } else {
        HOLD_SECS
    }
}

/// The seconds during which `account` of the machine `host` (or known by the
/// DNS name `target_name`) may still hold the Windows session of someone
/// other than `user`; `None` when it is free. Until the end of `tx`, no other
/// opening decides on this account.
///
/// A session without report counts as open until its maximum length: only
/// its agent could tell that it ended.
pub(crate) async fn held_secs(
    tx: &mut Transaction<'_, Postgres>,
    (host, target_name): (&str, Option<&str>),
    account: &str,
    user: &str,
    now: u64,
) -> Result<Option<u64>, CoreError> {
    let account = bare(account);
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('ostena.target_hold:' || $1, 0))",
        account,
    )
    .execute(&mut **tx)
    .await?;
    let rows = sqlx::query!(
        r#"SELECT g.account,
                  CASE WHEN s.closed_at IS NULL
                       THEN COALESCE(s.deadline_at, s.opened_at + g.max_session_secs) + $4
                       ELSE s.target_free_at END AS "until!"
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           JOIN resource r ON r.id = g.resource_id
           WHERE (s.closed_at IS NULL OR s.target_free_at > $5)
             AND g.protocol = 'rdp' AND l.user_id <> $3::text::uuid
             AND (lower(r.host) = lower($1) OR lower(r.rdp_target_name) = lower($2)
                  OR lower(r.host) = lower($2) OR lower(r.rdp_target_name) = lower($1))"#,
        host,
        target_name,
        user,
        i64_of(HOLD_AFTER_ERROR_SECS),
        i64_of(now),
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| bare(&r.account) == account)
        .filter_map(|r| u64::try_from(r.until).ok()?.checked_sub(now))
        .filter(|left| *left > 0)
        .max())
}

/// Until when the target of the session that ends now for `reason` keeps its
/// Windows session.
pub(crate) fn free_at(reason: &str, now: u64) -> i64 {
    i64_of(now.saturating_add(hold_secs(reason)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_known_however_its_domain_is_written() {
        for account in ["Adm", "CORP\\adm", "adm@corp.example", ".\\ADM"] {
            assert_eq!(bare(account), "adm", "{account}");
        }
    }

    #[test]
    fn a_failed_session_is_held_longer() {
        for reason in [
            "fermée par la cible",
            "coupée (cut)",
            "coupée (expired)",
            "",
        ] {
            assert_eq!(hold_secs(reason), HOLD_SECS, "{reason}");
        }
        for reason in [
            "RDP-E004 : connexion perdue",
            "GTW-E006 : canal rompu",
            "coupée (error)",
        ] {
            assert_eq!(hold_secs(reason), HOLD_AFTER_ERROR_SECS, "{reason}");
        }
    }
}
