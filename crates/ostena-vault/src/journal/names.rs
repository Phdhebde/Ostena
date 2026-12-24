//! The names behind the journal (ADR-0036), in the table `audit_name`: what
//! opens the references that the records hold in place of the accounts, the
//! administrators and the addresses ([`ostena_audit::names`]).
//!
//! [`super::insert`] gives its references to every event: who writes one
//! names what it is about and has nothing to know of this.

use std::collections::HashMap;

use ostena_audit::names::{Opening, Personal, write_opening};
use ostena_audit::{Digest, Event};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::export::{hex, unhex};
use super::{i64_of, refused};
use crate::error::VaultError;
use crate::id::Id;
use crate::vault::Vault;

/// Most names of a page: it fits an answer of the socket, whatever their
/// length.
const PAGE_ROWS: i64 = 200;

/// `event`, the record `seq`, with its references: those of the texts
/// already known, or new ones.
pub(super) async fn hide(
    conn: &mut PgConnection,
    event: Event,
    seq: u64,
) -> Result<Event, VaultError> {
    let mut references: HashMap<Personal, Digest> = HashMap::new();
    for personal in event.personal_texts() {
        let opening = Opening::draw(personal).map_err(refused)?;
        let reference = opening.reference().map_err(refused)?;
        let personal = opening.personal().clone();
        let stored = sqlx::query_scalar!(
            "INSERT INTO audit_name (reference, salt, subject, text, first_seq, last_seq)
             VALUES ($1, $2, $3::text::uuid, $4, $5, $5)
             ON CONFLICT (subject, text) DO UPDATE SET last_seq = EXCLUDED.last_seq
             RETURNING reference",
            &reference[..],
            &opening.salt()[..],
            personal.subject.map(|id| Id::from_bytes(id).to_string()),
            personal.text,
            i64_of(seq),
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(refused)?;
        let reference = <Digest>::try_from(&stored[..]).map_err(refused)?;
        references.insert(personal, reference);
    }
    event
        .with_references(|p| references.get(p).copied())
        .map_err(refused)
}

/// One line of the directory of names of an export.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameItem {
    /// Its reference, in hexadecimal: where the next page starts.
    pub at: String,
    /// The line, without its end.
    pub line: String,
}

/// Never the name.
impl std::fmt::Debug for NameItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameItem")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// How many names the records from `first` on use, or may use.
pub(super) async fn count(conn: &mut PgConnection, first: u64) -> Result<u64, VaultError> {
    let count = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM audit_name WHERE last_seq >= $1"#,
        i64_of(first)
    )
    .fetch_one(conn)
    .await?;
    Ok(super::u64_of(count))
}

impl Vault {
    /// The names that the records `first` to `last` use, or may use, after
    /// the reference `after`. Empty at the end.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`], [`VaultError::Invalid`] for a malformed
    /// `after`, [`VaultError::Altered`] for a name that its reference does
    /// not prove.
    pub async fn export_names(
        &self,
        first: u64,
        last: u64,
        after: Option<&str>,
    ) -> Result<Vec<NameItem>, VaultError> {
        let after = after
            .map_or_else(|| Some(Vec::new()), unhex)
            .ok_or_else(|| VaultError::Invalid("référence : hexadécimal attendu".into()))?;
        let rows = sqlx::query!(
            "SELECT reference, salt, subject::text, text FROM audit_name
              WHERE reference > $1 AND first_seq <= $3 AND last_seq >= $2
              ORDER BY reference LIMIT $4",
            &after,
            i64_of(first),
            i64_of(last),
            PAGE_ROWS
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                line(&r.reference, &r.salt, r.subject.as_deref(), r.text)
                    .map(|line| NameItem {
                        at: hex(&r.reference),
                        line,
                    })
                    .ok_or_else(|| VaultError::Altered("nom du journal (audit_name)".into()))
            })
            .collect()
    }
}

/// The line of a row that opens `reference`.
fn line(reference: &[u8], salt: &[u8], subject: Option<&str>, text: String) -> Option<String> {
    let subject = match subject {
        None => None,
        Some(id) => Some(Id::parse(id)?.to_bytes()),
    };
    let opening = Opening::new(salt.try_into().ok()?, Personal { subject, text }).ok()?;
    if opening.reference().ok()?[..] != *reference {
        return None;
    }
    let mut line = Vec::new();
    write_opening(&mut line, &opening).ok()?;
    line.pop();
    String::from_utf8(line).ok()
}
