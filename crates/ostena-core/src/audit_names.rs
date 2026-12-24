//! The names behind the audit chain (ADR-0036), in the table `audit_name`:
//! what opens the references that the records hold in place of the names,
//! accounts, addresses and free texts of people ([`ostena_audit::names`]).
//!
//! Every record of the core goes through [`crate::audit`], which gives its
//! references to an event right before it is encoded: an emitter writes a
//! name in its event and has nothing to know of this. The opening is written
//! in the transaction of the record. An erased account loses its openings
//! ([`forget`]), an epoch retired those that only it used ([`retire`]).

use std::collections::{BTreeSet, HashMap};
use std::io::Write;

use ostena_audit::names::{Opening, Personal, named, resolved, write_header, write_opening};
use ostena_audit::{ChainId, Digest, Event, Record};
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};

use crate::audit::{Tx, i64_of, write_error};
use crate::error::CoreError;

/// Openings read at once.
const PAGE: i64 = 500;

fn refused(e: impl std::fmt::Display) -> CoreError {
    CoreError::AuditWrite(e.to_string())
}

/// `events`, to be written from `first_seq` on, with their references: those
/// of the texts already known, or new ones. The lock of the chain is held.
pub(crate) async fn hide(
    conn: &mut PgConnection,
    events: Vec<Event>,
    first_seq: u64,
) -> Result<Vec<Event>, CoreError> {
    let texts: BTreeSet<Personal> = events.iter().flat_map(Event::personal_texts).collect();
    if texts.is_empty() {
        return Ok(events);
    }
    let last_seq = first_seq.saturating_add((events.len() as u64).saturating_sub(1));
    let mut references: HashMap<Personal, Digest> = HashMap::with_capacity(texts.len());
    let (mut digests, mut salts) = (Vec::new(), Vec::new());
    let (mut subjects, mut clear) = (Vec::new(), Vec::new());
    for personal in texts {
        let opening = Opening::draw(personal).map_err(refused)?;
        let reference = opening.reference().map_err(refused)?;
        digests.push(reference.to_vec());
        salts.push(opening.salt().to_vec());
        let personal = opening.personal().clone();
        subjects.push(personal.subject.map(|id| Uuid::from_bytes(id).to_string()));
        clear.push(personal.text.clone());
        references.insert(personal, reference);
    }
    // The text of an account already erased gets a reference that nothing
    // opens: an event queued before the erasure does not bring a name back.
    let known = sqlx::query!(
        r#"INSERT INTO audit_name (reference, salt, subject, text, first_seq, last_seq)
           SELECT n.reference, n.salt, n.subject::uuid, n.text, $5, $6
             FROM unnest($1::bytea[], $2::bytea[], $3::text[], $4::text[])
                  AS n (reference, salt, subject, text)
            WHERE NOT EXISTS (SELECT 1 FROM app_user u
                               WHERE u.id = n.subject::uuid AND u.erased_at IS NOT NULL)
           ON CONFLICT (subject, text) DO UPDATE SET last_seq = EXCLUDED.last_seq
           RETURNING reference, subject::text, text"#,
        &digests,
        &salts,
        &subjects as &[Option<String>],
        &clear,
        i64_of(first_seq),
        i64_of(last_seq),
    )
    .fetch_all(conn)
    .await
    .map_err(write_error)?;
    for row in known {
        let personal = Personal {
            subject: row
                .subject
                .as_deref()
                .and_then(Uuid::parse)
                .map(Uuid::to_bytes),
            text: row.text,
        };
        let reference = <Digest>::try_from(&row.reference[..]).map_err(refused)?;
        references.insert(personal, reference);
    }
    events
        .into_iter()
        .map(|e| {
            e.with_references(|p| references.get(p).copied())
                .map_err(refused)
        })
        .collect()
}

/// The texts of references, as far as something still opens them.
#[derive(Debug, Default)]
pub struct Texts(HashMap<Digest, String>);

impl Texts {
    /// Those of `records`. An opening that does not prove itself (a text
    /// changed in the table) opens nothing.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn of<'a>(
        conn: &mut PgConnection,
        records: impl IntoIterator<Item = &'a Record>,
    ) -> Result<Self, CoreError> {
        let mut references: Vec<Vec<u8>> = records
            .into_iter()
            .flat_map(|r| named(r, &|_| None))
            .map(|n| n.reference.to_vec())
            .collect();
        references.sort_unstable();
        references.dedup();
        if references.is_empty() {
            return Ok(Self::default());
        }
        let rows = sqlx::query!(
            "SELECT reference, salt, subject::text, text FROM audit_name
              WHERE reference = ANY($1)",
            &references,
        )
        .fetch_all(conn)
        .await?;
        let mut texts = HashMap::with_capacity(rows.len());
        for row in rows {
            match proved(&row.reference, &row.salt, row.subject.as_deref(), row.text) {
                Some((reference, opening)) => {
                    texts.insert(reference, opening.personal().text.clone());
                }
                None => altered(),
            }
        }
        Ok(Self(texts))
    }

    /// The text of `reference`.
    pub fn text(&self, reference: &Digest) -> Option<String> {
        self.0.get(reference).cloned()
    }

    /// `record` with these texts in place of its references.
    pub fn resolve(&self, record: &Record) -> Record {
        resolved(record, &|reference| self.text(reference))
    }
}

fn altered() {
    tracing::error!(
        event = "audit.name_altered",
        "un nom de la table audit_name ne correspond plus à sa référence dans la chaîne : ignoré"
    );
}

/// The opening of a row, if it opens `reference`.
fn proved(
    reference: &[u8],
    salt: &[u8],
    subject: Option<&str>,
    text: String,
) -> Option<(Digest, Opening)> {
    let subject = match subject {
        None => None,
        Some(id) => Some(Uuid::parse(id)?.to_bytes()),
    };
    let opening = Opening::new(salt.try_into().ok()?, Personal { subject, text }).ok()?;
    let digest = opening.reference().ok()?;
    (digest[..] == *reference).then_some((digest, opening))
}

/// Destroys the openings of the texts about `ids` (UUIDs), erased in the
/// same transaction: nothing names them any more in the chain, nor in its
/// later exports.
pub(crate) async fn forget(tx: &mut Tx<'_>, ids: &[String]) -> Result<(), CoreError> {
    sqlx::query!(
        "DELETE FROM audit_name WHERE subject = ANY($1::text[]::uuid[])",
        ids,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Destroys the openings that no record after `through` uses, in the
/// transaction that retires the records up to there. Returns how many.
pub(crate) async fn retire(tx: &mut Tx<'_>, through: u64) -> Result<u64, CoreError> {
    Ok(sqlx::query!(
        "DELETE FROM audit_name WHERE last_seq <= $1",
        i64_of(through),
    )
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

/// Writes to `out` the directory of the names that the records `first` to
/// `last` of `chain` use, or may use: for the auditor who reads their export
/// offline, apart from it. Returns how many.
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::AuditWrite`] if writing fails.
pub async fn write_directory(
    pool: &PgPool,
    mut out: impl Write,
    chain: ChainId,
    first: u64,
    last: u64,
) -> Result<u64, CoreError> {
    write_header(&mut out, chain).map_err(refused)?;
    let mut count = 0;
    let mut after: Vec<u8> = Vec::new();
    loop {
        let rows = sqlx::query!(
            "SELECT reference, salt, subject::text, text FROM audit_name
              WHERE reference > $1 AND first_seq <= $3 AND last_seq >= $2
              ORDER BY reference LIMIT $4",
            &after,
            i64_of(first),
            i64_of(last),
            PAGE,
        )
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            match proved(&row.reference, &row.salt, row.subject.as_deref(), row.text) {
                Some((_, opening)) => {
                    write_opening(&mut out, &opening).map_err(refused)?;
                    count += 1;
                }
                None => altered(),
            }
            after = row.reference;
        }
    }
    out.flush().map_err(refused)?;
    Ok(count)
}
