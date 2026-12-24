//! Reading the chain, for the auditor: the last head, the public key, and
//! the export served page by page through the local socket. The command line
//! writes the container of `ostena-audit`, which `ostena audit verify`
//! checks offline.

use std::io::Write;

use ostena_audit::{AuditError, ChainId, EventKind, ExportWriter, Head, field, unix_now_ms};
use ostena_crypto::hybrid::{key_file, signature as hybrid};
use ostena_crypto::p256::VerifyingKey;
use ostena_crypto::pki;
use serde::{Deserialize, Serialize};

use super::{Actor, End, done, i64_of, refused, stored_head, u64_of};
use crate::error::VaultError;
use crate::vault::{Vault, signer};

/// Most rows of a page, and most bytes of its bodies: a page fits an
/// answer of the socket, in hexadecimal.
const PAGE_ROWS: i64 = 500;
const PAGE_BYTES: usize = 200 * 1024;

/// The state of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalStatus {
    /// Identifier of the chain.
    pub chain: String,
    /// Last record.
    pub last_seq: u64,
    /// Last record covered by a head, 0 before the first one.
    pub covered_seq: u64,
    /// The last head, text form.
    pub head: Option<String>,
    /// The public key that signs the heads, as a key file; none before the
    /// first unsealing.
    pub public_key: Option<String>,
}

/// A place in the chain: a record (head 0), or a head after the record it
/// covers. Ordered as in an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Seq of the record.
    pub seq: u64,
    /// Number of the head, 0 for the record itself.
    pub head: u64,
}

/// What an export holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportStart {
    /// Identifier of the chain, UUID text form.
    pub chain: String,
    /// First record of the export.
    pub first_seq: u64,
    /// The anchor of a partial export: a head, in hexadecimal.
    pub anchor: Option<String>,
    /// Where the pages start.
    pub after: Position,
    /// Where they end: last record, last head.
    pub through: Position,
}

/// A record or a head, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// Its place.
    pub at: Position,
    /// Its bytes, in hexadecimal.
    pub body: String,
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub(super) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Writes the pages of an export as a container of `ostena-audit`.
#[derive(Debug)]
pub struct Writer<W: Write>(ExportWriter<W>);

fn unreadable() -> AuditError {
    AuditError::MalformedExport("réponse du service illisible".into())
}

impl<W: Write> Writer<W> {
    /// Writes the header, and the anchor of a partial export.
    ///
    /// # Errors
    ///
    /// [`AuditError`]: `out` cannot be written, or `start` is malformed.
    pub fn new(out: W, start: &ExportStart) -> Result<Self, AuditError> {
        let chain = unhex(&start.chain.replace('-', ""))
            .and_then(|b| b.try_into().ok())
            .map(ChainId::from_bytes)
            .ok_or_else(unreadable)?;
        let mut writer = ExportWriter::new(out, chain, unix_now_ms(), start.first_seq)?;
        if let Some(anchor) = &start.anchor {
            writer.head_bytes(&unhex(anchor).ok_or_else(unreadable)?)?;
        }
        Ok(Self(writer))
    }

    /// Writes one page.
    ///
    /// # Errors
    ///
    /// As [`Writer::new`].
    pub fn page(&mut self, items: &[Item]) -> Result<(), AuditError> {
        items.iter().try_for_each(|item| {
            let body = unhex(&item.body).ok_or_else(unreadable)?;
            if item.at.head == 0 {
                self.0.record(&body)
            } else {
                self.0.head_bytes(&body)
            }
        })
    }

    /// Ends the container; returns what it was written to.
    ///
    /// # Errors
    ///
    /// As [`Writer::new`].
    pub fn finish(self) -> Result<W, AuditError> {
        self.0.finish()
    }
}

impl Vault {
    /// The last head and the public key, for the auditor. Sealed or not.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`], [`VaultError::JournalBroken`].
    pub async fn journal_status(&self) -> Result<JournalStatus, VaultError> {
        let mut conn = self.pool.acquire().await?;
        let end = End::read(&mut conn).await?;
        let tip = end.tip.ok_or_else(|| refused("chaîne non commencée"))?;
        let public = sqlx::query_scalar!("SELECT public FROM audit_signing_key")
            .fetch_optional(&mut *conn)
            .await?;
        let public_key = public
            .map(|bytes| {
                if super::is_hybrid(&bytes) {
                    return hybrid::VerifyingKey::from_bytes(&bytes)
                        .map(|key| key_file::encode_public(&key))
                        .map_err(|_| VaultError::Altered("clé de signature du journal".into()));
                }
                <&[u8; 65]>::try_from(&bytes[..])
                    .ok()
                    .and_then(|b| VerifyingKey::from_bytes(b).ok())
                    .map(|key| pki::encode_public_key(&key))
                    .ok_or_else(|| VaultError::Altered("clé de signature du journal".into()))
            })
            .transpose()?;
        Ok(JournalStatus {
            chain: tip.chain_id.to_string(),
            last_seq: tip.seq,
            covered_seq: end.head.as_ref().map_or(0, Head::record_seq),
            head: end.head.as_ref().map(Head::to_text),
            public_key,
        })
    }

    /// Records an export of `by`, then says what it holds: the whole chain
    /// up to that very record, or what follows the head `from_head`. With
    /// `names`, the record says that the names went with it, and how many.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] for an unknown head,
    /// [`VaultError::Journal`] if the export cannot be recorded,
    /// [`VaultError::JournalBroken`], [`VaultError::Database`].
    pub async fn export_start(
        &self,
        by: Actor,
        from_head: Option<u64>,
        names: bool,
    ) -> Result<ExportStart, VaultError> {
        let guard = self.keys.read().await;
        let mut tx = self.pool.begin().await?;
        let anchor = match from_head {
            None => None,
            Some(no) => Some(
                sqlx::query!(
                    "SELECT record_seq, body FROM audit_head WHERE head_no = $1",
                    i64_of(no)
                )
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| VaultError::Invalid(format!("tête n° {no} inconnue")))
                .and_then(|r| {
                    stored_head(no, u64_of(r.record_seq), &r.body)
                        .map_err(VaultError::JournalBroken)
                })?,
            ),
        };
        let first_seq = anchor
            .as_ref()
            .map_or(1, |h: &Head| h.record_seq().saturating_add(1));
        let mut record = done(EventKind::AuditExported, by).u64(field::FIRST_SEQ, first_seq);
        if names {
            record = record.u64(field::NAMES, super::names::count(&mut tx, first_seq).await?);
        }
        let end = self
            .journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        let tip = end.tip.ok_or_else(|| refused("chaîne non commencée"))?;
        Ok(ExportStart {
            chain: tip.chain_id.to_string(),
            first_seq,
            anchor: anchor.as_ref().map(|h| hex(&h.encode())),
            after: Position {
                seq: first_seq.saturating_sub(1),
                head: anchor.as_ref().map_or(0, Head::head_no),
            },
            through: Position {
                seq: tip.seq,
                head: end.head.as_ref().map_or(0, Head::head_no),
            },
        })
    }

    /// The records and heads after `after`, in the order of an export:
    /// each record, then the heads that cover it. Empty at the end.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`].
    pub async fn export_page(
        &self,
        after: Position,
        through: Position,
    ) -> Result<Vec<Item>, VaultError> {
        let rows = sqlx::query!(
            r#"SELECT seq AS "seq!", head AS "head!", body AS "body!" FROM (
                   (SELECT seq, 0::bigint AS head, body FROM audit_record
                     WHERE (seq, 0) > ($1::bigint, $2::bigint) AND seq <= $3
                     ORDER BY seq LIMIT $5)
                   UNION ALL
                   (SELECT record_seq, head_no, body FROM audit_head
                     WHERE (record_seq, head_no) > ($1, $2) AND head_no <= $4
                     ORDER BY record_seq, head_no LIMIT $5)
               ) AS chain ORDER BY seq, head LIMIT $5"#,
            i64_of(after.seq),
            i64_of(after.head),
            i64_of(through.seq),
            i64_of(through.head),
            PAGE_ROWS
        )
        .fetch_all(&self.pool)
        .await?;
        let mut size = 0;
        Ok(rows
            .into_iter()
            .take_while(|r| {
                size += r.body.len();
                size <= PAGE_BYTES
            })
            .map(|r| Item {
                at: Position {
                    seq: u64_of(r.seq),
                    head: u64_of(r.head),
                },
                body: hex(&r.body),
            })
            .collect())
    }
}
