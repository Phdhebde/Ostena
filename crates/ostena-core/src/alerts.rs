//! Alerts outside the portal (ADR-0066): a mail, a message in a Teams
//! channel or a `POST` to any tool, when something waits for a person.
//!
//! - The alerts come from the audit chain, never from the code that writes
//!   an event: a destination follows the chain by itself (`told_seq`), so
//!   nothing is lost by a stop, a failure or a takeover, and nothing that
//!   happens in the bastion waits for a mail server. A message may be sent
//!   twice after a crash, never forgotten.
//! - Everything is set in the portal, by the permission `alerts.manage`.
//!   The addresses of the channels, the passwords and the keys are sealed in
//!   the database with `core.login.totp_key`, under a domain of their own.
//! - By default a message says what waits, not who nor where.
//! - [`Alerts::watch`] writes the two events that nothing else sees: a
//!   gateway that no longer answers, and the accesses that end soon.

mod message;
mod send;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, Record, field};
use ostena_common::api::alerts::{
    AlertDestinationChange, AlertDestinationItem, AlertDestinationList, AlertKind, AlertLanguage,
    AlertSettings, AlertTest, AlertTopic, MAX_DESTINATIONS, MailSecurity, MailSettings,
    NewAlertDestination,
};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::alerts::{AlertTls, alert_client_config, usable_anchors};
use ostena_crypto::tls::target::anchors_from_pem;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::task::{JoinHandle, JoinSet};

use crate::audit::{self, Clock, Recorder, Tx, i64_of, u64_of};
use crate::audit_names::Texts;
use crate::credential::TotpKey;
use crate::error::CoreError;
use crate::inventory::{Admin, commit_granting, new_id, unique};
use crate::store::{notify_audit, uuid};
use message::{Known, Message};
pub use send::{
    FORBIDDEN, HMAC_DOMAIN, LOGIN_REFUSED, REFUSED, SIGNATURE_HEADER, SendError, TLS_REFUSED,
    UNREACHABLE, UNUSABLE,
};
use send::{Route, failed};

/// The authorities of the system, for the destinations without their own.
const SYSTEM_AUTHORITIES: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Between two looks at the chain.
const PERIOD: Duration = Duration::from_secs(5);
/// Shortest time between two messages to a destination: what happens
/// meanwhile goes in one.
pub const GAP_SECS: u64 = 45;
/// First and longest wait after a failure.
const RETRY_SECS: (u64, u64) = (30, 3600);
/// Records read for one message.
const RECORDS: i64 = 500;
/// A gateway not seen for that long no longer answers: the core notes every
/// minute those that are connected.
pub const SILENT_SECS: u64 = 300;
const DAY: u64 = 86_400;
/// How long before their end the accesses are told.
const SOON_SECS: u64 = 7 * DAY;

/// Why a change is refused.
#[derive(Debug)]
pub enum AlertError {
    /// A field to correct, and why.
    Field(&'static str, String),
    /// Anything else.
    Core(CoreError),
}

impl From<CoreError> for AlertError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for AlertError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

/// The alerts of a core.
pub struct Alerts {
    pool: PgPool,
    recorder: Arc<Recorder>,
    key: Arc<TotpKey>,
    /// The origin of the portal, for the links.
    origin: String,
    clock: Arc<dyn Clock>,
    /// When this core started, Unix seconds.
    started: u64,
    loopback: bool,
}

impl std::fmt::Debug for Alerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Alerts")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// A destination as stored, its secrets still sealed.
struct Stored {
    id: Uuid,
    kind: AlertKind,
    server: String,
    address: Vec<u8>,
    secret: Option<Vec<u8>>,
    authority: Option<String>,
    settings: AlertSettings,
    told_seq: u64,
    failures: u32,
    sent_at: Option<i64>,
    failing_since: Option<i64>,
    error: Option<String>,
}

impl Alerts {
    /// The alerts of the core whose portal is at `origin`.
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        key: Arc<TotpKey>,
        origin: String,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let started = clock.now_ms() / 1000;
        Self {
            pool,
            recorder,
            key,
            origin,
            clock,
            started,
            loopback: false,
        }
    }

    /// The same, which may join this machine: for the tests, whose servers
    /// are on the loopback.
    #[doc(hidden)]
    #[must_use]
    pub fn joining_loopback(mut self) -> Self {
        self.loopback = true;
        self
    }

    fn now(&self) -> u64 {
        self.clock.now_ms() / 1000
    }

    // ------------------------------------------------------ administration

    /// Every destination, by name.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn list(&self) -> Result<AlertDestinationList, CoreError> {
        let mut destinations: Vec<AlertDestinationItem> = self
            .stored(None)
            .await?
            .into_iter()
            .map(|d| AlertDestinationItem {
                id: d.id.to_string(),
                kind: d.kind,
                server: d.server,
                has_secret: d.secret.is_some(),
                has_authority: d.authority.is_some(),
                settings: d.settings,
                sent_at: d.sent_at.map(u64_of),
                failing_since: d.failing_since.map(u64_of),
                error: d.error,
            })
            .collect();
        destinations.sort_by_key(|d| d.settings.name.to_lowercase());
        Ok(AlertDestinationList {
            destinations,
            system_authorities: std::path::Path::new(SYSTEM_AUTHORITIES).exists(),
        })
    }

    /// The destination `id`, or all of them.
    async fn stored(&self, id: Option<Uuid>) -> Result<Vec<Stored>, CoreError> {
        let rows = sqlx::query!(
            r#"SELECT id::text AS "id!", kind, name, server, address, secret, authority,
                      classic_tls, topics, with_names, language, enabled, mail_security,
                      sender, recipients, login, told_seq, failures, sent_at, failing_since,
                      error
               FROM alert_destination WHERE $1::text::uuid IS NULL OR id = $1::text::uuid"#,
            id.map(|id| id.to_string()),
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                let mail = match (r.mail_security.as_deref(), r.sender, r.recipients) {
                    (Some(security), Some(sender), Some(recipients)) => Some(MailSettings {
                        security: if security == "tls" {
                            MailSecurity::Tls
                        } else {
                            MailSecurity::Starttls
                        },
                        sender,
                        recipients,
                        login: r.login,
                    }),
                    _ => None,
                };
                Ok(Stored {
                    id: uuid(&r.id)?,
                    kind: AlertKind::parse(&r.kind)
                        .ok_or_else(|| CoreError::Invalid("genre d'alerte inconnu".into()))?,
                    server: r.server,
                    address: r.address,
                    secret: r.secret,
                    authority: r.authority,
                    settings: AlertSettings {
                        name: r.name,
                        topics: r
                            .topics
                            .iter()
                            .filter_map(|t| AlertTopic::parse(t))
                            .collect(),
                        with_names: r.with_names,
                        language: if r.language == "en" {
                            AlertLanguage::En
                        } else {
                            AlertLanguage::Fr
                        },
                        classic_tls: r.classic_tls,
                        enabled: r.enabled,
                        mail,
                    },
                    told_seq: u64_of(r.told_seq),
                    failures: u32::try_from(r.failures).unwrap_or(0),
                    sent_at: r.sent_at,
                    failing_since: r.failing_since,
                    error: r.error,
                })
            })
            .collect()
    }

    fn seal(&self, id: Uuid, what: &str, secret: &SecretString) -> Result<Vec<u8>, CoreError> {
        // SECRET-EXPOSURE: copied into zeroized bytes, then sealed.
        #[expect(clippy::disallowed_methods)]
        let bytes = SecretBytes::from(secret.expose_secret().as_bytes().to_vec());
        self.key.seal_alert(id, what, &bytes)
    }

    fn open(&self, id: Uuid, what: &str, sealed: &[u8]) -> Result<SecretString, SendError> {
        let unreadable = || {
            failed(
                UNUSABLE,
                "adresse ou secret indéchiffrable : à saisir de nouveau",
            )
        };
        let bytes = self
            .key
            .open_alert(id, what, sealed)
            .map_err(|_| unreadable())?;
        // SECRET-EXPOSURE: copied into a zeroized string.
        #[expect(clippy::disallowed_methods)]
        let text = String::from_utf8(bytes.expose_secret().to_vec()).map_err(|_| unreadable())?;
        Ok(SecretString::from(text))
    }

    /// Creates a destination; it hears of what happens from now on.
    ///
    /// # Errors
    ///
    /// [`AlertError`]; nothing is written then.
    pub async fn create(&self, by: Admin, new: &NewAlertDestination) -> Result<Uuid, AlertError> {
        let id = new_id()?;
        let change = &new.destination;
        let address = (change.address.as_ref())
            .ok_or_else(|| AlertError::Field("address", "adresse attendue".into()))?;
        let server = checked_place(address, new.kind)?;
        let secret = change.secret.as_ref().filter(|s| !is_empty(s));
        check(new.kind, &change.settings, secret, secret.is_some())?;
        let authority = checked_authority(change.authority.as_deref())?;
        let mut tx = self.pool.begin().await?;
        let actor = by.actor(&mut tx).await?;
        let known = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM alert_destination"#)
            .fetch_one(&mut *tx)
            .await?;
        if usize::try_from(known).unwrap_or(usize::MAX) >= MAX_DESTINATIONS {
            return Err(AlertError::Field(
                "name",
                format!("{MAX_DESTINATIONS} destinations au plus"),
            ));
        }
        let s = &change.settings;
        let mail = Mail::of(s);
        sqlx::query!(
            "INSERT INTO alert_destination
                 (id, kind, name, server, address, secret, authority, classic_tls, topics,
                  with_names, language, enabled, mail_security, sender, recipients, login,
                  told_seq, created_by)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                     $15, $16, (SELECT coalesce(max(seq), 0) FROM audit_record), $17)",
            id.to_string(),
            new.kind.as_str(),
            s.name,
            server,
            self.seal(id, "address", address)?,
            secret.map(|x| self.seal(id, "secret", x)).transpose()?,
            authority,
            s.classic_tls,
            &topics_of(s),
            s.with_names,
            language_of(s),
            s.enabled,
            mail.security,
            mail.sender,
            mail.recipients,
            mail.login,
            actor,
        )
        .execute(&mut *tx)
        .await
        .map_err(unique("cette destination"))?;
        let event = described(
            by.event(EventKind::AlertDestinationCreated, actor),
            id,
            &server,
            s,
        );
        commit_granting(tx, event).await?;
        Ok(id)
    }

    /// Sets the destination `id` as `change` says.
    ///
    /// # Errors
    ///
    /// [`AlertError`]; nothing is written then.
    pub async fn change(
        &self,
        by: Admin,
        id: Uuid,
        change: &AlertDestinationChange,
    ) -> Result<(), AlertError> {
        let mut tx = self.pool.begin().await?;
        let actor = by.actor(&mut tx).await?;
        let old = sqlx::query!(
            r#"SELECT kind, server, secret IS NOT NULL AS "has_secret!", topics, enabled, told_seq
               FROM alert_destination WHERE id = $1::text::uuid FOR UPDATE"#,
            id.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| CoreError::NotFound(format!("destination {id}")))?;
        let kind = AlertKind::parse(&old.kind)
            .ok_or_else(|| CoreError::Invalid("genre d'alerte inconnu".into()))?;
        let s = &change.settings;
        let mail = Mail::of(s);
        // Without a login, a password has no use left.
        let erased = change.secret.as_ref().is_some_and(is_empty)
            || (kind == AlertKind::Email && mail.login.is_none());
        let secret = change.secret.as_ref().filter(|x| !is_empty(x) && !erased);
        let kept = old.has_secret && !erased && secret.is_none();
        // A password goes to the server it was given for, never to another
        // one chosen later by somebody who does not know it.
        if kept
            && kind == AlertKind::Email
            && (change.address.is_some() || change.authority.is_some())
        {
            return Err(AlertError::Field(
                "secret",
                "le serveur change : saisissez de nouveau le mot de passe".into(),
            ));
        }
        check(kind, s, secret, kept || secret.is_some())?;
        let server = match &change.address {
            Some(address) => checked_place(address, kind)?,
            None => old.server,
        };
        let authority = checked_authority(change.authority.as_deref())?;
        let address = (change.address.as_ref())
            .map(|a| self.seal(id, "address", a))
            .transpose()?;
        let secret = secret.map(|x| self.seal(id, "secret", x)).transpose()?;
        // What it had yet to say of its former topics is still said; what
        // happened before of the new ones, or while it was off, is not.
        let told = if old.enabled {
            sqlx::query_scalar!(
                r#"SELECT coalesce(min(seq) - 1,
                                   (SELECT coalesce(max(seq), 0) FROM audit_record)) AS "told!"
                   FROM audit_record WHERE event = ANY ($1) AND seq > $2"#,
                &events_of(old.topics.iter().filter_map(|t| AlertTopic::parse(t))),
                old.told_seq,
            )
            .fetch_one(&mut *tx)
            .await?
        } else {
            sqlx::query_scalar!(r#"SELECT coalesce(max(seq), 0) AS "told!" FROM audit_record"#)
                .fetch_one(&mut *tx)
                .await?
        };
        sqlx::query!(
            "UPDATE alert_destination
             SET name = $2, server = $3, address = coalesce($4, address),
                 secret = CASE WHEN $5 THEN NULL ELSE coalesce($6, secret) END,
                 authority = CASE WHEN $7 THEN $8 ELSE authority END,
                 classic_tls = $9, topics = $10, with_names = $11, language = $12,
                 enabled = $13, mail_security = $14, sender = $15, recipients = $16,
                 login = $17, told_seq = $18, next_at = 0, failures = 0,
                 failing_since = CASE WHEN $13 THEN failing_since END,
                 error = CASE WHEN $13 THEN error END
             WHERE id = $1::text::uuid",
            id.to_string(),
            s.name,
            server,
            address,
            erased,
            secret,
            change.authority.is_some(),
            authority,
            s.classic_tls,
            &topics_of(s),
            s.with_names,
            language_of(s),
            s.enabled,
            mail.security,
            mail.sender,
            mail.recipients,
            mail.login,
            told,
        )
        .execute(&mut *tx)
        .await
        .map_err(unique("cette destination"))?;
        let event = described(
            by.event(EventKind::AlertDestinationChanged, actor),
            id,
            &server,
            s,
        );
        commit_granting(tx, event).await?;
        Ok(())
    }

    /// Deletes the destination `id`, with its secrets.
    ///
    /// # Errors
    ///
    /// [`AlertError`]; nothing is written then.
    pub async fn delete(&self, by: Admin, id: Uuid) -> Result<(), AlertError> {
        let mut tx = self.pool.begin().await?;
        let actor = by.actor(&mut tx).await?;
        let name = sqlx::query_scalar!(
            "DELETE FROM alert_destination WHERE id = $1::text::uuid RETURNING name",
            id.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| CoreError::NotFound(format!("destination {id}")))?;
        let event = by
            .event(EventKind::AlertDestinationDeleted, actor)
            .uuid(field::ALERT_DESTINATION, id.to_bytes())
            .text(field::DESTINATION, name);
        commit_granting(tx, event).await?;
        Ok(())
    }

    /// Sends a trial message to the destination `id`, now, on or off.
    ///
    /// # Errors
    ///
    /// [`AlertError`] if there is no such destination, or if the trial could
    /// not be written; a message that does not leave is an answer.
    pub async fn test(&self, by: Admin, id: Uuid) -> Result<AlertTest, AlertError> {
        let destination = self
            .stored(Some(id))
            .await?
            .pop()
            .ok_or_else(|| CoreError::NotFound(format!("destination {id}")))?;
        let now = self.now();
        let message = Message::trial(destination.settings.language, self.origin.clone(), now);
        let sent = self.send(&destination, &message, now).await;
        let mut tx = self.pool.begin().await?;
        let actor = by.actor(&mut tx).await?;
        let outcome = if sent.is_ok() {
            Outcome::Success
        } else {
            Outcome::Failure
        };
        let mut event = by
            .event_of(EventKind::AlertTested, outcome, actor)
            .uuid(field::ALERT_DESTINATION, id.to_bytes())
            .text(field::DESTINATION, destination.settings.name)
            .text(field::SERVER, destination.server);
        if let Err(e) = &sent {
            event = event.text(field::CODE, e.code);
        } else {
            // It works again: what waits leaves now.
            sqlx::query!(
                "UPDATE alert_destination SET next_at = 0 WHERE id = $1::text::uuid",
                id.to_string(),
            )
            .execute(&mut *tx)
            .await?;
        }
        commit_granting(tx, event).await?;
        Ok(AlertTest {
            sent: sent.is_ok(),
            error: sent.err().map(|e| e.to_string()),
        })
    }

    // ------------------------------------------------------------- sending

    /// Follows the chain until its task is aborted.
    pub fn spawn(self: &Arc<Self>) -> JoinHandle<()> {
        let alerts = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = alerts.watch().await {
                    tracing::warn!(event = "alert.watch_failed", code = e.code(), "{e}");
                }
                if let Err(e) = alerts.tell().await {
                    tracing::warn!(event = "alert.tell_failed", code = e.code(), "{e}");
                }
                tokio::time::sleep(PERIOD).await;
            }
        })
    }

    /// Sends what each destination has not heard of yet, all at once: a slow
    /// one delays no other. Returns how many messages left.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn tell(self: &Arc<Self>) -> Result<usize, CoreError> {
        let now = self.now();
        let due = sqlx::query_scalar!(
            r#"SELECT id::text AS "id!" FROM alert_destination WHERE enabled AND next_at <= $1"#,
            i64_of(now),
        )
        .fetch_all(&self.pool)
        .await?;
        if due.is_empty() {
            return Ok(0);
        }
        let mut running = JoinSet::new();
        for destination in self.stored(None).await? {
            if due.contains(&destination.id.to_string()) {
                let alerts = self.clone();
                running.spawn(async move { alerts.tell_one(destination, now).await });
            }
        }
        let mut sent = 0;
        while let Some(done) = running.join_next().await {
            match done {
                Ok(Ok(true)) => sent += 1,
                Ok(Ok(false)) => {}
                Ok(Err(e)) => return Err(e),
                Err(e) => tracing::error!(event = "alert.tell_failed", "{e}"),
            }
        }
        Ok(sent)
    }

    async fn tell_one(&self, destination: Stored, now: u64) -> Result<bool, CoreError> {
        let from = i64_of(destination.told_seq);
        let topics = destination.settings.topics.iter().copied();
        let rows = sqlx::query!(
            "SELECT seq, body FROM audit_record WHERE event = ANY ($1) AND seq > $2
             ORDER BY seq LIMIT $3",
            &events_of(topics),
            from,
            RECORDS,
        )
        .fetch_all(&self.pool)
        .await?;
        let Some(last) = rows.last().map(|r| r.seq) else {
            // A chain shorter than what was told: the database was restored
            // from a backup (ADR-0043). It goes on from there.
            sqlx::query!(
                "UPDATE alert_destination SET told_seq = tip.seq
                 FROM (SELECT coalesce(max(seq), 0) AS seq FROM audit_record) tip
                 WHERE id = $1::text::uuid AND told_seq > tip.seq",
                destination.id.to_string(),
            )
            .execute(&self.pool)
            .await?;
            return Ok(false);
        };
        let mut records: Vec<Record> = rows
            .iter()
            .filter_map(|r| Record::decode(&r.body).ok())
            .collect();
        let known = if destination.settings.with_names {
            // The chain holds references in place of the names (ADR-0036).
            let mut conn = self.pool.acquire().await?;
            let texts = Texts::of(&mut conn, &records).await?;
            records = records.iter().map(|r| texts.resolve(r)).collect();
            Some(self.names(&records).await?)
        } else {
            None
        };
        let language = destination.settings.language;
        let lines = records
            .iter()
            .filter_map(|r| message::line(r, known.as_ref(), language))
            .collect::<Vec<_>>();
        let sent = if lines.is_empty() {
            Ok(())
        } else {
            let message = Message::new(lines, language, self.origin.clone());
            self.send(&destination, &message, now).await
        };
        match sent {
            Ok(()) => self.told(&destination, last, now).await,
            Err(e) => self.not_told(&destination, &e, now).await,
        }
    }

    /// The names of the people and the gateways of `records`.
    async fn names(&self, records: &[Record]) -> Result<Known, CoreError> {
        let ids: BTreeSet<String> = records
            .iter()
            .flat_map(message::identifiers)
            .map(|id| Uuid::from_bytes(id).to_string())
            .collect();
        let rows = sqlx::query!(
            r#"SELECT id::text AS "id!", display_name AS "name!" FROM app_user
                WHERE id = ANY ($1::text[]::uuid[])
               UNION ALL
               SELECT a.id::text, coalesce(a.display_name, g.name) FROM agent a
                 JOIN gateway_group g ON g.id = a.gateway_group
                WHERE a.id = ANY ($1::text[]::uuid[])"#,
            &ids.into_iter().collect::<Vec<_>>(),
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| Ok((uuid(&r.id)?.to_bytes(), r.name)))
            .collect()
    }

    async fn told(&self, d: &Stored, last: i64, now: u64) -> Result<bool, CoreError> {
        // Changed meanwhile: what the administrator set wins.
        sqlx::query!(
            "UPDATE alert_destination
             SET told_seq = greatest(told_seq, $2), next_at = $3, sent_at = $4, failures = 0,
                 failing_since = NULL, error = NULL
             WHERE id = $1::text::uuid",
            d.id.to_string(),
            last,
            i64_of(now + GAP_SECS),
            i64_of(now),
        )
        .execute(&self.pool)
        .await?;
        if d.failing_since.is_some() {
            self.recorder.emit(
                core_event(EventKind::AlertRestored, Outcome::Success)
                    .uuid(field::ALERT_DESTINATION, d.id.to_bytes())
                    .text(field::DESTINATION, d.settings.name.as_str()),
            );
        }
        tracing::info!(event = "alert.sent", destination = %d.id, "alerte envoyée");
        Ok(true)
    }

    async fn not_told(&self, d: &Stored, e: &SendError, now: u64) -> Result<bool, CoreError> {
        let wait = RETRY_SECS
            .0
            .saturating_mul(1 << d.failures.min(10))
            .min(RETRY_SECS.1);
        sqlx::query!(
            "UPDATE alert_destination
             SET next_at = $2, failures = failures + 1,
                 failing_since = coalesce(failing_since, $3), error = $4
             WHERE id = $1::text::uuid",
            d.id.to_string(),
            i64_of(now + wait),
            i64_of(now),
            e.to_string(),
        )
        .execute(&self.pool)
        .await?;
        if d.failing_since.is_none() {
            self.recorder.emit(
                core_event(EventKind::AlertFailed, Outcome::Failure)
                    .uuid(field::ALERT_DESTINATION, d.id.to_bytes())
                    .text(field::DESTINATION, d.settings.name.as_str())
                    .text(field::SERVER, d.server.as_str())
                    .text(field::CODE, e.code),
            );
        }
        tracing::warn!(
            event = "alert.not_sent",
            destination = %d.id,
            code = e.code,
            "alerte non envoyée, reprise dans {wait} s : {}",
            e.why
        );
        Ok(false)
    }

    async fn send(&self, d: &Stored, message: &Message, now: u64) -> Result<(), SendError> {
        let id = Uuid::random()
            .map_err(|_| failed(UNUSABLE, "aléa indisponible"))?
            .to_string();
        let hello = self
            .origin
            .strip_prefix("https://")
            .and_then(|o| o.split([':', '/']).next())
            .filter(|h| !h.is_empty() && !h.starts_with('['))
            .unwrap_or("ostena")
            .to_owned();
        let route = Route {
            address: self.open(d.id, "address", &d.address)?,
            secret: (d.secret.as_deref())
                .map(|sealed| self.open(d.id, "secret", sealed))
                .transpose()?,
            tls: tls_of(d.authority.as_deref(), d.settings.classic_tls)?,
            hello,
            loopback: self.loopback,
        };
        match (d.kind, &d.settings.mail) {
            (AlertKind::Email, Some(mail)) => {
                let mail_text = message.mail(mail, &id, &route.hello, now);
                route.mail(mail, &mail_text).await
            }
            (AlertKind::Email, None) => Err(failed(UNUSABLE, "réglages du courriel absents")),
            (AlertKind::Teams, _) => route.post(&id, message.card()).await,
            (AlertKind::Webhook, _) => route.post(&id, message.json(&id, now)).await,
        }
    }

    // ------------------------------------------------------------ watching

    /// Writes what no other part of the core sees: the gateways that stop
    /// answering or come back, the accesses that end soon.
    ///
    /// # Errors
    ///
    /// [`CoreError`]; what was not written is found again at the next look.
    pub async fn watch(&self) -> Result<(), CoreError> {
        let now = self.now();
        // Right after a start, no gateway has had the time to come back.
        if now >= self.started + SILENT_SECS {
            self.silent(now).await?;
        }
        self.back(now).await?;
        self.ending(now).await
    }

    async fn silent(&self, now: u64) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"UPDATE agent SET silent_since = last_seen_at
               WHERE revoked_at IS NULL AND silent_since IS NULL AND last_seen_at < $1
               RETURNING id::text AS "id!", gateway_group::text AS "group!""#,
            i64_of(now.saturating_sub(SILENT_SECS)),
        )
        .fetch_all(&mut *tx)
        .await?;
        let events = rows
            .iter()
            .map(|r| {
                Ok(core_event(EventKind::AgentSilent, Outcome::Failure)
                    .uuid(field::AGENT_ID, uuid(&r.id)?.to_bytes())
                    .uuid(field::GROUP_ID, uuid(&r.group)?.to_bytes()))
            })
            .collect::<Result<Vec<_>, CoreError>>()?;
        self.write(tx, events).await
    }

    async fn back(&self, now: u64) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"UPDATE agent SET silent_since = NULL
               WHERE revoked_at IS NULL AND silent_since IS NOT NULL
                 AND last_seen_at > silent_since AND last_seen_at >= $1
               RETURNING id::text AS "id!", gateway_group::text AS "group!""#,
            i64_of(now.saturating_sub(SILENT_SECS)),
        )
        .fetch_all(&mut *tx)
        .await?;
        let events = rows
            .iter()
            .map(|r| {
                Ok(core_event(EventKind::AgentAnswers, Outcome::Success)
                    .uuid(field::AGENT_ID, uuid(&r.id)?.to_bytes())
                    .uuid(field::GROUP_ID, uuid(&r.group)?.to_bytes()))
            })
            .collect::<Result<Vec<_>, CoreError>>()?;
        self.write(tx, events).await
    }

    /// Once a day, how many accesses end in the week, each told once; those
    /// given for a week or less are not: their end is no surprise.
    async fn ending(&self, now: u64) -> Result<(), CoreError> {
        let until = now + SOON_SECS;
        let mut tx = self.pool.begin().await?;
        let told = sqlx::query_scalar!("SELECT told_until FROM alert_expiry FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await?
            .map(u64_of);
        if told.is_some_and(|told| told + DAY > until) {
            return Ok(());
        }
        let count = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM access_rule
               WHERE revoked_at IS NULL AND effect = 'allow' AND valid_until > $1
                 AND valid_until <= $2 AND valid_until - valid_from > $3"#,
            i64_of(told.unwrap_or(now).max(now)),
            i64_of(until),
            i64_of(SOON_SECS),
        )
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO alert_expiry (told_until) VALUES ($1)
             ON CONFLICT (one) DO UPDATE SET told_until = excluded.told_until",
            i64_of(until),
        )
        .execute(&mut *tx)
        .await?;
        if count == 0 {
            tx.commit().await?;
            return Ok(());
        }
        let event = core_event(EventKind::RightsEndingSoon, Outcome::Success)
            .u64(field::COUNT, u64_of(count))
            .u64(field::VALID_UNTIL, until);
        self.write(tx, vec![event]).await
    }

    async fn write(&self, mut tx: Tx<'_>, events: Vec<Event>) -> Result<(), CoreError> {
        if events.is_empty() {
            return Ok(());
        }
        notify_audit(&mut tx).await?;
        let appended = audit::append_many(&mut tx, events).await?;
        tx.commit().await?;
        self.recorder.critical(&appended);
        Ok(())
    }
}

fn core_event(kind: EventKind, outcome: Outcome) -> Event {
    Event::new(kind, outcome, ActorKind::Core, audit::CORE_ACTOR)
}

fn events_of(topics: impl Iterator<Item = AlertTopic>) -> Vec<String> {
    topics
        .flat_map(message::events_of)
        .map(|k| k.name().to_owned())
        .collect()
}

fn topics_of(s: &AlertSettings) -> Vec<String> {
    s.topics.iter().map(|t| t.as_str().to_owned()).collect()
}

const fn language_of(s: &AlertSettings) -> &'static str {
    match s.language {
        AlertLanguage::Fr => "fr",
        AlertLanguage::En => "en",
    }
}

/// The columns of a mail destination.
#[derive(Default)]
struct Mail<'a> {
    security: Option<&'static str>,
    sender: Option<&'a str>,
    recipients: Option<&'a [String]>,
    login: Option<&'a str>,
}

impl<'a> Mail<'a> {
    fn of(s: &'a AlertSettings) -> Self {
        s.mail.as_ref().map_or_else(Self::default, |m| Self {
            security: Some(match m.security {
                MailSecurity::Tls => "tls",
                MailSecurity::Starttls => "starttls",
            }),
            sender: Some(&m.sender),
            recipients: Some(&m.recipients),
            login: m.login.as_deref(),
        })
    }
}

/// `event`, with what `s` lets out and to where; never an address of a
/// person nor a secret.
fn described(event: Event, id: Uuid, server: &str, s: &AlertSettings) -> Event {
    let mut event = event
        .uuid(field::ALERT_DESTINATION, id.to_bytes())
        .text(field::DESTINATION, s.name.as_str())
        .text(field::SERVER, server)
        .text(field::TOPICS, topics_of(s).join(","))
        .bool(field::WITH_NAMES, s.with_names)
        .bool(field::ENABLED, s.enabled);
    if s.classic_tls {
        event = event.text(field::ADVICE, CLASSIC_TLS);
    }
    event
}

/// A server without post-quantum key exchange is advised against: who
/// records the traffic today may read it one day.
pub const CLASSIC_TLS: &str = "ADV-E006";

fn is_empty(secret: &SecretString) -> bool {
    // SECRET-EXPOSURE: only whether there is one.
    #[expect(clippy::disallowed_methods)]
    let empty = secret.expose_secret().is_empty();
    empty
}

fn checked_place(address: &SecretString, kind: AlertKind) -> Result<String, AlertError> {
    send::place(address, kind == AlertKind::Email).map_err(|e| AlertError::Field("address", e))
}

/// `pem` once read, `None` for the authorities of the system.
fn checked_authority(pem: Option<&str>) -> Result<Option<&str>, AlertError> {
    let Some(pem) = pem.filter(|p| !p.trim().is_empty()) else {
        return Ok(None);
    };
    anchors_from_pem(pem.as_bytes())
        .and_then(|anchors| alert_client_config(&anchors, AlertTls::Classic))
        .map_err(|e| AlertError::Field("authority", e.to_string()))?;
    Ok(Some(pem))
}

/// What the type of the destination asks of its settings.
fn check(
    kind: AlertKind,
    s: &AlertSettings,
    secret: Option<&SecretString>,
    has_secret: bool,
) -> Result<(), AlertError> {
    match (kind, &s.mail) {
        (AlertKind::Email, None) => Err(AlertError::Field(
            "mail",
            "réglages du courriel attendus".into(),
        )),
        (AlertKind::Email, Some(mail)) if mail.login.is_some() != has_secret => {
            Err(AlertError::Field(
                "secret",
                "un identifiant et son mot de passe, ou aucun des deux".into(),
            ))
        }
        (AlertKind::Teams | AlertKind::Webhook, Some(_)) => Err(AlertError::Field(
            "mail",
            "réglages du courriel, pour un courriel seulement".into(),
        )),
        (AlertKind::Teams, None) if has_secret => Err(AlertError::Field(
            "secret",
            "l'adresse d'un canal Teams est son seul secret".into(),
        )),
        (AlertKind::Webhook, None) => match secret.map(send::signing_key) {
            Some(Err(e)) => Err(AlertError::Field("secret", e.why)),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

fn tls_of(
    authority: Option<&str>,
    classic: bool,
) -> Result<Arc<ostena_crypto::tls::ClientConfig>, SendError> {
    let bad = |e: &dyn std::fmt::Display| failed(UNUSABLE, format!("autorités : {e}"));
    let anchors = if let Some(pem) = authority {
        anchors_from_pem(pem.as_bytes()).map_err(|e| bad(&e))?
    } else {
        let pem = std::fs::read(SYSTEM_AUTHORITIES).map_err(|_| {
            failed(
                UNUSABLE,
                "ce serveur n'a pas d'autorités de certification : ajoutez celle de la destination",
            )
        })?;
        usable_anchors(anchors_from_pem(&pem).map_err(|e| bad(&e))?)
    };
    let tls = if classic {
        AlertTls::Classic
    } else {
        AlertTls::Frozen
    };
    alert_client_config(&anchors, tls).map_err(|e| bad(&e))
}
