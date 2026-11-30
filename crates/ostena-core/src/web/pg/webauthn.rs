//! The WebAuthn authenticators of the PostgreSQL store (ADR-0021): the
//! challenges (`federated_flow`, kinds `webauthn-login` and
//! `webauthn-register`), the registration, the list and the removal of the
//! authenticators of a user (`webauthn_credential`). The assertions are
//! checked by the authenticator, in the transaction of the login
//! ([`crate::authn`]).

use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::StatusCode;
use ostena_audit::{EventKind, Outcome, field};
use ostena_authn::webauthn::{self, WebAuthnError};
use ostena_common::api::webauthn::{
    MAX_CREDENTIALS, WebAuthnChallenge, WebAuthnCreation, WebAuthnCredentialItem,
    WebAuthnCredentialList, WebAuthnRegistration,
};
use ostena_tunnel::Uuid;

use super::PgWebBackend;
use super::sso::{FLOW_RETENTION_SECS, PURGE_BATCH};
use crate::api::ApiError;
use crate::audit::{self, Tx};
use crate::authn::{WebAuthnRp, algorithm_of};
use crate::error::CoreError;
use crate::store::{i64_of, unix_now};
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::web::webauthn::{CHALLENGE_SECS, TIMEOUT_MS};

/// The source written in `federated_flow` for a WebAuthn ceremony.
const FLOW_SOURCE: &str = "webauthn";
/// The RP name shown by the authenticators.
const RP_NAME: &str = "Ostena";

fn broken(e: &CoreError) -> WebError {
    super::sso::unavailable(e)
}

fn db(e: sqlx::Error) -> WebError {
    broken(&e.into())
}

/// A refused registration: its `WAN-E00n` code, told to the user (who is
/// authenticated).
fn refused(e: WebAuthnError) -> WebError {
    WebError::refused(StatusCode::BAD_REQUEST, e.code(), e.to_string())
}

/// `WAN-E006`: WebAuthn is off, or the user has too many authenticators.
fn unavailable(message: &'static str) -> WebError {
    WebError::refused(StatusCode::CONFLICT, "WAN-E006", message)
}

fn timestamp(t: i64) -> u64 {
    u64::try_from(t).unwrap_or(0)
}

impl PgWebBackend {
    fn relying_party(&self) -> Result<&WebAuthnRp, WebError> {
        self.auth
            .webauthn()
            .ok_or_else(|| unavailable("WebAuthn n'est pas actif sur ce core"))
    }

    /// A new challenge of `kind` for the browser `browser_sha256` (and
    /// `user` for a registration), the expired flows purged first.
    async fn new_challenge(
        &self,
        kind: &str,
        browser_sha256: [u8; 32],
        user: Option<Uuid>,
    ) -> Result<[u8; 32], WebError> {
        let pool = self.auth.pool();
        let now = unix_now();
        sqlx::query!(
            "DELETE FROM federated_flow WHERE id IN
                 (SELECT id FROM federated_flow WHERE expires_at < $1 LIMIT $2)",
            i64_of(now.saturating_sub(FLOW_RETENTION_SECS)),
            PURGE_BATCH,
        )
        .execute(pool)
        .await
        .map_err(db)?;
        let challenge = ostena_crypto::rand::array::<32>()
            .map_err(|_| WebError::from(ApiError::unavailable()))?;
        let id = Uuid::random().map_err(|_| WebError::from(ApiError::unavailable()))?;
        sqlx::query!(
            "INSERT INTO federated_flow
                 (id, source, kind, browser_sha256, user_id, challenge, created_at, expires_at)
             VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid, $6, $7, $8)",
            id.to_string(),
            FLOW_SOURCE,
            kind,
            &browser_sha256[..],
            user.map(|u| u.to_string()),
            &challenge[..],
            i64_of(now),
            i64_of(now + CHALLENGE_SECS),
        )
        .execute(pool)
        .await
        .map_err(db)?;
        Ok(challenge)
    }

    /// `POST /api/v1/webauthn/challenge`.
    pub(super) async fn assertion_challenge(
        &self,
        browser_sha256: [u8; 32],
    ) -> Result<WebAuthnChallenge, WebError> {
        let rp_id = self.relying_party()?.id.clone();
        let challenge = self
            .new_challenge("webauthn-login", browser_sha256, None)
            .await?;
        Ok(WebAuthnChallenge {
            challenge: URL_SAFE_NO_PAD.encode(challenge),
            rp_id,
            timeout_ms: TIMEOUT_MS,
        })
    }

    /// `POST /api/v1/webauthn/credentials/challenge`.
    pub(super) async fn creation_challenge(
        &self,
        session: &SessionRecord,
        browser_sha256: [u8; 32],
    ) -> Result<WebAuthnCreation, WebError> {
        let rp = self.relying_party()?.clone();
        let existing = sqlx::query_scalar!(
            "SELECT credential_id FROM webauthn_credential
             WHERE user_id = $1::text::uuid AND disabled_at IS NULL
             ORDER BY created_at",
            session.user.to_string(),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(db)?;
        if existing.len() >= MAX_CREDENTIALS {
            return Err(unavailable("16 authentificateurs au plus par utilisateur"));
        }
        let challenge = self
            .new_challenge("webauthn-register", browser_sha256, Some(session.user))
            .await?;
        Ok(WebAuthnCreation {
            challenge: URL_SAFE_NO_PAD.encode(challenge),
            rp_id: rp.id,
            rp_name: RP_NAME.to_owned(),
            user_id: URL_SAFE_NO_PAD.encode(session.user.to_bytes()),
            user_name: session.username.clone(),
            user_display_name: session.display_name.clone(),
            algorithms: rp
                .algorithms
                .iter()
                .filter_map(|a| webauthn::cose_algorithm(*a))
                .collect(),
            exclude_credentials: existing
                .iter()
                .map(|id| URL_SAFE_NO_PAD.encode(id))
                .collect(),
            timeout_ms: TIMEOUT_MS,
        })
    }

    /// `POST /api/v1/webauthn/credentials`: checks the registration against
    /// the challenge of the browser, stores the authenticator and gives the
    /// session the cookie `cookie_sha256` (a new authentication means).
    pub(super) async fn register_credential(
        &self,
        session: &SessionRecord,
        registration: &WebAuthnRegistration,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> Result<WebAuthnCredentialItem, WebError> {
        let rp = self.relying_party()?.clone();
        let flow = registration
            .flow_sha256
            .ok_or_else(|| refused(WebAuthnError::Challenge))?;
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
        let (Some(id), Some(client), Some(object)) = (
            decode(&registration.credential_id),
            decode(&registration.client_data_json),
            decode(&registration.attestation_object),
        ) else {
            return Err(refused(WebAuthnError::Signature));
        };
        let now = unix_now();
        let mut tx = self.auth.pool().begin().await.map_err(db)?;
        let challenge = consume_registration(&mut tx, flow, session.user, now).await?;
        let new = webauthn::verify_registration(&client, &object, &challenge, &rp.relying_party())
            .map_err(refused)?;
        // The ID the browser reports is the one the authenticator attested.
        if new.id != id {
            return Err(refused(WebAuthnError::Signature));
        }
        let active = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM webauthn_credential
               WHERE user_id = $1::text::uuid AND disabled_at IS NULL"#,
            session.user.to_string(),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if usize::try_from(active).unwrap_or(usize::MAX) >= MAX_CREDENTIALS {
            return Err(unavailable("16 authentificateurs au plus par utilisateur"));
        }
        let credential = Uuid::random().map_err(|_| WebError::from(ApiError::unavailable()))?;
        let cose = webauthn::cose_algorithm(new.algorithm).unwrap_or(webauthn::COSE_ES256);
        let row = sqlx::query!(
            r#"INSERT INTO webauthn_credential
                   (id, user_id, credential_id, public_key, algorithm, sign_count, name)
               VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7)
               ON CONFLICT (credential_id) DO NOTHING
               RETURNING extract(epoch FROM created_at)::bigint AS "created_at!""#,
            credential.to_string(),
            session.user.to_string(),
            &new.id,
            &new.public_key,
            i32::try_from(cose).unwrap_or(-7),
            i64::from(new.sign_count),
            registration.name.trim(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(row) = row else {
            return Err(WebError::refused(
                StatusCode::CONFLICT,
                "WAN-E006",
                "authentificateur déjà enregistré",
            ));
        };
        // A new means of authentication: a new cookie value (ADR-0020).
        sqlx::query!(
            "UPDATE web_session SET cookie_sha256 = $2 WHERE login_session_id = $1::text::uuid",
            session.login_session.to_string(),
            &cookie_sha256[..],
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let algorithm = new.algorithm.jose();
        let event = crate::authn::user_event(
            EventKind::WebAuthnCredentialRegistered,
            Outcome::Success,
            session.user,
        )
        .uuid(field::USER_ID, session.user.to_bytes())
        .uuid(field::AUTHENTICATOR_ID, credential.to_bytes())
        .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
        .text(field::SIGNATURE_ALGORITHM, algorithm)
        .text(field::CLIENT_ADDR, peer.to_string());
        let appended = audit::append(&mut tx, event)
            .await
            .map_err(|e| broken(&e))?;
        tx.commit().await.map_err(db)?;
        self.auth.recorder().critical(&[appended]);
        log_registered(
            session.user,
            credential,
            (algorithm, new.algorithm.is_rsa()),
            peer,
        );
        Ok(WebAuthnCredentialItem {
            id: credential.to_string(),
            name: registration.name.trim().to_owned(),
            algorithm: algorithm.to_owned(),
            created_at: timestamp(row.created_at),
            last_used_at: None,
        })
    }

    /// `GET /api/v1/webauthn/credentials`.
    pub(super) async fn credentials(
        &self,
        session: &SessionRecord,
    ) -> Result<WebAuthnCredentialList, WebError> {
        let rows = sqlx::query!(
            r#"SELECT id::text AS "id!", name, algorithm,
                      extract(epoch FROM created_at)::bigint AS "created_at!",
                      extract(epoch FROM last_used_at)::bigint AS last_used_at
               FROM webauthn_credential
               WHERE user_id = $1::text::uuid AND disabled_at IS NULL
               ORDER BY created_at
               LIMIT 16"#,
            session.user.to_string(),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(db)?;
        let credentials = rows
            .into_iter()
            .map(|r| WebAuthnCredentialItem {
                id: r.id,
                name: r.name,
                algorithm: algorithm_of(r.algorithm)
                    .map_or("ES256", ostena_authn::Algorithm::jose)
                    .to_owned(),
                created_at: timestamp(r.created_at),
                last_used_at: r.last_used_at.map(timestamp),
            })
            .collect();
        Ok(WebAuthnCredentialList { credentials })
    }

    /// `DELETE /api/v1/webauthn/credentials/{id}`: disables an
    /// authenticator of the user of `session`; `false` if it has none of
    /// that ID.
    pub(super) async fn disable_credential(
        &self,
        session: &SessionRecord,
        id: Uuid,
        peer: SocketAddr,
    ) -> Result<bool, WebError> {
        let mut tx = self.auth.pool().begin().await.map_err(db)?;
        let done = sqlx::query!(
            "UPDATE webauthn_credential SET disabled_at = now()
             WHERE id = $1::text::uuid AND user_id = $2::text::uuid AND disabled_at IS NULL",
            id.to_string(),
            session.user.to_string(),
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        if done == 0 {
            return Ok(false);
        }
        let event = crate::authn::user_event(
            EventKind::WebAuthnCredentialDisabled,
            Outcome::Success,
            session.user,
        )
        .uuid(field::USER_ID, session.user.to_bytes())
        .uuid(field::AUTHENTICATOR_ID, id.to_bytes())
        .text(field::REASON, "retiré par son utilisateur")
        .text(field::CLIENT_ADDR, peer.to_string());
        let appended = audit::append_protective(&mut tx, event).await;
        tx.commit().await.map_err(db)?;
        if let Some(appended) = appended {
            self.auth.recorder().critical(&[appended]);
        }
        tracing::info!(
            event = "webauthn.credential_disabled",
            user = %session.user,
            authenticator = %id,
            client_addr = %peer,
            "authentificateur WebAuthn retiré par son utilisateur"
        );
        Ok(true)
    }
}

/// Consumes the registration challenge of `user` bound to the browser
/// cookie `flow` at `now`.
async fn consume_registration(
    tx: &mut Tx<'_>,
    flow: [u8; 32],
    user: Uuid,
    now: u64,
) -> Result<Vec<u8>, WebError> {
    sqlx::query_scalar!(
        r#"UPDATE federated_flow SET consumed_at = $3
           WHERE id = (SELECT id FROM federated_flow
                       WHERE browser_sha256 = $1 AND kind = 'webauthn-register'
                         AND user_id = $2::text::uuid
                         AND consumed_at IS NULL AND expires_at > $3
                       ORDER BY created_at DESC LIMIT 1
                       FOR UPDATE)
           RETURNING challenge AS "challenge!""#,
        &flow[..],
        user.to_string(),
        i64_of(now),
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db)?
    .ok_or_else(|| refused(WebAuthnError::Challenge))
}

/// The records of a registered authenticator; an RSA one is the accepted
/// deviation `CFG-P025`.
fn log_registered(
    user: Uuid,
    credential: Uuid,
    (algorithm, rsa): (&'static str, bool),
    peer: SocketAddr,
) {
    tracing::info!(
        event = "webauthn.credential_registered",
        user = %user,
        authenticator = %credential,
        signature_algorithm = algorithm,
        client_addr = %peer,
        "authentificateur WebAuthn enregistré"
    );
    if rsa {
        tracing::warn!(
            event = "webauthn.rsa_registered",
            code = "CFG-P025",
            user = %user,
            authenticator = %credential,
            "authentificateur WebAuthn RS256 enregistré (écart accepté, ADR-0009)"
        );
    }
}
