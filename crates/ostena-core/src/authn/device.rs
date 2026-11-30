//! Device authorizations of `ostena login --device` (RFC 8628, ADR-0021,
//! amendment of 2026-11-30).
//!
//! A workstation without a browser at hand, or whose user signs in with a
//! factor only the portal knows (a Kerberos ticket, a federated source),
//! asks for a device code and a user code. The user, signed in to the
//! portal for less than five minutes, types the user code, sees the
//! address and the key fingerprint of the workstation, and approves or
//! denies. The next poll of the workstation then gets the login session of
//! that user, for the public key it gave at the start.
//!
//! - **Codes**: the device code, 256 random bits, is a bearer secret of
//!   the workstation; the core keeps its SHA-256 only. The user code, 8
//!   letters of 20 (about 2^34.6), lives 10 minutes; at most
//!   [`MAX_PENDING`] codes are pending at once, [`MAX_PENDING_PER_SOURCE`]
//!   from one address, so a guess has less than one chance in 2^24.
//! - **Polls**: every [`DEVICE_INTERVAL_SECS`] at most; a faster poll is
//!   told `slow_down` (`AUTH-E008`) and pushed back. An approved code opens
//!   one session, once: the row is consumed in the transaction that opens
//!   it, after the user is locked and checked active again.
//! - **Records**: `device.requested`, `device.approved`, `device.denied`,
//!   and `login.succeeded` with `auth_method = device` and the
//!   authorization's identifier.

use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::device::{
    DEVICE_EXPIRES_SECS, DEVICE_INTERVAL_SECS, DeviceAuthorizeRequest, DeviceAuthorizeResponse,
    DeviceInfo, DeviceTokenRequest, USER_CODE_ALPHABET, USER_CODE_LEN, display_user_code,
};
use ostena_common::api::login::{LoginResponse, PROTOCOL};
use ostena_common::secret::SecretString;
use ostena_crypto::p256::VerifyingKey;
use ostena_tunnel::Uuid;

use super::{Failure, Granted, PgAuthenticator, broken, decode_public, user_event};
use crate::api::{ApiCode, ApiError};
use crate::audit;
use crate::error::CoreError;
use crate::login as sessions;
use crate::store::{i64_of, truncate, unix_now, uuid};

/// Pending device authorizations at once, in all.
pub const MAX_PENDING: i64 = 1024;
/// Pending device authorizations at once from one address.
pub const MAX_PENDING_PER_SOURCE: i64 = 5;

fn random_codes() -> Result<([u8; 32], String), CoreError> {
    let device =
        ostena_crypto::rand::array::<32>().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
    let mut user = String::with_capacity(USER_CODE_LEN);
    while user.len() < USER_CODE_LEN {
        let bytes = ostena_crypto::rand::array::<16>()
            .map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        // 240 is the largest multiple of 20 under 256: no bias.
        for b in bytes.into_iter().filter(|b| *b < 240) {
            if user.len() < USER_CODE_LEN {
                user.push(char::from(USER_CODE_ALPHABET[usize::from(b % 20)]));
            }
        }
    }
    Ok((device, user))
}

fn device_digest(code: &SecretString) -> [u8; 32] {
    // SECRET-EXPOSURE: the device code is hashed, never stored.
    #[expect(clippy::disallowed_methods)]
    let digest = ostena_crypto::sha256::digest(code.expose_secret().as_bytes());
    digest
}

fn rate_limited() -> ApiError {
    ApiError::new(
        ApiCode::RateLimited,
        "trop de demandes d'autorisation de poste en cours, réessayez plus tard",
    )
}

fn expired() -> ApiError {
    ApiError::new(
        ApiCode::DeviceExpired,
        "code de poste inconnu, expiré ou déjà utilisé : relancez ostena login --device",
    )
}

impl PgAuthenticator {
    /// `POST /v1/device/authorize`.
    pub(crate) async fn device_start(
        &self,
        request: DeviceAuthorizeRequest,
        peer: SocketAddr,
    ) -> Result<DeviceAuthorizeResponse, ApiError> {
        let Some(uri) = &self.device_uri else {
            return Err(ApiError::new(
                ApiCode::Unavailable,
                "autorisation de poste indisponible : le portail n'est pas configuré",
            ));
        };
        let Some(public) = decode_public(&request.p256_public) else {
            return Err(ApiError::new(
                ApiCode::PublicKey,
                "clé publique refusée : point P-256 non compressé attendu",
            ));
        };
        self.start(&public, request.ttl_secs, peer)
            .await
            .map_err(|e| match e {
                Started::Full => rate_limited(),
                Started::Broken(e) => broken(&e),
            })
            .map(|(device_code, user_code)| DeviceAuthorizeResponse {
                protocol: PROTOCOL,
                device_code,
                user_code: display_user_code(&user_code),
                verification_uri: uri.clone(),
                expires_in: DEVICE_EXPIRES_SECS,
                interval: DEVICE_INTERVAL_SECS,
            })
    }

    async fn start(
        &self,
        public: &VerifyingKey,
        ttl_secs: Option<u64>,
        peer: SocketAddr,
    ) -> Result<(SecretString, String), Started> {
        let now = unix_now();
        let client = peer.ip().to_string();
        let mut tx = self.pool.begin().await.map_err(CoreError::from)?;
        sqlx::query!(
            "DELETE FROM device_authorization WHERE expires_at <= $1",
            i64_of(now),
        )
        .execute(&mut *tx)
        .await
        .map_err(CoreError::from)?;
        let counts = sqlx::query!(
            r#"SELECT count(*) AS "all!",
                      count(*) FILTER (WHERE client_addr = $1) AS "source!"
               FROM device_authorization WHERE state = 'pending'"#,
            client,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(CoreError::from)?;
        if counts.all >= MAX_PENDING || counts.source >= MAX_PENDING_PER_SOURCE {
            return Err(Started::Full);
        }
        let id = sessions::new_session_id()?;
        // A user code already pending is drawn again.
        for _ in 0..4 {
            let (device, user_code) = random_codes()?;
            let device_code = SecretString::from(URL_SAFE_NO_PAD.encode(device));
            let inserted = sqlx::query_scalar!(
                r#"INSERT INTO device_authorization
                       (id, device_code_sha256, user_code, p256_public, ttl_secs, client_addr,
                        requested_at, expires_at, next_poll_at)
                   VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $7)
                   ON CONFLICT (user_code) DO NOTHING
                   RETURNING true AS "inserted!""#,
                id.to_string(),
                &device_digest(&device_code)[..],
                user_code,
                &public.to_bytes()[..],
                ttl_secs.map(i64_of),
                client,
                i64_of(now),
                i64_of(now + DEVICE_EXPIRES_SECS),
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(CoreError::from)?;
            if inserted.is_none() {
                continue;
            }
            let event = Event::new(
                EventKind::DeviceRequested,
                Outcome::Success,
                ActorKind::Peer,
                client.clone(),
            )
            .uuid(field::DEVICE_AUTHORIZATION, id.to_bytes())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(field::FINGERPRINT, ostena_ssh::keys::fingerprint(public))
            .u64(field::EXPIRES_AT, now + DEVICE_EXPIRES_SECS);
            let appended = audit::append(&mut tx, event).await?;
            tx.commit().await.map_err(CoreError::from)?;
            self.recorder.critical(&[appended]);
            tracing::info!(
                event = "device.requested",
                device_authorization = %id,
                client_addr = %peer,
                "autorisation de poste demandée"
            );
            return Ok((device_code, user_code));
        }
        Err(Started::Full)
    }

    /// `POST /v1/device/token`.
    pub(crate) async fn device_poll(
        &self,
        request: DeviceTokenRequest,
        peer: SocketAddr,
    ) -> Result<LoginResponse, ApiError> {
        match self.poll(&device_digest(&request.device_code), peer).await {
            Ok(response) => Ok(response),
            Err(Polled::Refused(e)) => Err(e),
            Err(Polled::Broken(e)) => Err(broken(&e)),
        }
    }

    async fn poll(&self, digest: &[u8; 32], peer: SocketAddr) -> Result<LoginResponse, Polled> {
        let now = unix_now();
        let mut tx = self.pool.begin().await.map_err(CoreError::from)?;
        let row = sqlx::query!(
            r#"SELECT id::text AS "id!", state, user_id::text AS "user?", p256_public,
                      ttl_secs, expires_at, next_poll_at
               FROM device_authorization WHERE device_code_sha256 = $1 FOR UPDATE"#,
            &digest[..],
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(CoreError::from)?;
        let Some(row) = row else {
            return Err(Polled::Refused(expired()));
        };
        let expires_at = u64::try_from(row.expires_at).unwrap_or(0);
        if expires_at <= now || row.state == "consumed" {
            return Err(Polled::Refused(expired()));
        }
        let early = u64::try_from(row.next_poll_at).unwrap_or(0) > now;
        // Too early: pushed back by one more interval (RFC 8628 § 3.5).
        let next = now + if early { 2 } else { 1 } * DEVICE_INTERVAL_SECS;
        let state = if early { "early" } else { row.state.as_str() };
        let consume = state == "approved" || state == "denied";
        sqlx::query!(
            "UPDATE device_authorization
             SET next_poll_at = $2,
                 state = CASE WHEN $3 THEN 'consumed' ELSE state END
             WHERE id = $1::text::uuid",
            row.id,
            i64_of(next),
            consume,
        )
        .execute(&mut *tx)
        .await
        .map_err(CoreError::from)?;
        let refusal = match state {
            "early" => Some(ApiError::new(
                ApiCode::DeviceSlowDown,
                "interrogation trop rapprochée : attendez 5 s de plus",
            )),
            "pending" => Some(ApiError::new(
                ApiCode::DevicePending,
                "autorisation en attente de confirmation dans le portail",
            )),
            "denied" => Some(ApiError::new(
                ApiCode::DeviceDenied,
                "autorisation refusée dans le portail",
            )),
            _ => None,
        };
        let (None, Some(user)) = (refusal.as_ref(), row.user.as_deref()) else {
            tx.commit().await.map_err(CoreError::from)?;
            return Err(Polled::Refused(refusal.unwrap_or_else(expired)));
        };
        let user = uuid(user)?;
        let public = VerifyingKey::from_bytes(
            row.p256_public
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Keys("clé de poste illisible".into()))?,
        )
        .map_err(|_| CoreError::Keys("clé de poste illisible".into()))?;
        // The user again, locked before the session opens (ADR-0014):
        // disabled since the approval, nothing opens.
        let active = sqlx::query_scalar!(
            r#"SELECT state = 'active' AS "active!" FROM app_user
               WHERE id = $1::text::uuid FOR SHARE"#,
            user.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(CoreError::from)?;
        if active != Some(true) {
            tx.commit().await.map_err(CoreError::from)?;
            return Err(Polled::Refused(ApiError::new(
                ApiCode::DeviceDenied,
                "le compte qui a approuvé n'est plus actif",
            )));
        }
        let granted = Granted {
            user,
            peer,
            now,
            rehashed: false,
            second_factor: "portal",
            auth_method: "device",
            device: Some(uuid(&row.id)?),
        };
        let ttl = row.ttl_secs.and_then(|t| u64::try_from(t).ok());
        self.open_cli(tx, granted, &public, ttl)
            .await
            .map_err(|e| match e {
                Failure::Broken(e) => Polled::Broken(e),
                Failure::Refused(..) | Failure::Recorded(..) => {
                    Polled::Refused(ApiError::invalid_credentials())
                }
            })
    }

    /// The pending authorization of `user_code` (canonical), for its
    /// confirmation in the portal.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the store fails.
    pub async fn device_lookup(&self, user_code: &str) -> Result<Option<DeviceInfo>, CoreError> {
        let row = sqlx::query!(
            r#"SELECT client_addr, requested_at, expires_at, p256_public
               FROM device_authorization
               WHERE user_code = $1 AND state = 'pending' AND expires_at > $2"#,
            user_code,
            i64_of(unix_now()),
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| {
            info(
                user_code,
                r.client_addr,
                r.requested_at,
                r.expires_at,
                &r.p256_public,
            )
        }))
    }

    /// Approves or denies the pending authorization of `user_code`
    /// (canonical) as `user`, from the portal at `peer`. `None` if there
    /// is no such pending authorization.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the store or the audit chain fails.
    pub async fn device_decide(
        &self,
        user: Uuid,
        user_code: &str,
        approve: bool,
        peer: SocketAddr,
    ) -> Result<Option<DeviceInfo>, CoreError> {
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query!(
            r#"UPDATE device_authorization
               SET state = CASE WHEN $3 THEN 'approved' ELSE 'denied' END,
                   user_id = $4::text::uuid, decided_at = $2
               WHERE user_code = $1 AND state = 'pending' AND expires_at > $2
               RETURNING id::text AS "id!", client_addr, requested_at, expires_at,
                         p256_public"#,
            user_code,
            i64_of(now),
            approve,
            user.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id = uuid(&row.id)?;
        let info = info(
            user_code,
            row.client_addr,
            row.requested_at,
            row.expires_at,
            &row.p256_public,
        );
        let (kind, outcome) = if approve {
            (EventKind::DeviceApproved, Outcome::Success)
        } else {
            (EventKind::DeviceDenied, Outcome::Failure)
        };
        let event = user_event(kind, outcome, user)
            .uuid(field::USER_ID, user.to_bytes())
            .uuid(field::DEVICE_AUTHORIZATION, id.to_bytes())
            .text(field::CLIENT_ADDR, truncate(&info.client_addr))
            .text(field::SOURCE, peer.ip().to_string())
            .text(field::FINGERPRINT, info.key_fingerprint.clone());
        // An approval is granting: no record, no approval. A denial is
        // protective: it holds even if its record cannot be written.
        let appended = if approve {
            Some(audit::append(&mut tx, event).await?)
        } else {
            audit::append_protective(&mut tx, event).await
        };
        tx.commit().await?;
        self.recorder.critical(appended.as_slice());
        tracing::info!(
            event = if approve { "device.approved" } else { "device.denied" },
            device_authorization = %id,
            user = %user,
            "autorisation de poste décidée"
        );
        Ok(Some(info))
    }
}

fn info(
    user_code: &str,
    client_addr: String,
    requested_at: i64,
    expires_at: i64,
    public: &[u8],
) -> DeviceInfo {
    let key_fingerprint = <[u8; 65]>::try_from(public)
        .ok()
        .and_then(|p| VerifyingKey::from_bytes(&p).ok())
        .map_or_else(String::new, |k| ostena_ssh::keys::fingerprint(&k));
    DeviceInfo {
        user_code: display_user_code(user_code),
        client_addr,
        requested_at: u64::try_from(requested_at).unwrap_or(0),
        expires_at: u64::try_from(expires_at).unwrap_or(0),
        key_fingerprint,
    }
}

enum Started {
    Full,
    Broken(CoreError),
}

impl From<CoreError> for Started {
    fn from(e: CoreError) -> Self {
        Self::Broken(e)
    }
}

enum Polled {
    Refused(ApiError),
    Broken(CoreError),
}

impl From<CoreError> for Polled {
    fn from(e: CoreError) -> Self {
        Self::Broken(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_are_drawn_from_the_alphabet() {
        for _ in 0..200 {
            let (device, user) = random_codes().unwrap();
            assert_eq!(device.len(), 32);
            assert!(
                ostena_common::api::device::user_code_from(&user).as_deref() == Some(&user[..]),
                "{user}"
            );
        }
    }
}
