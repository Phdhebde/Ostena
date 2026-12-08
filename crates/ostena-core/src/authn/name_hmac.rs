//! `POST /v1/audit/name-hmac` (`ostena audit hmac`): the keyed hash of a
//! login name, as `login.refused` writes it for a name that matches no
//! account (ADR-0016, amendment of 2026-12-07).
//!
//! The key never leaves the core: an auditor who wants to know whether a
//! given name was typed asks the core, signed by the key of their login
//! session like a logout. Only an active user of the `audit` role, on a
//! valid session, gets an answer; anyone else gets `AUTH-E001` after the
//! refusal floor. Each answer is written first to the audit chain
//! (`audit.name_hmac_computed`, granting: nothing is answered unless it is
//! recorded), with the hash, its key identifier and the length, never the
//! name. Each request spends one attempt of the address, like a login.

use std::net::SocketAddr;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::login::{self, NameHmacRequest, NameHmacResponse};
use ostena_common::api::web::{Channel, Role};

use super::{Cause, Failure, PgAuthenticator, user_event};
use crate::audit;
use crate::error::CoreError;
use crate::name_mac;
use crate::store::{i64_of, unix_now};

impl PgAuthenticator {
    /// Checks the session and the role of `request`, then hashes its name
    /// and records it.
    pub(super) async fn hash_name(
        &self,
        request: &NameHmacRequest,
        peer: SocketAddr,
    ) -> Result<NameHmacResponse, Failure> {
        let (session, subject, sha256) = self.signed(
            &request.signed_part(),
            &login::name_hmac_message(&request.login_session, request.issued_at, &request.name),
        )?;
        let Some(mac) = self.name_mac.clone() else {
            return Err(Failure::Broken(CoreError::Keys(
                "empreinte des identifiants indisponible : core.ssh.command_mac_key absente".into(),
            )));
        };
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        let auditor = is_auditor(&mut tx, session, &sha256, subject, now).await?;
        if !auditor {
            return Err(Failure::Refused(Cause::NotAuditor, Some(subject)));
        }
        let tag = mac.tag(&request.name);
        let length = request.name.len() as u64;
        // Granting, last statement before the commit: nothing is answered
        // unless the request is recorded.
        let appended = audit::append(
            &mut tx,
            user_event(EventKind::AuditNameHmacComputed, Outcome::Success, subject)
                .uuid(field::USER_ID, subject.to_bytes())
                .uuid(field::LOGIN_SESSION, session.to_bytes())
                .bytes(field::NAME_HMAC, tag)
                .text(field::KID, mac.kid())
                .u64(field::LENGTH, length)
                .text(field::ROLE, Role::Audit.as_str())
                .text(field::CLIENT_ADDR, peer.to_string())
                .text(field::CHANNEL, Channel::Cli.as_str()),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        let name_hmac = name_mac::hex(&tag);
        tracing::info!(
            event = "audit.name_hmac_computed",
            login_session = %session,
            user = %subject,
            name_hmac = name_hmac.as_str(),
            kid = mac.kid(),
            length,
            client_addr = %peer,
            "empreinte à clé d'un identifiant calculée pour le rôle audit"
        );
        Ok(NameHmacResponse {
            protocol: login::PROTOCOL,
            name_hmac,
            kid: mac.kid().to_owned(),
            length,
        })
    }
}

/// Whether the login session `session` (certificate `sha256`) of `subject`
/// is valid at `now` and its user active and of the audit role.
pub(super) async fn is_auditor(
    conn: &mut sqlx::PgConnection,
    session: ostena_tunnel::Uuid,
    sha256: &[u8; 32],
    subject: ostena_tunnel::Uuid,
    now: u64,
) -> Result<bool, CoreError> {
    let auditor = sqlx::query_scalar!(
        r#"SELECT true AS "auditor!" FROM login_session s
           JOIN app_user u ON u.id = s.user_id
           JOIN user_role r ON r.user_id = s.user_id AND r.role = 'audit'
           WHERE s.id = $1::text::uuid AND s.certificate_sha256 = $2
             AND s.user_id = $3::text::uuid AND s.revoked_at IS NULL
             AND s.expires_at > $4 AND u.state = 'active'"#,
        session.to_string(),
        &sha256[..],
        subject.to_string(),
        i64_of(now),
    )
    .fetch_optional(&mut *conn)
    .await?;
    Ok(auditor.is_some())
}
