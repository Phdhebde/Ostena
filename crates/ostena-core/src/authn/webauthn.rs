//! WebAuthn as a second factor (ADR-0021, PR 15 part 4): an assertion
//! checked in the transaction of the login, against the challenge of the
//! browser (consumed once) and the credential of the user (its counter
//! moved forward). A counter that does not move forward disables the
//! credential (`webauthn.credential_disabled`, protective).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{EventKind, Outcome, field};
use ostena_authn::Algorithm;
use ostena_authn::webauthn::{
    COSE_ES256, COSE_RS256, RelyingParty, Stored, WebAuthnError, verify_assertion,
};
use ostena_common::api::webauthn::WebAuthnAssertion;
use ostena_tunnel::Uuid;

use super::{Attempt, Cause, Failure, PgAuthenticator, refusal_event, user_event};
use crate::audit::{self, Tx};
use crate::store::{i64_of, uuid};

/// The relying party of the portal: the host and the exact origin of
/// `core.web.origin`, the admitted algorithms (ES256, and RS256 with
/// `core.web.webauthn_rs256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnRp {
    /// The RP ID.
    pub id: String,
    /// The origin.
    pub origin: String,
    /// The admitted algorithms, ES256 first.
    pub algorithms: Vec<Algorithm>,
}

impl WebAuthnRp {
    /// The relying party of `origin` (`https://host[:port]`, checked by the
    /// configuration); `rs256` admits RS256 besides ES256.
    pub fn new(origin: &str, rs256: bool) -> Self {
        let host = origin.strip_prefix("https://").unwrap_or(origin);
        let id = if let Some(v6) = host.strip_prefix('[') {
            v6.split(']').next().unwrap_or(v6)
        } else {
            host.split(':').next().unwrap_or(host)
        };
        let mut algorithms = vec![Algorithm::Es256];
        if rs256 {
            algorithms.push(Algorithm::Rs256);
        }
        Self {
            id: id.to_owned(),
            origin: origin.to_owned(),
            algorithms,
        }
    }

    /// For `ostena-authn`.
    pub fn relying_party(&self) -> RelyingParty<'_> {
        RelyingParty {
            id: &self.id,
            origin: &self.origin,
            algorithms: &self.algorithms,
        }
    }
}

/// The algorithm stored for a COSE algorithm number.
pub(crate) fn algorithm_of(cose: i32) -> Option<Algorithm> {
    match i64::from(cose) {
        COSE_ES256 => Some(Algorithm::Es256),
        COSE_RS256 => Some(Algorithm::Rs256),
        _ => None,
    }
}

/// The cause recorded for a refused assertion.
pub(super) fn cause_of(e: WebAuthnError) -> Cause {
    Cause::WebAuthn(e.code())
}

/// Why a second factor is refused.
pub(super) enum Refusal {
    /// A failure, counted towards the lockout.
    Count(Cause),
    /// A cloned authenticator: the credential is disabled.
    Cloned(Uuid),
}

impl PgAuthenticator {
    /// Checks `assertion` for `user` at `now` in `tx`: the challenge of the
    /// browser is consumed (whatever the outcome), the credential must be
    /// an active one of the user, and its counter moves forward.
    pub(super) async fn check_webauthn(
        &self,
        tx: &mut Tx<'_>,
        user: Uuid,
        assertion: &WebAuthnAssertion,
        now: u64,
    ) -> Result<Result<(), Refusal>, Failure> {
        let refuse = |e: WebAuthnError| Ok(Err(Refusal::Count(cause_of(e))));
        let Some(rp) = &self.webauthn else {
            return refuse(WebAuthnError::Challenge);
        };
        let Some(flow) = assertion.flow_sha256 else {
            return refuse(WebAuthnError::Challenge);
        };
        let challenge = sqlx::query_scalar!(
            r#"UPDATE federated_flow SET consumed_at = $2
               WHERE id = (SELECT id FROM federated_flow
                           WHERE browser_sha256 = $1 AND kind = 'webauthn-login'
                             AND consumed_at IS NULL AND expires_at > $2
                           ORDER BY created_at DESC LIMIT 1
                           FOR UPDATE)
               RETURNING challenge AS "challenge!""#,
            &flow[..],
            i64_of(now),
        )
        .fetch_optional(&mut **tx)
        .await?;
        let Some(challenge) = challenge else {
            return refuse(WebAuthnError::Challenge);
        };
        let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
        let (Some(id), Some(client), Some(data), Some(signature)) = (
            decode(&assertion.credential_id),
            decode(&assertion.client_data_json),
            decode(&assertion.authenticator_data),
            decode(&assertion.signature),
        ) else {
            return refuse(WebAuthnError::Signature);
        };
        // The user handle, if given, is the ID of the user we expect.
        if let Some(handle) = &assertion.user_handle
            && decode(handle).as_deref() != Some(&user.to_bytes()[..])
        {
            return Ok(Err(Refusal::Count(Cause::WebAuthnUnknown)));
        }
        let row = sqlx::query!(
            r#"SELECT id::text AS "id!", public_key, algorithm, sign_count
               FROM webauthn_credential
               WHERE credential_id = $1 AND user_id = $2::text::uuid AND disabled_at IS NULL
               FOR UPDATE"#,
            &id,
            user.to_string(),
        )
        .fetch_optional(&mut **tx)
        .await?;
        let Some(row) = row else {
            return Ok(Err(Refusal::Count(Cause::WebAuthnUnknown)));
        };
        let Some(algorithm) = algorithm_of(row.algorithm) else {
            return refuse(WebAuthnError::Algorithm);
        };
        let stored = Stored {
            public_key: &row.public_key,
            algorithm,
            sign_count: u32::try_from(row.sign_count).unwrap_or(u32::MAX),
        };
        let credential = uuid(&row.id)?;
        match verify_assertion(
            &client,
            &data,
            &signature,
            &challenge,
            &rp.relying_party(),
            &stored,
        ) {
            Ok(count) => {
                sqlx::query!(
                    "UPDATE webauthn_credential SET sign_count = $2, last_used_at = now()
                     WHERE id = $1::text::uuid",
                    credential.to_string(),
                    i64::from(count),
                )
                .execute(&mut **tx)
                .await?;
                Ok(Ok(()))
            }
            Err(WebAuthnError::Counter) => Ok(Err(Refusal::Cloned(credential))),
            Err(e) => refuse(e),
        }
    }

    /// A counter that went back: the credential is disabled, the refusal
    /// and the disabling written in `tx` (protective), then committed. Not
    /// counted towards the lockout: nothing was guessed.
    pub(super) async fn disable_cloned(
        &self,
        mut tx: Tx<'_>,
        a: &Attempt<'_>,
        credential: Uuid,
    ) -> Failure {
        let cause = cause_of(WebAuthnError::Counter);
        let disabled = sqlx::query!(
            "UPDATE webauthn_credential SET disabled_at = now()
             WHERE id = $1::text::uuid AND disabled_at IS NULL",
            credential.to_string(),
        )
        .execute(&mut *tx)
        .await;
        if let Err(e) = disabled {
            return Failure::Broken(e.into());
        }
        let refused = audit::append_protective(
            &mut tx,
            refusal_event(cause, Some(a.user), a.name, a.peer, a.channel, None),
        )
        .await;
        let event = user_event(
            EventKind::WebAuthnCredentialDisabled,
            Outcome::Success,
            a.user,
        )
        .uuid(field::USER_ID, a.user.to_bytes())
        .uuid(field::AUTHENTICATOR_ID, credential.to_bytes())
        .text(
            field::REASON,
            "compteur de signatures qui recule (WAN-E005)",
        );
        let logged = audit::append_protective(&mut tx, event).await;
        if let Err(e) = tx.commit().await {
            return Failure::Broken(e.into());
        }
        let appended: Vec<_> = refused.into_iter().chain(logged).collect();
        if !appended.is_empty() {
            self.recorder.critical(&appended);
        }
        tracing::warn!(
            event = "webauthn.credential_disabled",
            user = %a.user,
            authenticator = %credential,
            code = "WAN-E005",
            "authentificateur désactivé : compteur de signatures qui recule (clone possible)"
        );
        Failure::Recorded(cause, a.user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relying_party_of_the_origin() {
        let rp = WebAuthnRp::new("https://bastion.example:8443", false);
        assert_eq!(rp.id, "bastion.example");
        assert_eq!(rp.origin, "https://bastion.example:8443");
        assert_eq!(rp.algorithms, [Algorithm::Es256]);
        let rp = WebAuthnRp::new("https://bastion.example", true);
        assert_eq!(rp.id, "bastion.example");
        assert_eq!(rp.algorithms, [Algorithm::Es256, Algorithm::Rs256]);
        assert_eq!(algorithm_of(-7), Some(Algorithm::Es256));
        assert_eq!(algorithm_of(-257), Some(Algorithm::Rs256));
        assert_eq!(algorithm_of(-8), None);
    }
}
