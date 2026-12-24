//! What a paired client does from time to time: a core announces its grant
//! keys, its revoked agents and the sessions that ended, and both renew their certificate, with a
//! new key, once two thirds of its validity have passed.

use std::time::Duration;

use crate::client::{self, Endpoint, Session, State};
use crate::error::LinkError;
use crate::id::Id;
use crate::message::{GrantKeys, MAX_ENDED_SESSIONS, MAX_REVOKED_AGENTS};
use crate::store::IdentityStore;

/// What a client has to say; nothing for an agent.
#[derive(Debug, Clone, Default)]
pub struct Duties {
    /// The keys that verify the grants of this core.
    pub grant_keys: Option<GrantKeys>,
    /// Agents revoked and not told yet.
    pub revoked_agents: Vec<Id>,
    /// Grants of the sessions that ended and were not told yet.
    pub ended_sessions: Vec<Id>,
}

/// What a pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// What the vault knows of this client.
    pub state: State,
    /// The set of grant keys was sent.
    pub announced: bool,
    /// The revoked agents and the ended sessions were told; a core not
    /// validated cannot.
    pub revocations_sent: bool,
    /// End of validity of the new certificate, if there is one.
    pub renewed: Option<u64>,
}

/// When to renew a certificate valid from `not_before` to `not_after`.
pub fn due_at(not_before: u64, not_after: u64) -> u64 {
    not_before + not_after.saturating_sub(not_before) / 3 * 2
}

/// Connects once and does what is due at `now` (Unix seconds).
///
/// # Errors
///
/// [`LinkError`]: what was not done is to do again; the stored identity is
/// always usable.
pub async fn pass(
    endpoint: &Endpoint,
    store: &IdentityStore,
    now: u64,
    duties: &Duties,
) -> Result<Report, LinkError> {
    let stored = store.load()?;
    let mut session = Session::open(endpoint, &stored.identity).await?;
    let mut state = session.status().await?;
    let mut announced = false;
    if let Some(keys) = &duties.grant_keys {
        let ours = (keys.version, keys.fingerprint());
        if state.grant_keys != Some(ours) {
            session.announce(keys.clone()).await?;
            state.grant_keys = Some(ours);
            announced = true;
        }
    }
    if state.confirmed {
        for agents in duties.revoked_agents.chunks(MAX_REVOKED_AGENTS) {
            session.revoke_agents(agents.to_vec()).await?;
        }
        for grants in duties.ended_sessions.chunks(MAX_ENDED_SESSIONS) {
            session.sessions_ended(grants.to_vec()).await?;
        }
    }
    let revocations_sent = state.confirmed;
    let mut renewed = None;
    if now >= due_at(stored.not_before, stored.not_after) {
        let (key, pkcs8) = client::new_key()?;
        let issued = session.renew(&key).await?;
        store.save_renewed(&issued.certificate, &pkcs8, &stored)?;
        drop(session);
        // First use of the new certificate: the vault forgets the former.
        let mut session = Session::open(endpoint, &store.load()?.identity).await?;
        state = session.status().await?;
        renewed = Some(issued.not_after);
    }
    Ok(Report {
        state,
        announced,
        revocations_sent,
        renewed,
    })
}

/// The program that keeps its pairing up.
pub trait Client: Send + Sync {
    /// What there is to say now.
    fn duties(&self) -> impl Future<Output = Result<Duties, LinkError>> + Send;
    /// Called after each pass that succeeded.
    fn passed(&self, duties: &Duties, report: &Report);
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs [`pass`] every `period` until dropped. A state that lasts is logged
/// once.
pub async fn run(endpoint: Endpoint, store: IdentityStore, period: Duration, client: impl Client) {
    let mut last: Option<String> = None;
    loop {
        let result = match client.duties().await {
            Err(e) => Err(e),
            Ok(duties) => {
                let result = pass(&endpoint, &store, now(), &duties).await;
                if let Ok(report) = &result {
                    client.passed(&duties, report);
                }
                result
            }
        };
        let state = match &result {
            Ok(report) if report.state.confirmed => "ok".to_owned(),
            Ok(_) => "unconfirmed".to_owned(),
            Err(e) => e.code().to_owned(),
        };
        if last.as_ref() != Some(&state) {
            match &result {
                Ok(report) if report.state.confirmed => {
                    tracing::info!(event = "vault_link.up", peer = %report.state.id, "coffre joint");
                }
                Ok(report) => tracing::warn!(
                    event = "vault_link.unconfirmed",
                    peer = %report.state.id,
                    "appairage à valider sur le coffre (ostena vault peer confirm)"
                ),
                Err(e) => tracing::warn!(event = "vault_link.down", code = e.code(), "{e}"),
            }
        }
        last = Some(state);
        tokio::time::sleep(period).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewal_is_due_at_two_thirds() {
        assert_eq!(due_at(0, 90 * 86_400), 60 * 86_400);
        assert_eq!(due_at(100, 100), 100);
        assert_eq!(due_at(100, 50), 100);
    }
}
