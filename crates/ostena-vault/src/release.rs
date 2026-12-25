//! The release of a secret against a grant (ADR-0038, sections 5 and 6).
//!
//! The vault believes neither the agent nor the core alone. A secret leaves
//! after seven checks, in this order:
//!
//! 1. the agent is one the vault knows, and it signed the request;
//! 2. the grant is signed by a core that an administrator confirmed, and is
//!    valid now;
//! 3. it is for the gateway group of this agent;
//! 4. it is bound to this login session and this account;
//! 5. a sheet covers this account on this resource, for this group; for a
//!    certificate, an administrator said where this agent connects from;
//! 6. not too many secrets left lately;
//! 7. it never served here.
//!
//! The grant is spent, and `secret.released` written, in **one
//! transaction**, committed before the answer is sent. An answer lost on its
//! way costs a session, never a second release.
//!
//! **SSH.** No secret leaves: after the same checks, the vault certifies the
//! key that the agent made for this session ([`ostena_ssh::target_cert`]).
//! The certificate travels as a password would, in an envelope bound to the
//! destinations.
//!
//! **Older than the unsealing: refused.** A database restored from a backup
//! has forgotten the grants served since. The vault does not have to notice
//! it: whatever the database is, it was put back while the service was
//! stopped, so before an unsealing, and a grant issued before the last
//! unsealing is refused.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_common::config::VaultLimitsConfig;
use ostena_common::secret::SecretBytes;
use ostena_grant::{Binding, Grant, GrantError, KeySet, Policy, Protocol, SignedGrant, Verifier};
use ostena_ssh::keys as ssh_keys;
use ostena_vault_proto::message::Answer;
use ostena_vault_proto::release::{Purpose, ReleaseRequest};
use tokio::time::Instant;

use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, Tx, done, event};
use crate::peers::{Body, now};
use crate::rotation::{self, IN_INCIDENT, IN_PROGRESS};
use crate::secrets;
use crate::sheet::{Destination, Kind, Stage};
use crate::ssh;
use crate::vault::{Keyring, Vault, signer};

/// A served grant is remembered this long after its end.
const KEPT: Duration = Duration::from_hours(1);
/// Clock difference admitted with the core.
pub(crate) const SKEW_SECS: u64 = 5;
/// Refusals of one agent recorded in the journal over a minute; the others
/// are in the log of the service.
const RECORDED_PER_MINUTE: u32 = 60;
/// Longest list of destinations in a record, in bytes.
const MAX_LISTED: usize = 1000;

/// How the request of an agent came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// On the connection of the agent.
    Direct,
    /// Carried by this core.
    Relayed(Id),
}

impl Path {
    fn note(self, record: Event) -> Event {
        match self {
            Self::Direct => record.text(field::PATH, "direct"),
            Self::Relayed(core) => record
                .text(field::PATH, "relayed")
                .uuid(field::PEER_ID, core.to_bytes()),
        }
    }
}

/// The releases side of [`Vault`].
#[derive(Default)]
pub(crate) struct Releases {
    /// Held from the count of the releases to the commit of one more.
    pub(crate) gate: tokio::sync::Mutex<()>,
    /// Refusals recorded lately, by agent.
    refusals: Mutex<HashMap<Id, (Instant, u32)>>,
}

impl Releases {
    /// Whether one more refusal of `agent`, or of a core, goes to the
    /// journal.
    pub(crate) fn records(&self, agent: Id) -> bool {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        let (since, count) = refusals.entry(agent).or_insert((Instant::now(), 0));
        if since.elapsed() >= Duration::from_mins(1) {
            (*since, *count) = (Instant::now(), 0);
        }
        *count = count.saturating_add(1);
        *count <= RECORDED_PER_MINUTE
    }
}

/// Released over the last minute and the last hour.
struct Counts {
    agent_minute: i64,
    agent_hour: i64,
    total_minute: i64,
    total_hour: i64,
}

impl Counts {
    fn check(&self, limits: &VaultLimitsConfig) -> Result<(), VaultError> {
        for (count, limit, name) in [
            (
                self.agent_minute,
                limits.agent_per_minute,
                "agent_per_minute",
            ),
            (self.agent_hour, limits.agent_per_hour, "agent_per_hour"),
            (
                self.total_minute,
                limits.total_per_minute,
                "total_per_minute",
            ),
            (self.total_hour, limits.total_per_hour, "total_per_hour"),
        ] {
            if count >= i64::from(limit) {
                return Err(VaultError::Limit(name));
            }
        }
        Ok(())
    }
}

/// `host:port` of each destination, as many as fit.
fn listed(destinations: &[Destination]) -> String {
    let mut text = String::new();
    for d in destinations {
        let one = if d.host.contains(':') {
            format!("[{}]:{}", d.host, d.port)
        } else {
            format!("{}:{}", d.host, d.port)
        };
        if text.len() + one.len() > MAX_LISTED {
            return text + ",…";
        }
        if !text.is_empty() {
            text.push(',');
        }
        text.push_str(&one);
    }
    text
}

fn protocol(grant: &Grant) -> &'static str {
    match grant.claims.protocol {
        Protocol::Ssh => "ssh",
        Protocol::Rdp => "rdp",
        Protocol::Vnc => "vnc",
        Protocol::Web => "web",
    }
}

/// Whether `e` refuses the request, and is not a failure of the vault.
fn is_refusal(e: &VaultError) -> bool {
    matches!(
        e,
        VaultError::UnknownPeer
            | VaultError::WrongGroup
            | VaultError::WrongBinding
            | VaultError::NoSecret
            | VaultError::NoAddress
            | VaultError::Limit(_)
            | VaultError::Spent(_)
            | VaultError::Grant(_)
            | VaultError::Altered(_)
            | VaultError::Rotating(_)
    )
}

impl Vault {
    /// The secret that `request` asks for, encrypted to the agent `body`,
    /// whose row is locked in `tx`. With `patient`, a refusal because the
    /// password is being changed is not recorded: it is asked again.
    ///
    /// # Errors
    ///
    /// The first check that fails, recorded.
    pub(crate) async fn release(
        &self,
        tx: Tx<'_>,
        keys: &Keyring,
        body: &Body,
        path: Path,
        request: &ReleaseRequest,
        patient: bool,
    ) -> Result<Answer, VaultError> {
        // Check 1: its certificate was looked up; the relay proves nothing
        // of the agent, this signature does.
        if body.envelope_key.is_none() || !request.is_signed() {
            let e = VaultError::UnknownPeer;
            let by = match path {
                Path::Direct => Actor::Agent(body.id),
                // Not said by the agent: by who carried it.
                Path::Relayed(core) => Actor::Core(core),
            };
            drop(tx);
            self.refuse_release(keys, by, body, path, None, &e).await;
            return Err(e);
        }
        let mut grant = None;
        let result = self
            .checked_release(tx, keys, body, path, request, &mut grant)
            .await;
        if let Err(e) = &result
            && is_refusal(e)
            // Asked again in a moment, by the caller.
            && !(patient && *e == VaultError::Rotating(IN_PROGRESS))
        {
            self.refuse_release(keys, Actor::Agent(body.id), body, path, grant.as_ref(), e)
                .await;
        }
        result
    }

    async fn checked_release(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        body: &Body,
        path: Path,
        request: &ReleaseRequest,
        seen: &mut Option<Grant>,
    ) -> Result<Answer, VaultError> {
        // Checks 2 to 4.
        let signed = SignedGrant::from_bytes(&request.grant.0).map_err(VaultError::Grant)?;
        let grant = self.verified(&mut tx, keys, &signed).await?;
        *seen = Some(grant);
        let group = body.group.ok_or(VaultError::WrongGroup)?;
        if grant.claims.audience.to_bytes() != group.to_bytes() {
            return Err(VaultError::WrongGroup);
        }
        let session = request.login_session.to_bytes();
        if Binding::of(session, &request.account) != grant.claims.binding {
            return Err(VaultError::WrongBinding);
        }
        // Check 5.
        let resource = Id::from_bytes(grant.claims.resource.to_bytes());
        let (kind, to_certify) = match (grant.claims.protocol, &request.session_key) {
            (Protocol::Rdp | Protocol::Vnc | Protocol::Web, None) => (Kind::Password, None),
            (Protocol::Ssh, Some(key)) => (Kind::SshCertificate, Some(key)),
            // Neither a password for SSH, nor a certificate for the others.
            _ => return Err(VaultError::NoSecret),
        };
        let (id, sheet) =
            secrets::covering(&mut tx, keys, kind, resource, &request.account).await?;
        if !sheet.scope.groups.contains(&group) {
            return Err(VaultError::NoSecret);
        }
        // Its row is locked: no rotation starts before this one is recorded.
        match sheet.change.map(|c| c.stage) {
            Some(Stage::Applying) => return Err(VaultError::Rotating(IN_PROGRESS)),
            Some(Stage::Incident) => return Err(VaultError::Rotating(IN_INCIDENT)),
            Some(Stage::Prepared) | None => {}
        }
        let to_certify = to_certify
            .map(|key| Ok::<_, VaultError>((key, body.sources()?)))
            .transpose()?;
        // Checks 6 and 7: one release at a time from here on.
        let gate = self.releases.gate.lock().await;
        self.within_limits(&mut tx, body.id).await?;
        if grant.issued_at < keys.unsealed_at.saturating_add(SKEW_SECS) {
            return Err(VaultError::Spent(
                "grant émis avant le dernier descellement du coffre : redemandez l'accès",
            ));
        }
        spend(&mut tx, &grant, body.id).await?;
        if kind == Kind::Password {
            rotation::note_use(&mut tx, &grant, id).await?;
        }

        let (value, issued) = match to_certify {
            None => (
                secrets::value_of(&mut tx, keys, id, (&sheet, sheet.current_version)).await?,
                None,
            ),
            Some((key, sources)) => {
                let to = (&**key, &sources[..]);
                let mut issued = ssh::certify(&mut tx, keys, &grant, &request.account, to).await?;
                let blob = std::mem::take(&mut issued.blob);
                let key = ssh_keys::fingerprint_sha256(&key.public_key.0);
                (SecretBytes::from(blob), Some((issued, key)))
            }
        };
        let purpose = Purpose {
            agent: body.id,
            jti: grant.jti.to_bytes(),
            secret: id,
            version: sheet.current_version,
            nonce: request.nonce.0,
            destinations: &sheet.scope.destinations,
        };
        let to = body.envelope_key.as_ref().ok_or(VaultError::UnknownPeer)?;
        let answer = purpose.seal(&to.0, &value)?;
        drop(value);
        let record = path
            .note(about(
                done(EventKind::SecretReleased, Actor::Agent(body.id)),
                body,
                Some(&grant),
            ))
            .uuid(field::LOGIN_SESSION, session)
            .text(field::ACCOUNT, sheet.scope.account.clone())
            .uuid(field::SHEET_ID, id.to_bytes())
            .u64(field::SHEET_VERSION, sheet.current_version.into())
            .text(field::DESTINATIONS, listed(&sheet.scope.destinations));
        let record = match &issued {
            None => record,
            Some((issued, key)) => record
                .u64(field::SERIAL, issued.serial)
                .u64(field::VALID_UNTIL, issued.valid_before)
                .bytes(field::FINGERPRINT, *key),
        };
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        drop(gate);
        tracing::info!(
            event = "vault.released",
            agent = %body.id,
            jti = %grant.jti,
            sheet = %id,
            serial = issued.as_ref().map(|(i, _)| i.serial),
            relayed = matches!(path, Path::Relayed(_)),
        );
        Ok(answer)
    }

    /// The keys of the confirmed cores, as `ostena-grant` reads them.
    pub(crate) async fn trusted_keys(
        &self,
        tx: &mut Tx<'_>,
        keys: &Keyring,
    ) -> Result<KeySet, VaultError> {
        let mut set = KeySet::new();
        let Some(trusted) = self.grant_keys(tx, keys).await? else {
            return Ok(set);
        };
        for key in trusted.keys {
            let kid = set.insert(key.public_key.0);
            if let Some(at) = key.retire_at {
                set.retire_at(kid, at).map_err(VaultError::Grant)?;
            }
        }
        for key in trusted.hybrid_keys {
            let kid = set.insert_hybrid(key.public_key.0);
            if let Some(at) = key.retire_at {
                set.retire_at(kid, at).map_err(VaultError::Grant)?;
            }
        }
        Ok(set)
    }

    /// The grant, if a confirmed core signed it and it is valid now. Its
    /// audience is not compared here.
    async fn verified(
        &self,
        tx: &mut Tx<'_>,
        keys: &Keyring,
        signed: &SignedGrant,
    ) -> Result<Grant, VaultError> {
        let set = self.trusted_keys(tx, keys).await?;
        let policy = Policy {
            clock_skew_secs: SKEW_SECS,
            ..Policy::default()
        };
        // Read from the grant, so always equal: the group is check 3.
        let audience = signed.claimed_audience();
        Verifier::new(set, audience, policy)
            .check(signed.as_bytes(), now())
            .map_err(|e| match e {
                GrantError::WrongAudience { .. } => VaultError::WrongGroup,
                e => VaultError::Grant(e),
            })
    }

    async fn within_limits(&self, tx: &mut Tx<'_>, agent: Id) -> Result<(), VaultError> {
        // Now, not the start of the transaction: it waited for the gate.
        let counts = sqlx::query_as!(
            Counts,
            r#"SELECT count(*) FILTER (WHERE agent = $1::text::uuid
                                 AND released_at > clock_timestamp() - interval '1 minute')
                          AS "agent_minute!",
                      count(*) FILTER (WHERE agent = $1::text::uuid) AS "agent_hour!",
                      count(*) FILTER (WHERE released_at > clock_timestamp() - interval '1 minute')
                          AS "total_minute!",
                      count(*) AS "total_hour!"
                 FROM released_grant
                WHERE released_at > clock_timestamp() - interval '1 hour'"#,
            agent.to_string()
        )
        .fetch_one(&mut **tx)
        .await?;
        counts.check(&self.options.limits).inspect_err(|e| {
            tracing::error!(
                event = "vault.release_limit",
                %agent,
                code = e.code(),
                "{e} : passerelle ou core compromis, ou plafond trop bas ([vault.limits])"
            );
        })
    }

    async fn refuse_release(
        &self,
        keys: &Keyring,
        by: Actor,
        body: &Body,
        path: Path,
        grant: Option<&Grant>,
        e: &VaultError,
    ) {
        tracing::warn!(
            event = "vault.release_refused",
            agent = %body.id,
            relayed = matches!(path, Path::Relayed(_)),
            code = e.code(),
            "{e}"
        );
        if !self.releases.records(body.id) {
            return;
        }
        let record = event(EventKind::SecretReleaseRefused, by, Outcome::Refused);
        let record = path
            .note(about(record, body, grant))
            .text(field::CODE, e.code());
        self.journal
            .note(&self.pool, signer(Some(keys)), record)
            .await;
    }
}

/// The agent and, once its signature is checked, the grant.
fn about(record: Event, body: &Body, grant: Option<&Grant>) -> Event {
    let mut record = record.uuid(field::AGENT_ID, body.id.to_bytes());
    if let Some(group) = body.group {
        record = record.uuid(field::GROUP_ID, group.to_bytes());
    }
    match grant {
        None => record,
        Some(grant) => record
            .uuid(field::JTI, grant.jti.to_bytes())
            .uuid(field::RESOURCE_ID, grant.claims.resource.to_bytes())
            .text(field::PROTOCOL, protocol(grant)),
    }
}

/// Spends the grant, and forgets those of no more use.
async fn spend(tx: &mut Tx<'_>, grant: &Grant, agent: Id) -> Result<(), VaultError> {
    sqlx::query!("DELETE FROM released_grant WHERE keep_until < clock_timestamp()")
        .execute(&mut **tx)
        .await?;
    let keep_until = grant.expires_at.saturating_add(KEPT.as_secs());
    let added = sqlx::query!(
        "INSERT INTO released_grant (jti, agent, keep_until)
         VALUES ($1::text::uuid, $2::text::uuid, to_timestamp($3::bigint::float8))
         ON CONFLICT DO NOTHING",
        grant.jti.to_string(),
        agent.to_string(),
        i64::try_from(keep_until).unwrap_or(i64::MAX)
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if added == 1 {
        Ok(())
    } else {
        Err(VaultError::Spent("grant déjà consommé au coffre"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_limit_counts() {
        let limits = VaultLimitsConfig {
            agent_per_minute: 1,
            agent_per_hour: 2,
            total_per_minute: 3,
            total_per_hour: 4,
            shown_per_hour: 1,
        };
        let check = |agent_minute, agent_hour, total_minute, total_hour| {
            let counts = Counts {
                agent_minute,
                agent_hour,
                total_minute,
                total_hour,
            };
            counts.check(&limits).err().map(|e| e.to_string())
        };
        assert_eq!(check(0, 1, 2, 3), None);
        for (counts, name) in [
            ((1, 1, 1, 1), "agent_per_minute"),
            ((0, 2, 2, 2), "agent_per_hour"),
            ((0, 0, 3, 3), "total_per_minute"),
            ((0, 0, 0, 4), "total_per_hour"),
        ] {
            let text = check(counts.0, counts.1, counts.2, counts.3).unwrap();
            assert!(text.contains(name) && text.contains("VLT-E006"), "{text}");
        }
    }

    #[test]
    fn a_long_list_of_destinations_is_cut_and_says_so() {
        let one = |host: &str| Destination::parse(&format!("{host}:3389,pki-name=a")).unwrap();
        assert_eq!(
            listed(&[one("a.example"), one("[fd00::1]")]),
            "a.example:3389,[fd00::1]:3389"
        );
        let long: Vec<_> = (0..32)
            .map(|n| one(&format!("{}.{n}.example", "x".repeat(60))))
            .collect();
        let text = listed(&long);
        assert!(text.len() <= 1024 && text.ends_with(",…"), "{text}");
    }

    #[test]
    fn a_flood_of_refusals_does_not_fill_the_journal() {
        let releases = Releases::default();
        let (one, other) = (Id::from_bytes([1; 16]), Id::from_bytes([2; 16]));
        let recorded = (0..500).filter(|_| releases.records(one)).count();
        assert_eq!(recorded, 60);
        assert!(releases.records(other));
    }
}
