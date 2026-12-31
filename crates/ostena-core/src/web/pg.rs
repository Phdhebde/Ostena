//! The PostgreSQL store of the browser sessions (ADR-0020), on top of the
//! authenticator of `ostena login` (same passwords, TOTP, lockout and
//! audit records, channel `web`).
//!
//! Every revocation (logout, idle time, source change, administrator) is
//! protective: it commits even if its audit record cannot be written, and
//! the running core tells the agents concerned, as for `ostena login`.

mod alerts;
mod approval;
mod checkout;
mod destinations;
mod discovery;
mod emergency;
mod gateways;
mod journal;
mod people;
mod requirements;
mod review;
mod rights;
mod saml;
mod search;
mod security;
mod sso;
mod supervision;
mod views;
mod webauthn;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::approval::{
    AccessRequestList, NetworkItem, NetworkList, NewAccessRequest, RequestDecision, ScheduleItem,
    ScheduleList,
};
use ostena_common::api::checkout::{
    CheckoutList, NewCheckout, RequestableList, ShowCheckout, ShownPassword,
};
use ostena_common::api::device::{DeviceDecisionRequest, DeviceInfo, user_code_from};
use ostena_common::api::emergency::{EmergencyList, EmergencyReview, NewEmergency};
use ostena_common::api::gateways::{GatewayLink, GatewaySetup, LinkTransport};
use ostena_common::api::journal::{JournalAnswer, JournalRequest};
use ostena_common::api::people::{InvitationAcceptance, InvitationToken, InvitationView};
use ostena_common::api::portal::{AccessSessionList, Catalog, Created, InventoryView, Protocol};
use ostena_common::api::review::{
    NewReview, ReviewDecision, ReviewList, ReviewedRights, RightRef, SuspendedRights,
};
use ostena_common::api::search::{SearchAnswer, SearchRequest};
use ostena_common::api::supervision::{CutAnswer, LiveSessionList, MessageRequest, ReasonRequest};
use ostena_common::api::web::{
    AccessChannel, AccessGrant, AccessProtocol, AccessRequest, Channel, LoginSessionItem,
    LoginSessionList, MAX_LISTED_SESSIONS, NegotiateRequest, ProviderList, ReauthenticateRequest,
    Role, SecondFactorRequest, SecondProof, SessionRequest,
};
use ostena_common::api::webauthn::{
    WebAuthnChallenge, WebAuthnCreation, WebAuthnCredentialItem, WebAuthnCredentialList,
    WebAuthnRegistration,
};
use ostena_common::secret::SecretBytes;
use ostena_policy::roles::Separation;
use ostena_tunnel::browser::{Opening as AgentOpening, RESUMABLE_SINCE};
use ostena_tunnel::control::HYBRID_GRANTS_SINCE;
use ostena_tunnel::control::ISOLATED_SINCE;
use ostena_tunnel::{CoreTunnel, Transport, Uuid};

use super::WebError;
use super::gateway::{self, Continuity, GatewayStream, Opening as StreamOpening, Relayed, Relays};
use super::people::{PeopleAnswer, PeopleRequest};
use super::resume::{self, Refused};
use super::session::{
    IDLE_REASON, InventoryChange, RecordingFile, SessionEnd, SessionRecord, WebBackend,
};
use super::sso::{Callback, SamlPost};
use crate::access::{self, Refusal, WebRequest};
use crate::api::{ApiCode, ApiError};
use crate::audit::{self, CORE_ACTOR};
use crate::authn::{FirstFactor, Opening, PgAuthenticator};
use crate::destinations::Probes;
use crate::error::CoreError;
use crate::grant_keys::GrantAuthority;
use crate::identity::oidc::OidcProviders;
use crate::identity::saml::SamlProviders;
use crate::observation::Observations;
use crate::people::administration;
use crate::policy::Policies;
use crate::rate;
use crate::store::{Notice, i64_of, notify_notice, truncate, unix_now, uuid};
use crate::transcripts::Transcripts;
use crate::web::alerts::{AlertsAnswer, AlertsRequest};
use crate::web::destinations::{DestinationsAnswer, DestinationsRequest};
use crate::web::discovery::{DiscoveryAnswer, DiscoveryAsked};
use crate::web::gateways::{GatewaysAnswer, GatewaysRequest};
use crate::web::requirements::{RequirementsAnswer, RequirementsRequest};
use crate::web::rights::{RightsAnswer, RightsRequest};
use crate::web::security::{SecurityAnswer, SecurityRequest};
use crate::web::vault::{VaultAnswer, VaultRequest};

/// The agents connected to the core, as the web listener sees them; the
/// running core implements it on its tunnels.
pub trait Agents: Send + Sync + 'static {
    /// A connected agent of `group`, the least busy; `None` if none is.
    fn pick(&self, group: Uuid) -> Option<Uuid>;

    /// The tunnel of `agent`, if it is connected.
    fn tunnel(&self, agent: Uuid) -> Option<Arc<CoreTunnel>>;

    /// Every connected agent of `group` and its tunnel: the grants of the
    /// direct door are pushed to all of them (ADR-0028).
    fn group_tunnels(&self, group: Uuid) -> Vec<(Uuid, Arc<CoreTunnel>)>;

    /// How `agent` is linked now, if it is (ADR-0053).
    fn link(&self, agent: Uuid) -> Option<GatewayLink> {
        let tunnel = self.tunnel(agent)?;
        Some(GatewayLink {
            transport: match tunnel.transport() {
                Transport::Quic => LinkTransport::Quic,
                Transport::Tcp => LinkTransport::Tcp,
            },
            rtt_ms: u32::try_from(tunnel.rtt().as_micros().div_ceil(1000)).unwrap_or(u32::MAX),
            channels: u32::try_from(tunnel.open_channels()).unwrap_or(u32::MAX),
        })
    }
}

/// The agent chosen for a session of `group`, and whether it verifies the
/// grants in double signature. Not whether all of its group do: during an
/// update, an agent that does refuses the others ([`agent_for`] keeps the
/// one chosen while it is connected).
fn picked(agents: &dyn Agents, group: Uuid) -> Option<access::Picked> {
    let agent = agents.pick(group)?;
    let hybrid = agents
        .tunnel(agent)
        .is_some_and(|tunnel| tunnel.peer_messages() >= HYBRID_GRANTS_SINCE);
    Some(access::Picked { agent, hybrid })
}

/// What the access decisions of the portal need (ADR-0020, § 4).
pub struct WebAccess {
    /// The grant signing key of the core.
    pub grants: Arc<GrantAuthority>,
    /// The access decision point (ADR-0022).
    pub policies: Arc<Policies>,
    /// The connected agents.
    pub agents: Arc<dyn Agents>,
    /// The gateway sessions, cut by the revocation of their login session.
    pub relays: Arc<Relays>,
    /// The tests of destinations asked to the agents (ADR-0054).
    pub probes: Arc<Probes>,
    /// The signed `.rdp` files, with `[core.rdp_files]` (ADR-0028).
    pub rdp_files: Option<Arc<crate::rdp_file::RdpFiles>>,
}

impl std::fmt::Debug for WebAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAccess").finish_non_exhaustive()
    }
}

/// Tests of destinations of one user: 20 at once, then one every three
/// seconds.
pub const DESTINATION_TESTS: rate::Rate = rate::Rate {
    burst: 20,
    refill: std::time::Duration::from_secs(3),
};

/// Access requests of one browser session: 10 at once, then one every
/// six seconds.
pub const ACCESS_REQUESTS: rate::Rate = rate::Rate {
    burst: 10,
    refill: std::time::Duration::from_secs(6),
};

/// Device code lookups and decisions of one user: 5 at once, then one
/// every 30 s. With at most 1024 codes pending among about 2^34.6, a user
/// who guesses finds one in 2^24 tries on average: years at this rate.
pub const DEVICE_REQUESTS: rate::Rate = rate::Rate {
    burst: 5,
    refill: std::time::Duration::from_secs(30),
};

/// Emergency accesses asked for by one user, refused ones included: 5 at
/// once, then one every 30 s. The limits over 24 hours count those opened.
pub const EMERGENCY_REQUESTS: rate::Rate = rate::Rate {
    burst: 5,
    refill: std::time::Duration::from_secs(30),
};

/// Passwords of the vault asked for and shown to one user, refused ones
/// included: 10 at once, then one every 30 s.
pub const CHECKOUT_REQUESTS: rate::Rate = rate::Rate {
    burst: 10,
    refill: std::time::Duration::from_secs(30),
};

/// The browser sessions in PostgreSQL.
#[derive(Debug)]
pub struct PgWebBackend {
    auth: Arc<PgAuthenticator>,
    access: Option<WebAccess>,
    requests: rate::Limiter,
    devices: rate::Limiter,
    /// Tests of destinations, by user (ADR-0054).
    tests: rate::Limiter,
    /// The OIDC providers of the portal (ADR-0021).
    oidc: Arc<OidcProviders>,
    /// The SAML providers of the portal (ADR-0021).
    saml: Arc<SamlProviders>,
    /// The recordings of the sessions (ADR-0016, ADR-0023), for the player.
    transcripts: Option<Arc<Transcripts>>,
    /// The access requests (ADR-0031, § 8).
    approvals: Option<crate::approval::Approvals>,
    /// The emergency accesses (ADR-0039, section 11), if there are any.
    emergencies: Option<crate::emergency::Emergencies>,
    /// Emergency accesses asked for, by person.
    emergency_requests: rate::Limiter,
    /// The accounts of the vault (ADR-0038, section 13), with `[core.vault]`.
    checkouts: Option<crate::checkout::Checkouts>,
    /// Their passwords asked for, by person.
    checkout_requests: rate::Limiter,
    /// `core.rights_review.suspend_after_days`, to tell when an unused right
    /// goes (ADR-0040, section 10).
    suspend_after_days: Option<u32>,
    /// The replays by windows opened (plan M3, PR 14b).
    openings: views::Openings,
    /// The bound of the reads of recordings (PT-M3-03).
    reads: views::ReadSlots,
    /// The searches in progress (ADR-0046); `None`: no search.
    searches: Option<Arc<tokio::sync::Semaphore>>,
    /// Who watches which session (ADR-0045), shared with the core, which
    /// ends those left by their page.
    observations: Arc<Observations>,
    /// The identity provider of the applications (ADR-0047).
    federation: Option<Arc<crate::federation::Federation>>,
    /// Whether incompatible administration roles need to be accepted
    /// (ADR-0052).
    separation: Separation,
    /// Whether the writes wait for the other node of the pair (ADR-0041).
    stalled: Option<tokio::sync::watch::Receiver<bool>>,
    /// What a new gateway needs to join (ADR-0053).
    gateway_setup: Option<GatewaySetup>,
    /// The alerts outside the portal (ADR-0066).
    alerts: Option<Arc<crate::alerts::Alerts>>,
    /// The machines of the directories (ADR-0067).
    discovery: Option<Arc<crate::discovery::Discovery>>,
}

impl PgWebBackend {
    /// The store behind `auth`, the authenticator of `[core.login]`,
    /// without access decision (`POST /api/v1/access` answers `GTW-E003`).
    pub fn new(auth: Arc<PgAuthenticator>) -> Self {
        Self {
            auth,
            access: None,
            requests: rate::Limiter::new(ACCESS_REQUESTS),
            devices: rate::Limiter::new(DEVICE_REQUESTS),
            tests: rate::Limiter::new(DESTINATION_TESTS),
            oidc: Arc::default(),
            saml: Arc::default(),
            transcripts: None,
            approvals: None,
            emergencies: None,
            emergency_requests: rate::Limiter::new(EMERGENCY_REQUESTS),
            checkouts: None,
            checkout_requests: rate::Limiter::new(CHECKOUT_REQUESTS),
            suspend_after_days: None,
            openings: views::Openings::default(),
            reads: views::ReadSlots::default(),
            searches: None,
            observations: Arc::default(),
            federation: None,
            separation: Separation::Strict,
            stalled: None,
            gateway_setup: None,
            alerts: None,
            discovery: None,
        }
    }

    /// The same store, unavailable in the eyes of a load balancer while
    /// `stalled` holds true.
    #[must_use]
    pub fn with_stalled(mut self, stalled: tokio::sync::watch::Receiver<bool>) -> Self {
        self.stalled = Some(stalled);
        self
    }

    /// The same store, which tells how a new gateway joins this core.
    #[must_use]
    pub fn with_gateway_setup(mut self, setup: GatewaySetup) -> Self {
        self.gateway_setup = Some(setup);
        self
    }

    /// The same store, with the discovery of the machines.
    #[must_use]
    pub fn with_discovery(mut self, discovery: Option<Arc<crate::discovery::Discovery>>) -> Self {
        self.discovery = discovery;
        self
    }

    /// The same store, with the alerts outside the portal.
    #[must_use]
    pub fn with_alerts(mut self, alerts: Option<Arc<crate::alerts::Alerts>>) -> Self {
        self.alerts = alerts;
        self
    }

    /// The same store, where incompatible administration roles are accepted
    /// one by one (`Strict`) or for everyone (`core.admin`).
    #[must_use]
    pub fn with_separation(mut self, separation: Separation) -> Self {
        self.separation = separation;
        self
    }

    /// The same store, with the search in the history of the sessions
    /// (ADR-0046) if `enabled`; it needs the recordings and their key.
    #[must_use]
    pub fn with_search(mut self, enabled: bool) -> Self {
        self.searches =
            enabled.then(|| Arc::new(tokio::sync::Semaphore::new(search::MAX_SEARCHES)));
        self
    }

    /// The same store, provider of the applications of `federation`.
    #[must_use]
    pub fn with_federation(
        mut self,
        federation: Option<Arc<crate::federation::Federation>>,
    ) -> Self {
        self.federation = federation;
        self
    }

    /// The same store, with the access requests of `approvals`.
    #[must_use]
    pub fn with_approvals(mut self, approvals: crate::approval::Approvals) -> Self {
        self.approvals = Some(approvals);
        self
    }

    /// The same store, with the emergency accesses of `emergencies`.
    #[must_use]
    pub fn with_emergencies(mut self, emergencies: crate::emergency::Emergencies) -> Self {
        self.emergencies = Some(emergencies);
        self
    }

    /// The same store, with the accounts of the vault, if there is one.
    #[must_use]
    pub fn with_checkouts(mut self, checkouts: Option<crate::checkout::Checkouts>) -> Self {
        self.checkouts = checkouts;
        self
    }

    /// The same store, where the unused rights are suspended `days` after
    /// they are flagged.
    #[must_use]
    pub fn with_suspend_after_days(mut self, days: Option<u32>) -> Self {
        self.suspend_after_days = days;
        self
    }

    /// The same store, with the observations of `observations`, which the
    /// core ends when their page leaves them.
    #[must_use]
    pub fn with_observations(mut self, observations: Arc<Observations>) -> Self {
        self.observations = observations;
        self
    }

    /// The same store, serving the recordings of `transcripts`.
    #[must_use]
    pub fn with_transcripts(mut self, transcripts: Option<Arc<Transcripts>>) -> Self {
        self.transcripts = transcripts;
        self
    }

    /// The same store, with the OIDC providers of `[[core.identity.oidc]]`.
    #[must_use]
    pub fn with_oidc(mut self, oidc: Arc<OidcProviders>) -> Self {
        self.oidc = oidc;
        self
    }

    /// The same store, with the SAML providers of `[[core.identity.saml]]`.
    #[must_use]
    pub fn with_saml(mut self, saml: Arc<SamlProviders>) -> Self {
        self.saml = saml;
        self
    }

    /// The same store, deciding the accesses of the portal with `access`.
    #[must_use]
    pub fn with_access(mut self, access: WebAccess) -> Self {
        self.access = Some(access);
        self
    }
}

/// The answer to a refused gateway session: the code and its generic
/// label, the cause in the audit chain only.
fn gateway_refused(code: &'static str) -> WebError {
    let (status, label) = match code {
        access::NO_AGENT => (StatusCode::SERVICE_UNAVAILABLE, access::label(code)),
        "GTW-E006" => (
            StatusCode::FORBIDDEN,
            "protocole non servi dans le navigateur",
        ),
        access::AGENT_REFUSED => (StatusCode::FORBIDDEN, access::label(code)),
        c if c.starts_with("SCP-") => (
            StatusCode::FORBIDDEN,
            "cible hors du périmètre de la passerelle",
        ),
        c if c.starts_with("GTW-") => (StatusCode::FORBIDDEN, "grant refusé"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "service indisponible"),
    };
    WebError::refused(status, code, label)
}

/// The answer to a refused access: the stable code and its generic label;
/// the reason goes to the audit chain only.
/// Pushes a grant of the direct door to every connected agent of its group
/// (ADR-0028): the native client presents it to whichever listener it
/// reaches. An agent that misses it (gone, link full) refuses the login
/// (`RDP-E029`); the user asks again.
async fn push_direct_grant(agents: &dyn Agents, request: &WebRequest, issued: &access::WebIssued) {
    let group = Uuid::from_bytes(issued.content.claims.audience.to_bytes());
    let message = ostena_tunnel::control::CoreMessage::RdpDirectGrant {
        account: request.account.clone(),
        target: request.resource.clone(),
        grant: issued.grant.clone(),
        expires_at: issued.content.expires_at,
    };
    for (agent, tunnel) in agents.group_tunnels(group) {
        if let Err(e) = tunnel.send(&message).await {
            tracing::warn!(
                event = "access.native_push_failed",
                agent = %agent,
                jti = %issued.content.jti,
                "{e}"
            );
        }
    }
}

pub(super) fn access_refused(refusal: &Refusal) -> WebError {
    let status = match refusal.code {
        access::NO_AGENT => StatusCode::SERVICE_UNAVAILABLE,
        access::RATE_LIMITED => StatusCode::TOO_MANY_REQUESTS,
        code if code.starts_with("ACC-") || code.starts_with("INV-") => StatusCode::FORBIDDEN,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    WebError::refused(status, refusal.code, access::label(refusal.code))
}

fn broken(e: &CoreError) -> ApiError {
    tracing::error!(event = "web.unavailable", code = e.code(), "{e}");
    ApiError::unavailable()
}

fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Who revokes, and how it is recorded.
struct Revocation<'a> {
    revoked_by: String,
    reason: &'a str,
    event: Event,
    log: &'static str,
}

impl PgWebBackend {
    /// The canonical form of `user_code`, if `session` is within its rate.
    fn device_code(&self, session: &SessionRecord, user_code: &str) -> Result<String, WebError> {
        if let rate::Decision::Refused { log } =
            self.devices.check(session.user, std::time::Instant::now())
        {
            if let Some(refused) = log {
                tracing::warn!(
                    event = "device.rate_limited",
                    user = %session.user,
                    refused,
                    "codes de poste demandés au-delà de la limite"
                );
            }
            return Err(ApiError::new(
                ApiCode::RateLimited,
                "trop de codes de poste essayés : réessayez dans 30 s",
            )
            .into());
        }
        user_code_from(user_code).ok_or_else(super::device_unknown)
    }

    /// Revokes `session` if it is still open, with its protective record.
    /// `false` if the session does not exist.
    async fn revoke_with(&self, session: Uuid, r: Revocation<'_>) -> Result<bool, CoreError> {
        let pool = self.auth.pool();
        let mut tx = pool.begin().await?;
        let row = sqlx::query!(
            r#"UPDATE login_session
               SET revoked_at = now(), revoked_by = $2, revocation_reason = $3
               WHERE id = $1::text::uuid AND revoked_at IS NULL
               RETURNING user_id::text AS "user!""#,
            session.to_string(),
            r.revoked_by,
            truncate(r.reason).chars().take(256).collect::<String>(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            let known = sqlx::query_scalar!(
                r#"SELECT true AS "known!" FROM login_session WHERE id = $1::text::uuid"#,
                session.to_string(),
            )
            .fetch_optional(&mut *tx)
            .await?;
            // Already revoked: nothing changes.
            return Ok(known.is_some());
        };
        notify_notice(&mut tx, &Notice::LoginRevoked(session)).await?;
        let event = r
            .event
            .uuid(field::LOGIN_SESSION, session.to_bytes())
            .uuid(field::USER_ID, uuid(&row.user)?.to_bytes())
            .text(field::REASON, truncate(r.reason));
        // Protective, last statement before the commit.
        let appended = audit::append_protective(&mut tx, event).await;
        tx.commit().await?;
        if let Some(appended) = appended {
            self.auth.recorder().critical(&[appended]);
        }
        tracing::warn!(
            event = r.log,
            login_session = %session,
            reason = r.reason,
            "session du portail révoquée"
        );
        Ok(true)
    }

    async fn find_record(
        &self,
        cookie_sha256: [u8; 32],
    ) -> Result<Option<SessionRecord>, CoreError> {
        let row = sqlx::query!(
            r#"SELECT s.id::text AS "id!", s.user_id::text AS "user!", u.name, u.display_name,
                      u.state = 'active' AS "active!", s.expires_at,
                      s.revoked_at IS NOT NULL AS "revoked!",
                      w.source, w.authenticated_at, w.last_activity_at,
                      w.second_factor_pending, w.identity_source, w.idp_subject, w.idp_session,
                      (SELECT a.held FROM user_administration a
                       WHERE a.user_id = s.user_id) AS administration
               FROM web_session w
               JOIN login_session s ON s.id = w.login_session_id
               JOIN app_user u ON u.id = s.user_id
               WHERE w.cookie_sha256 = $1"#,
            &cookie_sha256[..],
        )
        .fetch_optional(self.auth.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let source: IpAddr = row
            .source
            .parse()
            .map_err(|_| CoreError::Database(format!("source invalide : {}", row.source)))?;
        Ok(Some(SessionRecord {
            login_session: uuid(&row.id)?,
            user: uuid(&row.user)?,
            username: row.name,
            display_name: row.display_name,
            administration: administration::held(row.administration.as_deref())?,
            source,
            expires_at: u64_of(row.expires_at),
            authenticated_at: u64_of(row.authenticated_at),
            last_activity_at: u64_of(row.last_activity_at),
            revoked: row.revoked,
            user_active: row.active,
            second_factor_pending: row.second_factor_pending,
            identity_source: row.identity_source,
            idp_subject: row.idp_subject,
            idp_session: row.idp_session,
        }))
    }

    /// The session just opened or renewed under `cookie_sha256`.
    async fn opened(&self, cookie_sha256: [u8; 32]) -> Result<SessionRecord, ApiError> {
        match self.find_record(cookie_sha256).await {
            Ok(Some(record)) => Ok(record),
            Ok(None) => Err(broken(&CoreError::Database(
                "session du portail introuvable après son ouverture".into(),
            ))),
            Err(e) => Err(broken(&e)),
        }
    }
}

/// The page goes on; only another connection would miss it.
fn not_kept(session: Uuid, result: Result<(), CoreError>) {
    if let Err(e) = result {
        tracing::warn!(
            event = "web_app.not_kept",
            session = %session,
            code = e.code(),
            "{e}"
        );
    }
}

/// The refusals of an agent that the portal explains: a protocol it does
/// not serve, and the network scope of its group (ADR-0005). The address
/// and the rule stay in the journal of the agent.
const EXPLAINED: [&str; 15] = [
    "GTW-E006", "SCP-E001", "SCP-E002", "SCP-E003", "SCP-E004", "SCP-E005", "SCP-E006", "SCP-E007",
    "SCP-E008", "SCP-E009", "SCP-E010", "SCP-E011", "SCP-E014", "SCP-E016", "SCP-E019",
];

/// The agent refused to open the session.
fn refused_by_agent(agent: Uuid, code: &str) -> Refusal {
    Refusal {
        code: EXPLAINED
            .into_iter()
            .find(|known| *known == code)
            .unwrap_or(access::AGENT_REFUSED),
        reason: format!("refus de l'agent {agent} : {code}"),
        pdp_version: None,
    }
}

/// The agent knows nothing of the isolated browser.
fn too_old_for_a_browser(agent: Uuid) -> Refusal {
    Refusal {
        code: access::WEB_ISOLATED,
        reason: format!("agent {agent} sans navigateur isolé : à mettre à jour"),
        pdp_version: None,
    }
}

/// The agent chosen at issue, or another agent of the group.
fn agent_for(agents: &dyn Agents, agent: Uuid, group: Uuid) -> Option<(Uuid, Arc<CoreTunnel>)> {
    if let Some(tunnel) = agents.tunnel(agent) {
        return Some((agent, tunnel));
    }
    let agent = agents.pick(group)?;
    Some((agent, agents.tunnel(agent)?))
}

impl PgWebBackend {
    /// Keeps the ticket of a new session. It goes on without it: a lost
    /// connection then ends it.
    async fn ticket_kept(&self, session: Uuid, login_session: Uuid, ticket: [u8; 32]) {
        if let Err(e) = resume::keep_ticket(self.auth.pool(), session, login_session, ticket).await
        {
            tracing::warn!(
                event = "gateway.ticket_not_kept",
                session = %session,
                code = e.code(),
                "{e}"
            );
        }
    }

    /// Decides a resumption with `take`, then hands a new stream to the
    /// agent that holds the session.
    async fn resume_with(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
        take: impl AsyncFnOnce(
            &resume::Deciding<'_>,
            &access::Presenter<'_>,
        ) -> Result<resume::Resumed, Refused>,
    ) -> Result<GatewayStream, Refused> {
        let Some(web) = &self.access else {
            return Err(Refused::later(
                access::NO_AGENT,
                "passerelle non configurée",
            ));
        };
        let client = peer.to_string();
        let by = access::Presenter {
            subject: session.user,
            login_session: session.login_session,
            client_address: &client,
        };
        // Watched before the decision, as an opening.
        let cut = web.relays.watch(session.login_session);
        let deciding = resume::Deciding {
            pool: self.auth.pool(),
            policies: &web.policies,
            connected: &|agent| web.agents.tunnel(agent).is_some(),
            now: unix_now(),
        };
        let resumed = async {
            let resumed = take(&deciding, &by).await?;
            self.auth
                .recorder()
                .critical(std::slice::from_ref(&resumed.appended));
            let tunnel = web.agents.tunnel(resumed.agent).ok_or_else(|| {
                Refused::later(access::NO_AGENT, "agent de la session non connecté")
            })?;
            let attach = AgentOpening::Attach {
                session: resumed.session,
            };
            match gateway::open_stream(&tunnel, resumed.jti, &attach).await {
                Ok(StreamOpening::Opened(id, channel)) if id == resumed.session => {
                    Ok(GatewayStream {
                        session: id,
                        jti: resumed.jti,
                        agent: resumed.agent,
                        channel,
                        tunnel,
                        cut,
                        site: None,
                        continuity: Continuity::Resumed,
                    })
                }
                Ok(StreamOpening::Opened(..)) => Err(Refused::later(
                    resume::NOT_NOW,
                    "réponse de l'agent pour une autre session",
                )),
                Ok(StreamOpening::Refused(code)) => Err(Refused {
                    refusal: Refusal {
                        code: resume::SESSION_OVER,
                        reason: format!("refus de l'agent {} : {code}", resumed.agent),
                        pdp_version: None,
                    },
                    again: false,
                }),
                Err(e) => Err(Refused::later(
                    resume::NOT_NOW,
                    format!("flux vers l'agent {} : {e}", resumed.agent),
                )),
            }
        }
        .await;
        match &resumed {
            Ok(stream) => tracing::info!(
                event = "gateway.resumed",
                login_session = %session.login_session,
                session = %stream.session,
                jti = %stream.jti,
                agent = %stream.agent,
            ),
            Err(refused) => {
                tracing::warn!(
                    event = "gateway.resume_refused",
                    login_session = %session.login_session,
                    code = refused.refusal.code,
                    again = refused.again,
                    "{}",
                    refused.refusal.reason
                );
                // The page tries again every second or so: one record for
                // the answer that ends it.
                if !refused.again {
                    self.auth
                        .recorder()
                        .emit(access::gateway_refused_event(&by, &refused.refusal));
                }
            }
        }
        resumed
    }
}

impl WebBackend for PgWebBackend {
    fn serving(&self) -> bool {
        self.stalled
            .as_ref()
            .is_none_or(|stalled| !*stalled.borrow())
    }

    fn federation(&self) -> Option<&Arc<crate::federation::Federation>> {
        self.federation.as_ref()
    }

    async fn open(
        &self,
        request: SessionRequest,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> Result<SessionRecord, ApiError> {
        let start = tokio::time::Instant::now();
        let SessionRequest {
            username,
            password,
            totp,
            webauthn,
        } = request;
        let opening = Opening::Web {
            cookie_sha256,
            source,
            session_secs,
            kerberos: None,
        };
        let proof = match (&totp, &webauthn) {
            (Some(code), None) => SecondProof::Totp(code),
            (None, Some(assertion)) => SecondProof::WebAuthn(assertion),
            _ => return Err(ApiError::invalid_credentials()),
        };
        self.auth
            .authenticate(
                &username,
                FirstFactor::Password(password),
                proof,
                opening,
                peer,
                start,
            )
            .await?;
        self.opened(cookie_sha256).await
    }

    async fn negotiate(
        &self,
        token: &[u8],
        request: NegotiateRequest,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> Result<(SessionRecord, Option<Vec<u8>>), ApiError> {
        let start = tokio::time::Instant::now();
        let opening = Opening::Web {
            cookie_sha256,
            source,
            session_secs,
            kerberos: None,
        };
        let (_, answer) = self
            .auth
            .negotiate(token, &request.totp, opening, peer, start)
            .await?;
        Ok((self.opened(cookie_sha256).await?, answer))
    }

    async fn reauthenticate(
        &self,
        session: &SessionRecord,
        request: ReauthenticateRequest,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> Result<SessionRecord, ApiError> {
        let start = tokio::time::Instant::now();
        let opening = Opening::Reauthenticate {
            session: session.login_session,
            user: session.user,
            cookie_sha256,
        };
        let ReauthenticateRequest {
            password,
            totp,
            webauthn,
        } = request;
        let proof = match (&totp, &webauthn) {
            (Some(code), None) => SecondProof::Totp(code),
            (None, Some(assertion)) => SecondProof::WebAuthn(assertion),
            _ => return Err(ApiError::invalid_credentials()),
        };
        self.auth
            .authenticate(
                &session.username,
                FirstFactor::Password(password),
                proof,
                opening,
                peer,
                start,
            )
            .await?;
        self.opened(cookie_sha256).await
    }

    fn sso_providers(&self) -> ProviderList {
        self.providers()
    }

    async fn sso_start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
    ) -> Result<String, WebError> {
        self.start(source, browser, origin, None).await
    }

    async fn sso_reauthenticate(
        &self,
        session: &SessionRecord,
        browser: &SecretBytes,
        origin: &str,
    ) -> Result<(String, bool), WebError> {
        let Some(source) = session.identity_source.as_deref() else {
            return Err(crate::web::sso::unknown_source());
        };
        let again = Some(session.login_session);
        if self.saml.get(source).is_some() {
            let url = self.start_saml(source, browser, origin, again).await?;
            return Ok((url, true));
        }
        Ok((self.start(source, browser, origin, again).await?, false))
    }

    async fn sso_callback(&self, callback: Callback<'_>) -> Result<SessionRecord, WebError> {
        self.callback(callback).await
    }

    async fn saml_start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
    ) -> Result<String, WebError> {
        self.start_saml(source, browser, origin, None).await
    }

    async fn saml_acs(&self, post: SamlPost<'_>) -> Result<SessionRecord, WebError> {
        self.acs(post).await
    }

    async fn saml_logout(&self, post: SamlPost<'_>) -> Result<String, WebError> {
        self.slo(post).await
    }

    async fn sso_backchannel_logout(
        &self,
        source: &str,
        token: &str,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        self.backchannel_logout(source, token, peer).await
    }

    async fn second_factor(
        &self,
        session: &SessionRecord,
        request: SecondFactorRequest,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> Result<SessionRecord, ApiError> {
        self.check_second_factor(session, &request, cookie_sha256, peer)
            .await
    }

    fn logout_url(&self, session: &SessionRecord, origin: &str) -> Option<String> {
        self.provider_logout(session, origin)
    }

    async fn webauthn_challenge(
        &self,
        browser_sha256: [u8; 32],
    ) -> Result<WebAuthnChallenge, WebError> {
        self.assertion_challenge(browser_sha256).await
    }

    async fn webauthn_creation(
        &self,
        session: &SessionRecord,
        browser_sha256: [u8; 32],
    ) -> Result<WebAuthnCreation, WebError> {
        self.creation_challenge(session, browser_sha256).await
    }

    async fn webauthn_register(
        &self,
        session: &SessionRecord,
        registration: WebAuthnRegistration,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> Result<WebAuthnCredentialItem, WebError> {
        self.register_credential(session, &registration, cookie_sha256, peer)
            .await
    }

    async fn webauthn_credentials(
        &self,
        session: &SessionRecord,
    ) -> Result<WebAuthnCredentialList, WebError> {
        self.credentials(session).await
    }

    async fn webauthn_disable(
        &self,
        session: &SessionRecord,
        id: Uuid,
        peer: SocketAddr,
    ) -> Result<bool, WebError> {
        self.disable_credential(session, id, peer).await
    }

    async fn find(&self, cookie_sha256: [u8; 32]) -> Result<Option<SessionRecord>, ApiError> {
        self.find_record(cookie_sha256)
            .await
            .map_err(|e| broken(&e))
    }

    fn role_cumulation_used(
        &self,
        session: &SessionRecord,
        role: Role,
        route: &str,
        peer: SocketAddr,
    ) {
        let roles = session
            .roles()
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join(",");
        tracing::warn!(
            event = "admin.role_cumulation_used",
            user = %session.user,
            role = role.as_str(),
            roles = %roles,
            route,
        );
        self.auth.recorder().emit(
            Event::new(
                EventKind::AdminRoleCumulationUsed,
                Outcome::Success,
                ActorKind::User,
                session.user.to_string(),
            )
            .uuid(field::USER_ID, session.user.to_bytes())
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .text(field::ROLE, role.as_str())
            .text(field::ROLES, roles)
            .text(field::ROUTE, truncate(route))
            .text(field::CLIENT_ADDR, peer.to_string()),
        );
    }

    async fn touch(&self, session: Uuid, now: u64) -> Result<(), ApiError> {
        sqlx::query!(
            "UPDATE web_session SET last_activity_at = $2
             WHERE login_session_id = $1::text::uuid AND last_activity_at < $2",
            session.to_string(),
            i64_of(now),
        )
        .execute(self.auth.pool())
        .await
        .map(|_| ())
        .map_err(|e| broken(&e.into()))
    }

    async fn end(
        &self,
        session: &SessionRecord,
        end: SessionEnd,
        peer: SocketAddr,
    ) -> Result<(), ApiError> {
        let user = session.user;
        let core_event = |kind| Event::new(kind, Outcome::Success, ActorKind::Core, CORE_ACTOR);
        let revocation = match end {
            SessionEnd::Logout => Revocation {
                revoked_by: format!("user:{user}"),
                reason: "déconnexion du portail",
                event: Event::new(
                    EventKind::LoginSessionRevoked,
                    Outcome::Success,
                    ActorKind::User,
                    user.to_string(),
                )
                .text(field::CHANNEL, Channel::Web.as_str())
                .text(field::CLIENT_ADDR, peer.to_string()),
                log: "login_session.revoked",
            },
            SessionEnd::Idle => Revocation {
                revoked_by: CORE_ACTOR.into(),
                reason: IDLE_REASON,
                event: core_event(EventKind::WebSessionExpired)
                    .u64(field::EXPIRES_AT, session.last_activity_at)
                    .text(field::CLIENT_ADDR, peer.to_string()),
                log: "web_session.expired",
            },
            SessionEnd::SourceChanged => Revocation {
                revoked_by: CORE_ACTOR.into(),
                reason: "session du portail présentée depuis une autre source",
                event: core_event(EventKind::WebSessionSourceChanged)
                    .text(field::SOURCE, session.source.to_string())
                    .text(field::CLIENT_ADDR, peer.to_string()),
                log: "web_session.source_changed",
            },
        };
        self.revoke_with(session.login_session, revocation)
            .await
            .map(|_| ())
            .map_err(|e| broken(&e))
    }

    async fn sweep(&self, now: u64, idle_secs: u64) -> Result<usize, ApiError> {
        // The access requests not decided in time (ADR-0031, § 8), at the
        // pace of the idle sessions.
        if let Some(approvals) = &self.approvals
            && let Err(e) = approvals.expire_due(now).await
        {
            tracing::warn!(
                event = "access_request.expiry_failed",
                code = e.code(),
                "{e}"
            );
        }
        // The administration given until an instant (ADR-0057): already
        // without effect.
        if let Err(e) = administration::expire(self.auth.pool(), now).await {
            tracing::warn!(event = "user.role_expiry_failed", code = e.code(), "{e}");
        }
        // The reviews of the emergency accesses still to be made (ADR-0039).
        if let Some(emergencies) = &self.emergencies
            && let Err(e) = emergencies.remind(now).await
        {
            tracing::warn!(event = "emergency.reminder_failed", code = e.code(), "{e}");
        }
        // The passwords asked for and not shown in time (ADR-0038).
        if let Some(checkouts) = &self.checkouts
            && let Err(e) = checkouts.sweep(now).await
        {
            tracing::warn!(event = "checkout.expiry_failed", code = e.code(), "{e}");
        }
        let idle = sqlx::query!(
            r#"SELECT w.login_session_id::text AS "id!", w.last_activity_at
               FROM web_session w JOIN login_session l ON l.id = w.login_session_id
               WHERE l.revoked_at IS NULL AND w.last_activity_at < $1
               ORDER BY w.last_activity_at LIMIT 256"#,
            i64_of(now.saturating_sub(idle_secs)),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        let mut revoked = 0;
        for row in idle {
            let id = uuid(&row.id).map_err(|e| broken(&e))?;
            let revocation = Revocation {
                revoked_by: CORE_ACTOR.into(),
                reason: IDLE_REASON,
                event: Event::new(
                    EventKind::WebSessionExpired,
                    Outcome::Success,
                    ActorKind::Core,
                    CORE_ACTOR,
                )
                .u64(field::EXPIRES_AT, u64_of(row.last_activity_at)),
                log: "web_session.expired",
            };
            if self
                .revoke_with(id, revocation)
                .await
                .map_err(|e| broken(&e))?
            {
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    async fn open_gateway(
        &self,
        session: &SessionRecord,
        grant: &str,
        peer: SocketAddr,
        web_app: bool,
        ticket: Option<[u8; 32]>,
    ) -> Result<GatewayStream, WebError> {
        let Some(web) = &self.access else {
            return Err(gateway_refused(access::NO_AGENT));
        };
        let client = peer.to_string();
        let by = access::Presenter {
            subject: session.user,
            login_session: session.login_session,
            client_address: &client,
        };
        let refuse = |refusal: Refusal| {
            tracing::warn!(
                event = "gateway.refused",
                login_session = %session.login_session,
                code = refusal.code,
                "{}",
                refusal.reason
            );
            self.auth
                .recorder()
                .emit(access::gateway_refused_event(&by, &refusal));
            gateway_refused(refusal.code)
        };
        // Watched before the grant is presented: a revocation in between
        // still cuts the session.
        let cut = web.relays.watch(session.login_session);
        let asked = std::time::Instant::now();
        let presented = match access::present_web_grant(
            self.auth.pool(),
            &web.grants,
            &by,
            grant,
            web_app,
            unix_now(),
        )
        .await
        {
            Ok(presented) => presented,
            Err(refusal) => return Err(refuse(refusal)),
        };
        self.auth.recorder().critical(&[presented.appended]);
        let tunnel = agent_for(&*web.agents, presented.agent, presented.group);
        let Some((agent, tunnel)) = tunnel else {
            return Err(refuse(Refusal {
                code: access::NO_AGENT,
                reason: format!("aucun agent du groupe {} connecté", presented.group),
                pdp_version: None,
            }));
        };
        if presented.isolated && tunnel.peer_messages() < ISOLATED_SINCE {
            return Err(refuse(too_old_for_a_browser(agent)));
        }
        // An agent that cannot hold a session is not asked to.
        let holds = tunnel.peer_messages() >= RESUMABLE_SINCE;
        let ticket = ticket.filter(|_| holds);
        let opening = AgentOpening::Grant {
            grant: grant.to_owned(),
            resumable: ticket.is_some(),
        };
        let opened = gateway::open_stream(&tunnel, presented.jti, &opening).await;
        match opened {
            Ok(StreamOpening::Opened(id, channel)) => {
                if let Some(ticket) = ticket {
                    self.ticket_kept(id, session.login_session, ticket).await;
                }
                crate::metrics::OPENINGS.observe(asked.elapsed());
                tracing::info!(
                    event = "gateway.opened",
                    login_session = %session.login_session,
                    session = %id,
                    jti = %presented.jti,
                    agent = %agent,
                );
                Ok(GatewayStream {
                    session: id,
                    jti: presented.jti,
                    agent,
                    channel,
                    tunnel,
                    cut,
                    site: presented.site,
                    continuity: if ticket.is_some() || (web_app && holds) {
                        Continuity::First
                    } else {
                        Continuity::Single
                    },
                })
            }
            Ok(StreamOpening::Refused(code)) => Err(refuse(refused_by_agent(agent, &code))),
            Err(e) => Err(refuse(Refusal {
                code: access::NO_AGENT,
                reason: format!("flux navigateur vers l'agent {agent} : {e}"),
                pdp_version: None,
            })),
        }
    }

    async fn resume_gateway(
        &self,
        session: &SessionRecord,
        ticket: [u8; 32],
        next: [u8; 32],
        peer: SocketAddr,
    ) -> Result<GatewayStream, Refused> {
        self.resume_with(session, peer, async |deciding, by| {
            resume::take_ticket(deciding, by, ticket, next).await
        })
        .await
    }

    async fn resume_app(
        &self,
        session: &SessionRecord,
        app_session: Uuid,
        peer: SocketAddr,
    ) -> Result<GatewayStream, Refused> {
        self.resume_with(session, peer, async |deciding, by| {
            resume::take_app(deciding, by, app_session).await
        })
        .await
    }

    async fn keep_app(&self, app: &super::apps::AppSession) {
        let kept = resume::KeptApp {
            label: app.label.clone(),
            hosts: app.hosts,
            entry: app.entry.clone(),
            source: app.source,
            ends_at: app.ends_at,
        };
        let kept = resume::keep_app(self.auth.pool(), app.session, app.login_session, &kept);
        not_kept(app.session, kept.await);
    }

    async fn keep_app_cookie(&self, app: &super::apps::AppSession, index: usize, cookie: [u8; 32]) {
        let kept = resume::keep_cookie(self.auth.pool(), app.session, index, cookie);
        not_kept(app.session, kept.await);
    }

    async fn forget_app(&self, session: Uuid) {
        not_kept(session, resume::forget_app(self.auth.pool(), session).await);
    }

    async fn find_app(
        &self,
        label: &str,
        index: usize,
        cookie: [u8; 32],
    ) -> Result<resume::FoundApp, Refused> {
        resume::find_app(self.auth.pool(), label, index, cookie, unix_now()).await
    }

    async fn gateway_closed(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
        opened: (Uuid, Uuid),
        ended: &Relayed,
    ) {
        let client = peer.to_string();
        let by = access::Presenter {
            subject: session.user,
            login_session: session.login_session,
            client_address: &client,
        };
        tracing::info!(
            event = "gateway.closed",
            login_session = %session.login_session,
            session = %opened.0,
            code = ended.code,
            bytes_from_browser = ended.from_browser,
            bytes_to_browser = ended.to_browser,
            "{}",
            ended.reason
        );
        self.auth.recorder().emit(access::gateway_closed_event(
            &by,
            opened.0,
            opened.1,
            ended.code.unwrap_or(ended.reason),
            ended.from_browser,
            ended.to_browser,
        ));
    }

    fn web_app_launched(&self, app: &super::apps::AppSession, host: &str, peer: SocketAddr) {
        let client = peer.to_string();
        let by = access::Presenter {
            subject: app.user,
            login_session: app.login_session,
            client_address: &client,
        };
        tracing::info!(
            event = "web_app.launched",
            login_session = %app.login_session,
            session = %app.session,
            host,
            "application web ouverte"
        );
        self.auth.recorder().emit(access::web_app_launched_event(
            &by,
            app.session,
            app.jti,
            host,
        ));
    }

    async fn login_sessions(&self) -> Result<LoginSessionList, ApiError> {
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "id!", s.user_id::text AS "user!", u.name, s.channel,
                      s.started_at, s.expires_at
               FROM login_session s JOIN app_user u ON u.id = s.user_id
               WHERE s.revoked_at IS NULL AND s.expires_at > $1
               ORDER BY s.started_at DESC, s.id
               LIMIT $2"#,
            i64_of(unix_now()),
            i64_of(MAX_LISTED_SESSIONS as u64),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        let sessions = rows
            .into_iter()
            .map(|r| {
                Ok(LoginSessionItem {
                    id: uuid(&r.id)?.to_string(),
                    user: uuid(&r.user)?.to_string(),
                    username: r.name,
                    channel: Channel::parse(&r.channel).unwrap_or(Channel::Cli),
                    started_at: u64_of(r.started_at),
                    expires_at: u64_of(r.expires_at),
                })
            })
            .collect::<Result<Vec<_>, CoreError>>()
            .map_err(|e| broken(&e))?;
        Ok(LoginSessionList { sessions })
    }

    async fn revoke(&self, by: &SessionRecord, id: Uuid, reason: &str) -> Result<bool, ApiError> {
        let revocation = Revocation {
            revoked_by: format!("user:{}", by.user),
            reason,
            event: Event::new(
                EventKind::LoginSessionRevoked,
                Outcome::Success,
                ActorKind::User,
                by.user.to_string(),
            )
            .text(field::CHANNEL, Channel::Web.as_str()),
            log: "login_session.revoked",
        };
        self.revoke_with(id, revocation)
            .await
            .map_err(|e| broken(&e))
    }

    async fn device_lookup(
        &self,
        session: &SessionRecord,
        user_code: &str,
    ) -> Result<DeviceInfo, WebError> {
        let code = self.device_code(session, user_code)?;
        self.auth
            .device_lookup(&code)
            .await
            .map_err(|e| WebError::from(broken(&e)))?
            .ok_or_else(super::device_unknown)
    }

    async fn device_decide(
        &self,
        session: &SessionRecord,
        request: &DeviceDecisionRequest,
        peer: SocketAddr,
    ) -> Result<DeviceInfo, WebError> {
        let code = self.device_code(session, &request.user_code)?;
        self.auth
            .device_decide(session.user, &code, request.approve, peer)
            .await
            .map_err(|e| WebError::from(broken(&e)))?
            .ok_or_else(super::device_unknown)
    }

    async fn catalog(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
        filter: Option<String>,
    ) -> Result<Catalog, WebError> {
        self.catalog_of(session.user, peer, filter).await
    }

    async fn access_sessions(
        &self,
        session: &SessionRecord,
    ) -> Result<AccessSessionList, ApiError> {
        self.access_sessions_of(session).await
    }

    async fn live_sessions(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> Result<LiveSessionList, WebError> {
        self.sessions_in_progress(session, filter).await
    }

    async fn cut_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ReasonRequest,
        peer: SocketAddr,
    ) -> Result<CutAnswer, WebError> {
        self.session_cut(session, id, &request, peer).await
    }

    async fn search(
        &self,
        session: &SessionRecord,
        request: SearchRequest,
        peer: SocketAddr,
    ) -> Result<SearchAnswer, WebError> {
        self.searched(session, request, peer).await
    }

    async fn tell_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: MessageRequest,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        self.session_told(session, id, &request, peer).await
    }

    async fn watch_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ReasonRequest,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        self.observation_started(session, id, &request, peer).await
    }

    async fn watched_window(
        &self,
        session: &SessionRecord,
        id: Uuid,
        (offset, index): (u64, u64),
    ) -> Result<RecordingFile, WebError> {
        let from = crate::transcripts::Cursor { offset, index };
        self.observation_window(session, id, from).await
    }

    async fn unwatch_session(&self, session: &SessionRecord, id: Uuid) -> Result<(), WebError> {
        self.observation_stopped(session, id).await;
        Ok(())
    }

    async fn audit_sessions(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> Result<AccessSessionList, WebError> {
        self.audit_sessions_of(session, filter).await
    }

    async fn recording(
        &self,
        session: &SessionRecord,
        id: Uuid,
        reason: Option<String>,
        from: Option<(u64, u64)>,
        peer: SocketAddr,
    ) -> Result<RecordingFile, WebError> {
        let from = from.map(|(offset, index)| crate::transcripts::Cursor { offset, index });
        self.recording_of(session, id, reason, from, peer).await
    }

    async fn inventory(&self) -> Result<InventoryView, WebError> {
        self.inventory_view().await
    }

    async fn change_inventory(
        &self,
        session: &SessionRecord,
        change: InventoryChange,
    ) -> Result<Option<Created>, WebError> {
        self.change(session, change).await
    }

    async fn people(
        &self,
        session: &SessionRecord,
        request: PeopleRequest,
    ) -> Result<PeopleAnswer, WebError> {
        self.people_of(session, request).await
    }

    async fn rights(
        &self,
        session: &SessionRecord,
        request: RightsRequest,
    ) -> Result<RightsAnswer, WebError> {
        self.rights_of(session, request).await
    }

    async fn journal(
        &self,
        session: &SessionRecord,
        request: JournalRequest,
        peer: SocketAddr,
    ) -> Result<JournalAnswer, WebError> {
        self.journal_of(session, &request, peer).await
    }

    async fn destinations(
        &self,
        session: &SessionRecord,
        request: DestinationsRequest,
    ) -> Result<DestinationsAnswer, WebError> {
        self.destinations_of(session, request).await
    }

    async fn gateways(
        &self,
        session: &SessionRecord,
        request: GatewaysRequest,
    ) -> Result<GatewaysAnswer, WebError> {
        self.gateways_of(session, request).await
    }

    async fn discovery(
        &self,
        session: &SessionRecord,
        asked: DiscoveryAsked,
    ) -> Result<DiscoveryAnswer, WebError> {
        self.discovery_of(session, asked).await
    }

    async fn alerts(
        &self,
        session: &SessionRecord,
        request: AlertsRequest,
    ) -> Result<AlertsAnswer, WebError> {
        self.alerts_of(session, request).await
    }

    async fn requirements(
        &self,
        session: &SessionRecord,
        request: RequirementsRequest,
    ) -> Result<RequirementsAnswer, WebError> {
        self.requirements_of(session, request).await
    }

    async fn invitation(&self, token: InvitationToken) -> Result<InvitationView, WebError> {
        self.invitation_of(&token).await
    }

    async fn accept_invitation(
        &self,
        acceptance: InvitationAcceptance,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> Result<SessionRecord, WebError> {
        let request = self.invitation_accepted(acceptance, peer).await?;
        Ok(self
            .open(request, cookie_sha256, source, session_secs, peer)
            .await?)
    }

    async fn access_requests(
        &self,
        session: &SessionRecord,
    ) -> Result<AccessRequestList, WebError> {
        self.access_requests_of(session).await
    }

    async fn create_access_request(
        &self,
        session: &SessionRecord,
        request: NewAccessRequest,
    ) -> Result<Created, WebError> {
        self.create_request(session, request).await
    }

    async fn cancel_access_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> Result<(), WebError> {
        self.cancel_request(session, id).await
    }

    async fn approvals(&self, session: &SessionRecord) -> Result<AccessRequestList, WebError> {
        self.approvals_of(session).await
    }

    async fn decide_access_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> Result<(), WebError> {
        self.decide_request(session, id, approve, decision).await
    }

    async fn vault(
        &self,
        session: &SessionRecord,
        request: VaultRequest,
    ) -> Result<VaultAnswer, WebError> {
        self.vault_of(session, request).await
    }

    async fn security(
        &self,
        session: &SessionRecord,
        request: SecurityRequest,
        peer: SocketAddr,
    ) -> Result<SecurityAnswer, WebError> {
        self.security_of(session, request, peer).await
    }

    async fn requestable(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
    ) -> Result<RequestableList, WebError> {
        self.requestable_of(session, peer).await
    }

    async fn checkouts(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> Result<CheckoutList, WebError> {
        self.checkouts_of(session, others).await
    }

    async fn create_checkout(
        &self,
        session: &SessionRecord,
        request: NewCheckout,
        peer: SocketAddr,
    ) -> Result<Created, WebError> {
        self.checkout_created(session, request, peer).await
    }

    async fn cancel_checkout(&self, session: &SessionRecord, id: Uuid) -> Result<(), WebError> {
        self.checkout_cancelled(session, id).await
    }

    async fn show_checkout(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ShowCheckout,
        peer: SocketAddr,
    ) -> Result<ShownPassword, WebError> {
        self.checkout_shown(session, id, request, peer).await
    }

    async fn decide_checkout(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> Result<(), WebError> {
        self.checkout_decided(session, id, approve, decision).await
    }

    async fn emergencies(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> Result<EmergencyList, WebError> {
        self.emergencies_of(session, others).await
    }

    async fn open_emergency(
        &self,
        session: &SessionRecord,
        request: NewEmergency,
    ) -> Result<Created, WebError> {
        self.emergency_opened(session, request).await
    }

    async fn end_emergency(&self, session: &SessionRecord, id: Uuid) -> Result<(), WebError> {
        self.emergency_ended(session, id).await
    }

    async fn review_emergency(
        &self,
        session: &SessionRecord,
        id: Uuid,
        review: EmergencyReview,
    ) -> Result<(), WebError> {
        self.emergency_reviewed(session, id, review).await
    }

    async fn schedules(&self) -> Result<ScheduleList, WebError> {
        self.schedule_list().await
    }

    async fn add_schedule(
        &self,
        session: &SessionRecord,
        schedule: ScheduleItem,
    ) -> Result<Created, WebError> {
        self.create_schedule(session, schedule).await
    }

    async fn networks(&self) -> Result<NetworkList, WebError> {
        self.network_list().await
    }

    async fn add_network(
        &self,
        session: &SessionRecord,
        network: NetworkItem,
    ) -> Result<Created, WebError> {
        self.create_network(session, network).await
    }

    async fn reviews(&self, session: &SessionRecord, all: bool) -> Result<ReviewList, WebError> {
        self.review_list(session, all).await
    }

    async fn review_rights(
        &self,
        session: &SessionRecord,
        id: Uuid,
        after: Option<(Uuid, Uuid)>,
    ) -> Result<ReviewedRights, WebError> {
        self.rights_to_review(session, id, after).await
    }

    async fn decide_review(
        &self,
        session: &SessionRecord,
        id: Uuid,
        confirm: bool,
        decision: ReviewDecision,
    ) -> Result<(), WebError> {
        self.decide_rights(session, id, confirm, decision).await
    }

    async fn open_review(
        &self,
        session: &SessionRecord,
        review: NewReview,
    ) -> Result<Created, WebError> {
        self.open_campaign(session, review).await
    }

    async fn change_review(
        &self,
        session: &SessionRecord,
        id: Uuid,
        days: Option<u32>,
    ) -> Result<(), WebError> {
        self.change_campaign(session, id, days).await
    }

    async fn suspended_rights(&self) -> Result<SuspendedRights, WebError> {
        self.suspended_list().await
    }

    async fn restore_right(
        &self,
        session: &SessionRecord,
        right: RightRef,
    ) -> Result<(), WebError> {
        self.give_back(session, right).await
    }

    async fn grant_access(
        &self,
        session: &SessionRecord,
        request: AccessRequest,
        peer: SocketAddr,
    ) -> Result<AccessGrant, WebError> {
        let request_of = WebRequest {
            subject: session.user,
            login_session: session.login_session,
            account: request.account,
            resource: request.resource,
            protocol: match request.protocol {
                AccessProtocol::Ssh => Protocol::Ssh,
                AccessProtocol::Rdp => Protocol::Rdp,
                AccessProtocol::Vnc => Protocol::Vnc,
                AccessProtocol::Web => Protocol::Web,
            },
            desktop: request.desktop,
            channel: request.channel,
            client_address: peer.to_string(),
        };
        let decided = match &self.access {
            None => Err(Refusal {
                code: access::NO_AGENT,
                reason: "décision d'accès du portail non configurée".into(),
                pdp_version: None,
            }),
            Some(_)
                if self
                    .requests
                    .check(session.login_session, std::time::Instant::now())
                    != rate::Decision::Allowed =>
            {
                Err(Refusal {
                    code: access::RATE_LIMITED,
                    reason: "demandes d'accès de la session au-delà de la limite".into(),
                    pdp_version: None,
                })
            }
            Some(web) => {
                access::portal_grant(
                    self.auth.pool(),
                    (&web.policies, &web.grants, web.rdp_files.as_deref()),
                    &request_of,
                    |group| picked(&*web.agents, group),
                    unix_now(),
                )
                .await
            }
        };
        match decided {
            Ok(issued) => {
                self.auth.recorder().critical(&[issued.appended]);
                tracing::info!(
                    event = if request.channel == AccessChannel::Web {
                        "access.web_granted"
                    } else {
                        "access.native_granted"
                    },
                    login_session = %session.login_session,
                    jti = %issued.content.jti,
                    agent = %issued.agent,
                );
                // The direct door, and the files that target it
                // (ADR-0028): the agents keep the grant for NTLM. Never
                // the grant of a file of the RD Gateway.
                if let Some(web) = &self.access
                    && (request.channel == AccessChannel::RdpDirect
                        || (request.channel == AccessChannel::RdpFile
                            && web.rdp_files.as_ref().is_some_and(|f| f.direct())))
                {
                    push_direct_grant(web.agents.as_ref(), &request_of, &issued).await;
                }
                Ok(AccessGrant {
                    grant: issued.grant,
                    resource: request_of.resource,
                    account: request_of.account,
                    protocol: request.protocol,
                    expires_at: issued.content.expires_at,
                    max_session_secs: issued.content.claims.max_session_secs,
                    launch: None,
                    isolated: request.protocol == AccessProtocol::Web && issued.site.is_none(),
                    rdp_file: issued.rdp_file,
                    supervised: issued
                        .content
                        .claims
                        .rights
                        .contains(ostena_grant::Rights::SUPERVISED),
                })
            }
            Err(refusal) => {
                tracing::warn!(
                    event = "access.web_refused",
                    login_session = %session.login_session,
                    code = refusal.code,
                    "{}",
                    refusal.reason
                );
                if refusal.code != access::RATE_LIMITED {
                    self.auth
                        .recorder()
                        .emit(access::web_refused_event(&request_of, &refusal));
                }
                Err(access_refused(&refusal))
            }
        }
    }
}
