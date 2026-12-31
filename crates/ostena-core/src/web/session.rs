//! Browser sessions of the portal (ADR-0020, § 3): the cookie, the decision
//! on a presented session, and the store behind them.
//!
//! The cookie `__Host-ostena_session` holds 256 random bits drawn by
//! `ostena-crypto`, in base64url; the store keeps only their SHA-256. The
//! decision ([`decide`]) is pure: every store (PostgreSQL, the in-memory
//! store of the tests) goes through it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::body::Bytes;
use hyper::header::{COOKIE, HeaderMap};
use ostena_common::api::administration::{AdminGrant, Permission};
use ostena_common::api::portal::{
    AccessSessionList, AccountGroupMember, AccountRef, Catalog, Created, InventoryView,
    NewAccountGroup, NewResource, ResourceDisplayName,
};
use ostena_common::api::web::{
    AccessGrant, AccessRequest, LoginSessionList, NegotiateRequest, ProviderList,
    ReauthenticateRequest, Role, SecondFactorRequest, SessionInfo, SessionRequest,
};
use ostena_common::api::webauthn::{
    WebAuthnChallenge, WebAuthnCreation, WebAuthnCredentialItem, WebAuthnCredentialList,
    WebAuthnRegistration,
};
use ostena_common::secret::SecretBytes;
use ostena_tunnel::Uuid;
use zeroize::Zeroizing;

use ostena_common::api::approval::{
    AccessRequestList, NetworkItem, NetworkList, NewAccessRequest, RequestDecision, ScheduleItem,
    ScheduleList,
};
use ostena_common::api::checkout::{
    CheckoutList, NewCheckout, RequestableList, ShowCheckout, ShownPassword,
};
use ostena_common::api::device::{DeviceDecisionRequest, DeviceInfo};
use ostena_common::api::emergency::{EmergencyList, EmergencyReview, NewEmergency};
use ostena_common::api::journal::{JournalAnswer, JournalRequest};
use ostena_common::api::people::{InvitationAcceptance, InvitationToken, InvitationView};
use ostena_common::api::review::{
    NewReview, ReviewDecision, ReviewList, ReviewedRights, RightRef, SuspendedRights,
};
use ostena_common::api::search::{SearchAnswer, SearchRequest};
use ostena_common::api::supervision::{CutAnswer, LiveSessionList, MessageRequest, ReasonRequest};

use super::WebError;
use super::alerts::{AlertsAnswer, AlertsRequest};
use super::destinations::{DestinationsAnswer, DestinationsRequest};
use super::discovery::{DiscoveryAnswer, DiscoveryAsked};
use super::gateway::{GatewayStream, Relayed};
use super::gateways::{GatewaysAnswer, GatewaysRequest};
use super::people::{PeopleAnswer, PeopleRequest};
use super::requirements::{RequirementsAnswer, RequirementsRequest};
use super::rights::{RightsAnswer, RightsRequest};
use super::security::{SecurityAnswer, SecurityRequest};
use super::sso::{self, Callback, SamlPost};
use super::vault::{VaultAnswer, VaultRequest};
use crate::api::ApiError;

/// A sealed recording served to the portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingFile {
    /// Its media type: `video/x-matroska` (RDP),
    /// `application/x-asciicast` (SSH) or `application/jsonl` (journal of
    /// a web application).
    pub content_type: &'static str,
    /// The file, as sealed, or one window of it. The PostgreSQL store ties
    /// the slot of the read to these bytes: it is released once they are
    /// sent (PT-M3-03).
    pub bytes: Bytes,
    /// Where the next window starts (offset in the stored file, number of
    /// its chunk); `None` for the whole file or the last window.
    pub next: Option<(u64, u64)>,
    /// The audit role was used: the session is not of the user.
    pub by_audit: bool,
}

/// Name of the session cookie. The `__Host-` prefix makes the browser
/// require `Secure`, `Path=/` and no `Domain`.
pub const COOKIE_NAME: &str = "__Host-ostena_session";
/// Random bits of a cookie value, in bytes.
pub const COOKIE_BYTES: usize = 32;
/// Length of a cookie value in base64url without padding.
pub const COOKIE_LEN: usize = 43;
/// Header of the background requests of the portal, which do not push the
/// idle deadline back.
pub const BACKGROUND_HEADER: &str = "x-ostena-background";
/// Most seconds since the last authentication for a sensitive action.
pub const REAUTH_SECS: u64 = 300;
/// The last activity is written at most this often, in seconds: the idle
/// deadline is exact to this much, never later.
pub const TOUCH_SECS: u64 = 10;

/// A new cookie value: its text for `Set-Cookie`, and the SHA-256 the
/// store keeps.
///
/// # Errors
///
/// [`ApiError::unavailable`] if the random generator fails.
pub fn new_cookie() -> Result<(Zeroizing<String>, [u8; 32]), ApiError> {
    let raw = Zeroizing::new(
        ostena_crypto::rand::array::<COOKIE_BYTES>().map_err(|_| ApiError::unavailable())?,
    );
    let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    Ok((text, ostena_crypto::sha256::digest(&raw[..])))
}

/// The `Set-Cookie` value for `value`: session cookie (no expiry), sent
/// only over TLS, never to scripts, never on cross-site requests.
pub fn set_cookie(value: &str) -> String {
    format!("{COOKIE_NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Strict")
}

/// The `Set-Cookie` value that removes the cookie.
pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

/// The SHA-256 of the session cookie of `headers`, if exactly one is
/// present and well formed (43 base64url characters, 32 bytes). Several
/// cookies of that name are refused: the browser would not send two.
pub fn presented(headers: &HeaderMap) -> Option<[u8; 32]> {
    cookie_secret(headers, COOKIE_NAME).map(|raw| ostena_crypto::sha256::digest(&raw))
}

/// The 32 random bytes of the cookie `name` of `headers`, if exactly one is
/// present and well formed (43 base64url characters).
pub(crate) fn cookie_secret(headers: &HeaderMap, name: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut found = None;
    for header in headers.get_all(COOKIE) {
        let text = header.to_str().ok()?;
        for pair in text.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if key != name {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
    }
    let value = found?;
    if value.len() != COOKIE_LEN {
        return None;
    }
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(value).ok()?);
    (raw.len() == COOKIE_BYTES).then_some(raw)
}

/// A browser session as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Its login session.
    pub login_session: Uuid,
    /// The user.
    pub user: Uuid,
    /// The user name.
    pub username: String,
    /// The display name.
    pub display_name: String,
    /// What the user may administer now, by role (ADR-0057).
    pub administration: Vec<AdminGrant>,
    /// The source it is bound to ([`crate::api::source_of`]).
    pub source: IpAddr,
    /// End whatever the activity, Unix seconds.
    pub expires_at: u64,
    /// Last authentication with both factors, Unix seconds.
    pub authenticated_at: u64,
    /// Last request that was not a background one, Unix seconds.
    pub last_activity_at: u64,
    /// The login session is revoked.
    pub revoked: bool,
    /// The user is active.
    pub user_active: bool,
    /// Opened by an identity provider, the second factor still due
    /// (`WEB-E009` on every route but the current session, the logout and
    /// the second factor).
    pub second_factor_pending: bool,
    /// The identity provider that opened the session, if any.
    pub identity_source: Option<String>,
    /// The subject at that provider (`sub`, `NameID`).
    pub idp_subject: Option<String>,
    /// The session at that provider (`sid`, `SessionIndex`), if given.
    pub idp_session: Option<String>,
}

impl SessionRecord {
    /// End without activity, at `idle_secs` after the last activity, never
    /// after the absolute end.
    pub fn idle_expires_at(&self, idle_secs: u64) -> u64 {
        self.last_activity_at
            .saturating_add(idle_secs)
            .min(self.expires_at)
    }

    /// The roles held, whole or in part, sorted.
    pub fn roles(&self) -> Vec<Role> {
        let mut roles: Vec<Role> = self.administration.iter().map(|g| g.role).collect();
        roles.sort_unstable();
        roles
    }

    /// Whether the user holds `permission`, on everything or on a group:
    /// see [`SessionRecord::limit`].
    pub fn may(&self, permission: Permission) -> bool {
        self.administration.iter().any(|g| g.has(permission))
    }

    /// The group (UUID) that limits `permission`, if one does.
    pub fn limit(&self, permission: Permission) -> Option<&str> {
        self.administration
            .iter()
            .find(|g| g.has(permission))?
            .scope
            .as_deref()
    }

    /// What `GET /api/v1/session` answers.
    pub fn info(&self, idle_secs: u64) -> SessionInfo {
        SessionInfo {
            login_session: self.login_session.to_string(),
            user: self.user.to_string(),
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            roles: self.roles(),
            permissions: Permission::ALL
                .into_iter()
                .filter(|&p| self.may(p))
                .collect(),
            limited: Permission::ALL
                .into_iter()
                .filter(|&p| self.limit(p).is_some())
                .collect(),
            scopes: self
                .administration
                .iter()
                .filter_map(|g| g.scope_name.clone())
                .collect(),
            authenticated_at: self.authenticated_at,
            expires_at: self.expires_at,
            idle_expires_at: self.idle_expires_at(idle_secs),
            second_factor_pending: self.second_factor_pending,
            identity_source: self.identity_source.clone(),
        }
    }
}

/// The decision on a presented session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Valid: the request goes on.
    Valid,
    /// Revoked, or its user disabled.
    Revoked,
    /// Past its absolute end.
    Expired,
    /// Presented from another source: it is revoked.
    SourceChanged,
    /// No activity for the idle time: it is revoked.
    Idle,
}

/// Decides on `record` presented at `now` from `source`. The deadlines are
/// the server's: nothing the browser keeps can push them back.
pub fn decide(
    record: &SessionRecord,
    now: u64,
    idle_secs: u64,
    bind_source: bool,
    source: IpAddr,
) -> Verdict {
    if record.revoked || !record.user_active {
        Verdict::Revoked
    } else if now >= record.expires_at {
        Verdict::Expired
    } else if bind_source && record.source != source {
        Verdict::SourceChanged
    } else if now >= record.idle_expires_at(idle_secs) {
        Verdict::Idle
    } else {
        Verdict::Valid
    }
}

/// The reason of the login sessions revoked for lack of activity. It closes
/// the sessions relayed by Ostena, not those of the applications that trust
/// it (ADR-0047).
pub const IDLE_REASON: &str = "inactivité du portail";

/// Why the core ends a browser session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// `DELETE /api/v1/session`.
    Logout,
    /// No activity for the idle time (`web_session.expired`).
    Idle,
    /// Presented from another source (`web_session.source_changed`).
    SourceChanged,
}

/// `WAN-E006`: WebAuthn is not on in this store.
fn webauthn_off() -> WebError {
    WebError::refused(
        hyper::StatusCode::CONFLICT,
        "WAN-E006",
        "WebAuthn n'est pas actif sur ce core",
    )
}

/// A change of the inventory asked from the portal (ADR-0020, PR 16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryChange {
    /// A resource.
    Resource(Box<NewResource>),
    /// The display name of a resource.
    DisplayName(ResourceDisplayName),
    /// An account of a resource.
    Account(AccountRef),
    /// A group of accounts.
    AccountGroup(NewAccountGroup),
    /// An account added to a group of accounts.
    AddMember(AccountGroupMember),
    /// An account removed from a group of accounts.
    RemoveMember(AccountGroupMember),
}

/// The store of the browser sessions, and the authentication behind them.
pub trait WebBackend: Send + Sync + 'static {
    /// Whether this core opens accesses now (`GET /api/v1/health`): not
    /// while its writes wait for the other node of the pair (ADR-0041).
    fn serving(&self) -> bool {
        true
    }

    /// The identity provider of the applications (ADR-0047), if it is one.
    fn federation(&self) -> Option<&Arc<crate::federation::Federation>> {
        None
    }

    /// Checks the two factors of `request` and opens a browser session of
    /// `session_secs` bound to `source`, whose cookie has the SHA-256
    /// `cookie_sha256`. Every refusal is `AUTH-E001`.
    fn open(
        &self,
        request: SessionRequest,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SessionRecord, ApiError>> + Send;

    /// Accepts the Kerberos ticket `token`, then checks the TOTP code of
    /// `request` for the user it names, and opens a browser session as
    /// [`Self::open`] does. Returns the answer token of the acceptor, if
    /// any. Every refusal is `AUTH-E001`.
    fn negotiate(
        &self,
        token: &[u8],
        request: NegotiateRequest,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(SessionRecord, Option<Vec<u8>>), ApiError>> + Send;

    /// Checks the two factors of the user of `session` again and gives the
    /// session the cookie `cookie_sha256`: the old value stops working.
    fn reauthenticate(
        &self,
        session: &SessionRecord,
        request: ReauthenticateRequest,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SessionRecord, ApiError>> + Send;

    /// The session whose cookie has the SHA-256 `cookie_sha256`.
    fn find(
        &self,
        cookie_sha256: [u8; 32],
    ) -> impl Future<Output = Result<Option<SessionRecord>, ApiError>> + Send;

    /// Records an activity of `session` at `now`.
    fn touch(&self, session: Uuid, now: u64) -> impl Future<Output = Result<(), ApiError>> + Send;

    /// `session`, whose user holds incompatible administration roles
    /// (allowed by `core.admin.allow_role_cumulation`, ADR-0022), calls
    /// `route` under `role`: recorded at best (`admin.role_cumulation_used`).
    fn role_cumulation_used(
        &self,
        session: &SessionRecord,
        role: Role,
        route: &str,
        peer: SocketAddr,
    ) {
        let _ = (session, role, route, peer);
    }

    /// Revokes `session` for `end`, seen from `peer`, with its audit record.
    fn end(
        &self,
        session: &SessionRecord,
        end: SessionEnd,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;

    /// The open login sessions, most recent first.
    fn login_sessions(&self) -> impl Future<Output = Result<LoginSessionList, ApiError>> + Send;

    /// Revokes the login session `id` for `reason`, by the administrator
    /// of `by`. `false` if there is no such session; revoking a revoked
    /// one changes nothing.
    fn revoke(
        &self,
        by: &SessionRecord,
        id: Uuid,
        reason: &str,
    ) -> impl Future<Output = Result<bool, ApiError>> + Send;

    /// Decides an access to `account@resource` for `session`, asked from
    /// `peer` (`POST /api/v1/access`): a grant for the browser gateway. A
    /// store without access decision refuses (`GTW-E003`).
    fn grant_access(
        &self,
        session: &SessionRecord,
        request: AccessRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<AccessGrant, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(WebError::refused(
            hyper::StatusCode::SERVICE_UNAVAILABLE,
            crate::access::NO_AGENT,
            crate::access::label(crate::access::NO_AGENT),
        )))
    }

    /// The catalogue of the user of `session` (`GET /api/v1/catalog`): the
    /// accounts and protocols the decision point allows now from `peer`, narrowed by
    /// `filter`. A store without access decision has none.
    fn catalog(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
        filter: Option<String>,
    ) -> impl Future<Output = Result<Catalog, WebError>> + Send {
        let _ = (session, peer, filter);
        std::future::ready(Ok(Catalog {
            items: vec![],
            truncated: false,
            policy_version: 0,
        }))
    }

    /// The sessions of the user of `session`, most recent first
    /// (`GET /api/v1/access-sessions`).
    fn access_sessions(
        &self,
        session: &SessionRecord,
    ) -> impl Future<Output = Result<AccessSessionList, ApiError>> + Send {
        let _ = session;
        std::future::ready(Ok(AccessSessionList { sessions: vec![] }))
    }

    /// The sessions of every user, most recent first, filtered by user
    /// name, account or resource (`GET /api/v1/audit/access-sessions`,
    /// role `audit`, plan M3, R8). Each names its user.
    fn audit_sessions(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> impl Future<Output = Result<AccessSessionList, WebError>> + Send {
        let _ = (session, filter);
        std::future::ready(Ok(AccessSessionList { sessions: vec![] }))
    }

    /// The sessions in progress of every user, filtered as
    /// [`Self::audit_sessions`] (role `supervisor`, ADR-0045).
    fn live_sessions(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> impl Future<Output = Result<LiveSessionList, WebError>> + Send {
        let _ = (session, filter);
        std::future::ready(Ok(LiveSessionList {
            sessions: vec![],
            truncated: false,
        }))
    }

    /// Searches what the recordings showed, for the user of `session`
    /// (ADR-0046): in their own sessions, or in those of everyone for the
    /// audit role, with a reason. A store without index refuses.
    fn search(
        &self,
        session: &SessionRecord,
        request: SearchRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SearchAnswer, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(super::search_refused(crate::search::DISABLED)))
    }

    /// Cuts the session `id` for the supervisor of `session`, asked from
    /// `peer`; an unknown or finished one is `404`.
    fn cut_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ReasonRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<CutAnswer, WebError>> + Send {
        let _ = (session, id, request, peer);
        std::future::ready(Err(super::access_session_unknown()))
    }

    /// Sends a message of the supervisor of `session` to the user of the
    /// session `id`, asked from `peer`.
    fn tell_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: MessageRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, request, peer);
        std::future::ready(Err(super::access_session_unknown()))
    }

    /// Starts the observation of the session `id` by the supervisor of
    /// `session`, asked from `peer` (ADR-0045): its user is told.
    fn watch_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ReasonRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, request, peer);
        std::future::ready(Err(super::access_session_unknown()))
    }

    /// What the session `id` shows from the position `from` on, in an
    /// observation in progress: waits a few seconds for something to show.
    fn watched_window(
        &self,
        session: &SessionRecord,
        id: Uuid,
        from: (u64, u64),
    ) -> impl Future<Output = Result<RecordingFile, WebError>> + Send {
        let _ = (session, id, from);
        std::future::ready(Err(super::access_session_unknown()))
    }

    /// Ends the observation of the session `id`, if it is in progress.
    fn unwatch_session(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id);
        std::future::ready(Ok(()))
    }

    /// The sealed recording of session `id` (`GET
    /// /api/v1/access-sessions/{id}/recording`, ADR-0023): of a session of
    /// the user of `session`, or of any session for the audit role. It is
    /// served once `recording.viewed` is written. A session unknown,
    /// hidden, or without a sealed file is `WEB-E005` alike. The session
    /// of another user needs a `reason`, written in `recording.viewed`
    /// (`WEB-E013` without it, plan M3, R8). With `from`, one window of
    /// the file from that position (plan M3, PR 14b). A store without
    /// recordings has none.
    fn recording(
        &self,
        session: &SessionRecord,
        id: Uuid,
        reason: Option<String>,
        from: Option<(u64, u64)>,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<RecordingFile, WebError>> + Send {
        let _ = (session, id, reason, from, peer);
        std::future::ready(Err(super::recording_unknown()))
    }

    /// The minimal inventory (`GET /api/v1/admin/inventory`, role
    /// `admin`). A store without inventory has an empty one.
    fn inventory(&self) -> impl Future<Output = Result<InventoryView, WebError>> + Send {
        std::future::ready(Ok(InventoryView {
            gateway_groups: vec![],
            resources: vec![],
            account_groups: vec![],
            truncated: false,
        }))
    }

    /// Applies `change` to the inventory for the administrator of
    /// `session`, recorded in the audit chain; the identifier of what was
    /// created, if anything. A store without inventory refuses (`503`).
    fn change_inventory(
        &self,
        session: &SessionRecord,
        change: InventoryChange,
    ) -> impl Future<Output = Result<Option<Created>, WebError>> + Send {
        let _ = (session, change);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads or changes the people as the administrator of `session`
    /// (ADR-0052). A store without inventory refuses (`503`).
    fn people(
        &self,
        session: &SessionRecord,
        request: PeopleRequest,
    ) -> impl Future<Output = Result<PeopleAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads or changes the rights as the holder of the role `policy` of
    /// `session` (ADR-0052). A store without inventory refuses (`503`).
    fn rights(
        &self,
        session: &SessionRecord,
        request: RightsRequest,
    ) -> impl Future<Output = Result<RightsAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads the journal as the holder of the role `audit` of `session`
    /// (ADR-0055), and records that they did. A store without an audit chain
    /// refuses (`503`).
    fn journal(
        &self,
        session: &SessionRecord,
        request: JournalRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<JournalAnswer, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads, changes or tests the destinations as the holder of the role
    /// `admin` of `session` (ADR-0054). A store without inventory refuses
    /// (`503`).
    fn destinations(
        &self,
        session: &SessionRecord,
        request: DestinationsRequest,
    ) -> impl Future<Output = Result<DestinationsAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads or changes the gateways as the holder of the role `admin` of
    /// `session` (ADR-0053). A store without inventory refuses (`503`).
    fn gateways(
        &self,
        session: &SessionRecord,
        request: GatewaysRequest,
    ) -> impl Future<Output = Result<GatewaysAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads the machines of the directories as the holder of
    /// `machines.change` of `session` (ADR-0067). A store without them
    /// refuses (`503`).
    fn discovery(
        &self,
        session: &SessionRecord,
        asked: DiscoveryAsked,
    ) -> impl Future<Output = Result<DiscoveryAnswer, WebError>> + Send {
        let _ = (session, asked);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads, changes or tries the alerts outside the portal as the holder
    /// of `alerts.manage` of `session` (ADR-0066). A store without them
    /// refuses (`503`).
    fn alerts(
        &self,
        session: &SessionRecord,
        request: AlertsRequest,
    ) -> impl Future<Output = Result<AlertsAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads or sets what the requests require as the holder of
    /// `requirements.manage` of `session` (ADR-0068). A store without them
    /// refuses (`503`).
    fn requirements(
        &self,
        session: &SessionRecord,
        request: RequirementsRequest,
    ) -> impl Future<Output = Result<RequirementsAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The invitation of `token` (`POST /api/v1/invitation`).
    fn invitation(
        &self,
        token: InvitationToken,
    ) -> impl Future<Output = Result<InvitationView, WebError>> + Send {
        let _ = token;
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Gives the account of an invitation the factors chosen, then opens a
    /// browser session as [`Self::open`] does.
    fn accept_invitation(
        &self,
        acceptance: InvitationAcceptance,
        cookie_sha256: [u8; 32],
        source: IpAddr,
        session_secs: u64,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SessionRecord, WebError>> + Send {
        let _ = (acceptance, cookie_sha256, source, session_secs, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The access requests of the user of `session`, most recent first
    /// (`GET /api/v1/access-requests`, ADR-0031). A store without
    /// approvals has none.
    fn access_requests(
        &self,
        session: &SessionRecord,
    ) -> impl Future<Output = Result<AccessRequestList, WebError>> + Send {
        let _ = session;
        std::future::ready(Ok(AccessRequestList {
            requests: vec![],
            ticket_formats: vec![],
        }))
    }

    /// Records the access request of the user of `session`
    /// (`POST /api/v1/access-requests`). A store without approvals refuses
    /// (`503`).
    fn create_access_request(
        &self,
        session: &SessionRecord,
        request: NewAccessRequest,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Withdraws the pending request `id` of the user of `session`.
    fn cancel_access_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The emergency accesses of the user of `session`, or those of the
    /// `others` for the role `policy` (ADR-0039, section 11). A store
    /// without emergency access has none.
    fn emergencies(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> impl Future<Output = Result<EmergencyList, WebError>> + Send {
        let _ = (session, others);
        std::future::ready(Ok(EmergencyList { accesses: vec![] }))
    }

    /// Opens an emergency access for the user of `session`, whose
    /// authentication is fresh. A store without emergency access refuses.
    fn open_emergency(
        &self,
        session: &SessionRecord,
        request: NewEmergency,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Ends the emergency access `id` before its time.
    fn end_emergency(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reviews the emergency access `id` of someone else as the user of
    /// `session` (role `policy`).
    fn review_emergency(
        &self,
        session: &SessionRecord,
        id: Uuid,
        review: EmergencyReview,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, review);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Reads the accounts of the vault, or orders to change their passwords,
    /// as the holder of the role `admin` of `session` (ADR-0059).
    fn vault(
        &self,
        session: &SessionRecord,
        request: VaultRequest,
    ) -> impl Future<Output = Result<VaultAnswer, WebError>> + Send {
        let _ = (session, request);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// How things stand, and who had access to what, for the reader of the
    /// journal of `session` (ADR-0060).
    fn security(
        &self,
        session: &SessionRecord,
        request: SecurityRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SecurityAnswer, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The accounts whose password the user of `session` may ask to see.
    fn requestable(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<RequestableList, WebError>> + Send {
        let _ = (session, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The requests of the user of `session` to see a password (ADR-0038,
    /// section 13), or those of the `others` to decide.
    fn checkouts(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> impl Future<Output = Result<CheckoutList, WebError>> + Send {
        let _ = (session, others);
        std::future::ready(Ok(CheckoutList {
            enabled: false,
            checkouts: vec![],
        }))
    }

    /// Asks to see a password, for the user of `session`, whose
    /// authentication is fresh.
    fn create_checkout(
        &self,
        session: &SessionRecord,
        request: NewCheckout,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Gives up the request `id` of the user of `session`.
    fn cancel_checkout(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Shows the password of the request `id` to the user of `session`,
    /// encrypted to the key of their page.
    fn show_checkout(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ShowCheckout,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<ShownPassword, WebError>> + Send {
        let _ = (session, id, request, peer);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Approves or refuses the request `id` of someone else, as the user of
    /// `session` (role `policy`).
    fn decide_checkout(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, approve, decision);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The pending requests that the user of `session` (role `policy`)
    /// may decide (`GET /api/v1/approvals`).
    fn approvals(
        &self,
        session: &SessionRecord,
    ) -> impl Future<Output = Result<AccessRequestList, WebError>> + Send {
        let _ = session;
        std::future::ready(Ok(AccessRequestList {
            requests: vec![],
            ticket_formats: vec![],
        }))
    }

    /// Approves (`approve`) or denies the request `id` as the user of
    /// `session`, for `decision`.
    fn decide_access_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, approve, decision);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The access windows (`GET /api/v1/admin/schedules`, role `policy`).
    fn schedules(&self) -> impl Future<Output = Result<ScheduleList, WebError>> + Send {
        std::future::ready(Ok(ScheduleList { schedules: vec![] }))
    }

    /// Creates the window `schedule` for the user of `session`
    /// (`POST /api/v1/admin/schedules`). A store without inventory refuses
    /// (`503`).
    fn add_schedule(
        &self,
        session: &SessionRecord,
        schedule: ScheduleItem,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, schedule);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The networks of origin (`GET /api/v1/admin/networks`, ADR-0064).
    fn networks(&self) -> impl Future<Output = Result<NetworkList, WebError>> + Send {
        std::future::ready(Ok(NetworkList { networks: vec![] }))
    }

    /// Creates `network` for the user of `session`
    /// (`POST /api/v1/admin/networks`). A store without inventory refuses
    /// (`503`).
    fn add_network(
        &self,
        session: &SessionRecord,
        network: NetworkItem,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, network);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The campaigns of review that the user of `session` decides on, or all
    /// of them for an administrator (`all`; ADR-0040, section 10).
    fn reviews(
        &self,
        session: &SessionRecord,
        all: bool,
    ) -> impl Future<Output = Result<ReviewList, WebError>> + Send {
        let _ = (session, all);
        std::future::ready(Ok(ReviewList { reviews: vec![] }))
    }

    /// One page of the rights of the campaign `id` the user of `session`
    /// may still decide on, after the right `after`.
    fn review_rights(
        &self,
        session: &SessionRecord,
        id: Uuid,
        after: Option<(Uuid, Uuid)>,
    ) -> impl Future<Output = Result<ReviewedRights, WebError>> + Send {
        let _ = (session, id, after);
        std::future::ready(Err(WebError::from(super::WebCode::NotFound)))
    }

    /// Confirms or withdraws rights of the campaign `id` as the user of
    /// `session`: all of `decision`, or none.
    fn decide_review(
        &self,
        session: &SessionRecord,
        id: Uuid,
        confirm: bool,
        decision: ReviewDecision,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, confirm, decision);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Opens a campaign as the administrator of `session`.
    fn open_review(
        &self,
        session: &SessionRecord,
        review: NewReview,
    ) -> impl Future<Output = Result<Created, WebError>> + Send {
        let _ = (session, review);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Puts the deadline of the campaign `id` off by `days`, or stops it
    /// (`None`), as the administrator of `session`.
    fn change_review(
        &self,
        session: &SessionRecord,
        id: Uuid,
        days: Option<u32>,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, id, days);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// The rights suspended, and those unused for long.
    fn suspended_rights(&self) -> impl Future<Output = Result<SuspendedRights, WebError>> + Send {
        std::future::ready(Ok(SuspendedRights {
            suspended: vec![],
            suspended_total: 0,
            dormant: vec![],
            dormant_total: 0,
        }))
    }

    /// Gives a suspended right back as the administrator of `session`.
    fn restore_right(
        &self,
        session: &SessionRecord,
        right: RightRef,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (session, right);
        std::future::ready(Err(WebError::from(ApiError::unavailable())))
    }

    /// Opens the gateway session of `grant`, presented by `session` from
    /// `peer` on the WebSocket `/api/v1/gateway`: the grant is checked and
    /// marked presented, then the agent opens the session on a browser
    /// stream of the tunnel. A store without access decision refuses
    /// (`GTW-E003`).
    /// `web_app`: the grant of a web application, presented by the core
    /// itself (ADR-0030); a grant of another protocol is refused there, and
    /// a web grant is refused on the WebSocket. `ticket`: the digest of the
    /// ticket of the page, with which it can resume the session.
    fn open_gateway(
        &self,
        session: &SessionRecord,
        grant: &str,
        peer: SocketAddr,
        web_app: bool,
        ticket: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<GatewayStream, WebError>> + Send {
        let _ = (session, grant, peer, web_app, ticket);
        std::future::ready(Err(WebError::refused(
            hyper::StatusCode::SERVICE_UNAVAILABLE,
            crate::access::NO_AGENT,
            crate::access::label(crate::access::NO_AGENT),
        )))
    }

    /// Resumes the session `ticket` is tied to, for `session` from `peer`
    /// (ADR-0041, section 9): the ticket is used up and `next` takes its
    /// place, the access is decided again, then the agent takes the new
    /// stream.
    fn resume_gateway(
        &self,
        session: &SessionRecord,
        ticket: [u8; 32],
        next: [u8; 32],
        peer: SocketAddr,
    ) -> impl Future<Output = Result<GatewayStream, super::resume::Refused>> + Send {
        let _ = (session, ticket, next, peer);
        std::future::ready(Err(super::resume::Refused::later(
            super::resume::NOT_NOW,
            "passerelle indisponible",
        )))
    }

    /// Keeps what another core needs to go on relaying `app`.
    fn keep_app(&self, app: &super::apps::AppSession) -> impl Future<Output = ()> + Send {
        let _ = app;
        std::future::ready(())
    }

    /// Keeps the digest of the cookie of host `index` of `app`.
    fn keep_app_cookie(
        &self,
        app: &super::apps::AppSession,
        index: usize,
        cookie: [u8; 32],
    ) -> impl Future<Output = ()> + Send {
        let _ = (app, index, cookie);
        std::future::ready(())
    }

    /// Forgets the application of `session`, over for good.
    fn forget_app(&self, session: Uuid) -> impl Future<Output = ()> + Send {
        let _ = session;
        std::future::ready(())
    }

    /// The application of `label` whose host `index` has `cookie`.
    fn find_app(
        &self,
        label: &str,
        index: usize,
        cookie: [u8; 32],
    ) -> impl Future<Output = Result<super::resume::FoundApp, super::resume::Refused>> + Send {
        let _ = (label, index, cookie);
        std::future::ready(Err(super::resume::Refused::later(
            super::resume::NOT_NOW,
            "passerelle indisponible",
        )))
    }

    /// Resumes the application of `app_session` for `session`, as
    /// [`WebBackend::resume_gateway`].
    fn resume_app(
        &self,
        session: &SessionRecord,
        app_session: Uuid,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<GatewayStream, super::resume::Refused>> + Send {
        let _ = (session, app_session, peer);
        std::future::ready(Err(super::resume::Refused::later(
            super::resume::NOT_NOW,
            "passerelle indisponible",
        )))
    }

    /// Records the end of the gateway session `opened` (session, jti) of
    /// `session`.
    fn gateway_closed(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
        opened: (Uuid, Uuid),
        ended: &Relayed,
    ) -> impl Future<Output = ()> + Send {
        let _ = (session, peer, opened, ended);
        std::future::ready(())
    }

    /// A public host of the web application session `app` was launched by
    /// its user from `peer` (`web_app.launched`, recorded at best).
    fn web_app_launched(&self, app: &super::apps::AppSession, host: &str, peer: SocketAddr) {
        let _ = (app, host, peer);
    }

    /// The pending device authorization of `user_code` (as typed), for
    /// `session` to confirm (`ostena login --device`). Unknown, expired or
    /// decided: `404` `WEB-E005`.
    fn device_lookup(
        &self,
        session: &SessionRecord,
        user_code: &str,
    ) -> impl Future<Output = Result<DeviceInfo, WebError>> + Send {
        let _ = (session, user_code);
        std::future::ready(Err(super::device_unknown()))
    }

    /// Approves or denies, as the user of `session` seen from `peer`, the
    /// pending device authorization of `request`.
    fn device_decide(
        &self,
        session: &SessionRecord,
        request: &DeviceDecisionRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<DeviceInfo, WebError>> + Send {
        let _ = (session, request, peer);
        std::future::ready(Err(super::device_unknown()))
    }

    /// The identity providers offered on the login page, in the order of
    /// the configuration.
    fn sso_providers(&self) -> ProviderList {
        ProviderList { providers: vec![] }
    }

    /// Starts a login at the provider `source` for the browser whose flow
    /// cookie holds `browser`: the URL of the provider to send it to. A
    /// store without providers refuses (`SSO-E001`).
    fn sso_start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
    ) -> impl Future<Output = Result<String, WebError>> + Send {
        let _ = (source, browser, origin);
        std::future::ready(Err(sso::unknown_source()))
    }

    /// Starts a new authentication of the user of `session` at its own
    /// provider (`WEB-E007` for a federated session): the URL of the
    /// provider, and whether it is a SAML one (its flow cookie). The
    /// callback then confirms that session instead of opening one. A store
    /// without providers refuses (`SSO-E001`).
    fn sso_reauthenticate(
        &self,
        session: &SessionRecord,
        browser: &SecretBytes,
        origin: &str,
    ) -> impl Future<Output = Result<(String, bool), WebError>> + Send {
        let _ = (session, browser, origin);
        std::future::ready(Err(sso::unknown_source()))
    }

    /// Ends a login at a provider: the flow is consumed, the assertion
    /// checked and applied, and a browser session opened, the second
    /// factor still due unless the provider attests a strong
    /// authentication.
    fn sso_callback(
        &self,
        callback: Callback<'_>,
    ) -> impl Future<Output = Result<SessionRecord, WebError>> + Send {
        let _ = callback;
        std::future::ready(Err(sso::unknown_source()))
    }

    /// Starts a login at the SAML provider `source` for the browser whose
    /// SAML flow cookie holds `browser`: the URL of the provider (the
    /// request by HTTP-Redirect). A store without providers refuses
    /// (`SSO-E001`).
    fn saml_start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
    ) -> impl Future<Output = Result<String, WebError>> + Send {
        let _ = (source, browser, origin);
        std::future::ready(Err(sso::unknown_source()))
    }

    /// A response posted to the assertion consumer service: its provider
    /// found by its `Issuer`, the flow of the browser consumed (or the
    /// response admitted as unsolicited), the assertion checked and
    /// applied, and a browser session opened as by [`Self::sso_callback`].
    fn saml_acs(
        &self,
        post: SamlPost<'_>,
    ) -> impl Future<Output = Result<SessionRecord, WebError>> + Send {
        let _ = post;
        std::future::ready(Err(sso::unknown_source()))
    }

    /// A logout request posted by a SAML provider: the sessions it names
    /// are revoked; where to send the browser (the answer of the core to
    /// the provider, or the portal).
    fn saml_logout(
        &self,
        post: SamlPost<'_>,
    ) -> impl Future<Output = Result<String, WebError>> + Send {
        let _ = post;
        std::future::ready(Err(sso::unknown_source()))
    }

    /// A back-channel logout of the provider `source`: the sessions of the
    /// subject or provider session of `token` are revoked.
    fn sso_backchannel_logout(
        &self,
        source: &str,
        token: &str,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(), WebError>> + Send {
        let _ = (source, token, peer);
        std::future::ready(Err(sso::unknown_source()))
    }

    /// Checks the second factor of the user of `session`, opened by a
    /// provider, and gives it the cookie `cookie_sha256`: the wait is
    /// lifted, or the authentication is fresh again. Every refusal is
    /// `AUTH-E001`.
    fn second_factor(
        &self,
        session: &SessionRecord,
        request: SecondFactorRequest,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SessionRecord, ApiError>> + Send {
        let _ = (session, request, cookie_sha256, peer);
        std::future::ready(Err(ApiError::invalid_credentials()))
    }

    /// The options of a WebAuthn assertion, the challenge bound to the
    /// browser whose ceremony cookie has the SHA-256 `browser_sha256`.
    fn webauthn_challenge(
        &self,
        browser_sha256: [u8; 32],
    ) -> impl Future<Output = Result<WebAuthnChallenge, WebError>> + Send {
        let _ = browser_sha256;
        std::future::ready(Err(webauthn_off()))
    }

    /// The options of a WebAuthn registration for the user of `session`.
    fn webauthn_creation(
        &self,
        session: &SessionRecord,
        browser_sha256: [u8; 32],
    ) -> impl Future<Output = Result<WebAuthnCreation, WebError>> + Send {
        let _ = (session, browser_sha256);
        std::future::ready(Err(webauthn_off()))
    }

    /// Registers a WebAuthn authenticator for the user of `session`, and
    /// gives the session the cookie `cookie_sha256`.
    fn webauthn_register(
        &self,
        session: &SessionRecord,
        registration: WebAuthnRegistration,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> impl Future<Output = Result<WebAuthnCredentialItem, WebError>> + Send {
        let _ = (session, registration, cookie_sha256, peer);
        std::future::ready(Err(webauthn_off()))
    }

    /// The active WebAuthn authenticators of the user of `session`.
    fn webauthn_credentials(
        &self,
        session: &SessionRecord,
    ) -> impl Future<Output = Result<WebAuthnCredentialList, WebError>> + Send {
        let _ = session;
        std::future::ready(Ok(WebAuthnCredentialList {
            credentials: Vec::new(),
        }))
    }

    /// Disables the authenticator `id` of the user of `session`; `false`
    /// if the user has none of that ID.
    fn webauthn_disable(
        &self,
        session: &SessionRecord,
        id: Uuid,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<bool, WebError>> + Send {
        let _ = (session, id, peer);
        std::future::ready(Ok(false))
    }

    /// Where to send the browser at the logout of `session`: the logout
    /// endpoint of its provider, if it has one. Recorded at best
    /// (`identity.logout_propagated`).
    fn logout_url(&self, session: &SessionRecord, origin: &str) -> Option<String> {
        let _ = (session, origin);
        None
    }

    /// Revokes the browser sessions idle since before `now - idle_secs`
    /// (`web_session.expired`), so that their gateway sessions are cut
    /// without waiting for a request; returns how many.
    fn sweep(
        &self,
        now: u64,
        idle_secs: u64,
    ) -> impl Future<Output = Result<usize, ApiError>> + Send {
        let _ = (now, idle_secs);
        std::future::ready(Ok(0))
    }
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    fn record() -> SessionRecord {
        SessionRecord {
            login_session: Uuid::from_bytes([1; 16]),
            user: Uuid::from_bytes([2; 16]),
            username: "alice".into(),
            display_name: "Alice".into(),
            administration: vec![],
            source: "192.0.2.1".parse().unwrap(),
            expires_at: 10_000,
            authenticated_at: 1_000,
            last_activity_at: 1_000,
            revoked: false,
            user_active: true,
            second_factor_pending: false,
            identity_source: None,
            idp_subject: None,
            idp_session: None,
        }
    }

    #[test]
    fn decisions() {
        let r = record();
        let here: IpAddr = "192.0.2.1".parse().unwrap();
        let there: IpAddr = "192.0.2.9".parse().unwrap();
        assert_eq!(decide(&r, 1_899, 900, true, here), Verdict::Valid);
        assert_eq!(decide(&r, 1_900, 900, true, here), Verdict::Idle);
        assert_eq!(decide(&r, 1_100, 900, true, there), Verdict::SourceChanged);
        assert_eq!(decide(&r, 1_100, 900, false, there), Verdict::Valid);
        assert_eq!(decide(&r, 10_000, 900, true, here), Verdict::Expired);
        let revoked = SessionRecord {
            revoked: true,
            ..r.clone()
        };
        assert_eq!(decide(&revoked, 1_100, 900, true, here), Verdict::Revoked);
        let disabled = SessionRecord {
            user_active: false,
            ..r.clone()
        };
        assert_eq!(decide(&disabled, 1_100, 900, true, here), Verdict::Revoked);
        // The idle deadline never passes the absolute end.
        let late = SessionRecord {
            last_activity_at: 9_500,
            ..r
        };
        assert_eq!(late.idle_expires_at(900), 10_000);
        assert_eq!(late.info(900).idle_expires_at, 10_000);
    }

    #[test]
    fn cookies() {
        let (value, digest) = new_cookie().unwrap();
        assert_eq!(value.len(), COOKIE_LEN);
        let (other, _) = new_cookie().unwrap();
        assert_ne!(*value, *other);
        let set = set_cookie(&value);
        assert!(set.starts_with("__Host-ostena_session="));
        for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
            assert!(set.contains(attribute), "{attribute}");
        }
        assert!(!set.contains("Domain") && !set.contains("Expires") && !set.contains("Max-Age"));
        assert!(clear_cookie().contains("Max-Age=0"));

        let headers = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(COOKIE, HeaderValue::from_str(v).unwrap());
            }
            h
        };
        let good = format!("theme=dark; {COOKIE_NAME}={}", *value);
        assert_eq!(presented(&headers(&[&good])), Some(digest));
        assert_eq!(
            presented(&headers(&["a=b", &format!("{COOKIE_NAME}={}", *value)])),
            Some(digest)
        );
        assert_eq!(presented(&headers(&[])), None);
        assert_eq!(presented(&headers(&["ostena_session=x"])), None);
        let twice = format!("{good}; {COOKIE_NAME}={}", *other);
        assert_eq!(presented(&headers(&[&twice])), None);
        for bad in [
            format!("{COOKIE_NAME}="),
            format!("{COOKIE_NAME}={}", &value[1..]),
            format!("{COOKIE_NAME}={}=", &value[1..]),
            format!("{COOKIE_NAME}={}+", &value[1..]),
        ] {
            assert_eq!(presented(&headers(&[&bad])), None, "{bad}");
        }
    }
}
