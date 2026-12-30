//! The decision of a native SSH access and the consumption of its grant
//! (ADR-0014).
//!
//! 1. `ssh_grant_request`: the agent relays what the user certificate
//!    says. In one transaction, the user, the login session, the resource,
//!    the account and a right are read and locked (`FOR SHARE`: a
//!    revocation waits for the grant to be recorded, then finds it); a grant
//!    is signed and recorded by jti with its granting audit record.
//! 2. `session_request`: the grant is verified again, its jti consumed once
//!    for the whole group (`FOR UPDATE`), everything it depends on read
//!    again; the session is recorded with its granting audit record.
//! 3. `session_closed`: the end is recorded.
//!
//! A refusal carries a precise code for the agent and its full reason for
//! the audit chain; nothing goes back to the SSH client.
//!
//! Lock order, everywhere (ADR-0014): `access_grant`, `app_user`,
//! `login_session`, `resource`, `target_account`, `access_right`. A
//! transaction that locks two of them takes them in this order, or two
//! transactions could wait for each other.
//!
//! [`federated`]: an application that trusts Ostena, whose grant the core
//! consumes itself (ADR-0047).

pub mod federated;

use std::num::NonZeroU16;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, WebAuth, WebMode};
use ostena_common::api::web::{AccessChannel, Desktop};
use ostena_grant::{
    Binding, Claims, GatewayGroupId, Grant, Protocol, ResourceId, Rights, SignedGrant, SubjectId,
    Verifier,
};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{
    CoreMessage, RdpFarmMemberParams, RdpFarmParams, RdpRemoteAppParams, RdpTargetParams,
    SessionProtocol, VncTargetParams, WebTargetParams,
};
use sqlx::PgPool;

use crate::audit::{self, Appended, Tx};
use crate::error::CoreError;
use crate::functions::{Function, Functions};
use crate::grant_keys::GrantAuthority;
use crate::inventory::{Custody, with_file_limit};
use crate::policy::{self, Policies};
use crate::rdp_file::RdpFiles;
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::target_hold;
use ostena_policy::{
    AccountId, Code, Decision, Origin, Protocol as PolicyProtocol, Request, UserId, file_reach,
};

/// Why an access is refused: a stable code for the agent, the reason for
/// the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Stable code, e.g. `ACC-E006`.
    pub code: &'static str,
    /// Full reason (audit only).
    pub reason: String,
    /// Version of the access policy that decided, when it did (ADR-0022).
    pub pdp_version: Option<u64>,
}

impl Refusal {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            pdp_version: None,
        }
    }

    fn version(mut self, version: Option<u64>) -> Self {
        self.pdp_version = version;
        self
    }

    /// The message sent to the agent: the code and its generic label, not
    /// the reason.
    pub fn to_message(&self, request_id: u64) -> CoreMessage {
        CoreMessage::SessionRefused {
            request_id,
            code: self.code.to_owned(),
            message: label(self.code).to_owned(),
        }
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(e: sqlx::Error) -> Self {
        Self::new("CORE-E001", e.to_string())
    }
}

impl From<CoreError> for Refusal {
    fn from(e: CoreError) -> Self {
        Self::new(e.code(), e.to_string())
    }
}

/// The generic label of a refusal code.
pub fn label(code: &str) -> &'static str {
    match code {
        LOGIN_UNKNOWN => "session de connexion inconnue",
        LOGIN_EXPIRED => "session de connexion expirée",
        LOGIN_REVOKED => "session de connexion révoquée",
        LOGIN_MISMATCH => "certificat différent de la session de connexion",
        USER_INACTIVE => "utilisateur inconnu ou désactivé",
        NO_RIGHT => "aucun droit valide",
        SSH_DISABLED => "accès SSH non configuré sur le core",
        RDP_FILES_DISABLED => "fichiers .rdp non configurés sur le core",
        GRANT_UNKNOWN => "grant inconnu du core",
        RESOURCE_UNKNOWN => "ressource inconnue de l'inventaire",
        OTHER_GROUP => "ressource d'un autre groupe de passerelles",
        ACCOUNT_UNKNOWN => "compte inconnu sur la ressource",
        HOST_KEY_MISSING => "clé d'hôte de la cible non épinglée",
        NO_HOST_NAME => "aucun nom d'hôte SSH pour le groupe",
        RDP_NOT_CONFIGURED => "ressource non servie par RDP",
        VNC_NOT_CONFIGURED => "ressource non servie par VNC",
        RATE_LIMITED => "trop de demandes de cet agent",
        FUNCTIONS_REDUCED => "fonctions du droit réduites depuis le grant",
        NO_AGENT => "aucun agent du groupe joignable",
        GATEWAY_GRANT => "grant refusé",
        AGENT_REFUSED => "session refusée par l'agent",
        POLICY_DENIED => "accès interdit par une règle",
        POLICY_UNAVAILABLE => "politique d'accès indisponible",
        OUTSIDE_WINDOW => "hors de la fenêtre horaire autorisée",
        OUTSIDE_NETWORK => "hors du réseau autorisé pour cet accès",
        WEB_NOT_CONFIGURED => "ressource non servie comme application web",
        LAPS_NOT_USABLE => "mot de passe dans LAPS : non utilisable pour cet accès",
        WEB_ISOLATED => "application web en mode isolé : l'agent ne peut pas l'ouvrir",
        SUPERVISED_ONLY => "accès sous la surveillance d'un superviseur : par le portail seulement",
        SUPERVISION_NEEDED => "surveillance par un superviseur exigée depuis le grant",
        TARGET_HELD => "compte encore tenu par la session d'une autre personne",
        ENTRA_PORTAL_ONLY => "machine jointe à Entra ID : par le portail seulement",
        NO_APPS_DOMAIN => "domaine des applications web non configuré (core.web.apps_domain)",
        _ => "accès refusé",
    }
}

/// `ACC-E011`: `.rdp` files not configured on the core
/// (`[core.rdp_files]`, ADR-0028).
pub const RDP_FILES_DISABLED: &str = "ACC-E011";
/// `ACC-E001`: login session unknown.
pub const LOGIN_UNKNOWN: &str = "ACC-E001";
/// `ACC-E002`: login session expired.
pub const LOGIN_EXPIRED: &str = "ACC-E002";
/// `ACC-E003`: login session revoked.
pub const LOGIN_REVOKED: &str = "ACC-E003";
/// `ACC-E004`: subject or certificate other than the login session's.
pub const LOGIN_MISMATCH: &str = "ACC-E004";
/// `ACC-E005`: user unknown or disabled.
pub const USER_INACTIVE: &str = "ACC-E005";
/// `ACC-E006`: no valid right.
pub const NO_RIGHT: &str = "ACC-E006";
/// `ACC-E007`: SSH not configured on the core (`[core.ssh]`).
pub const SSH_DISABLED: &str = "ACC-E007";
/// `ACC-E008`: grant unknown to the core.
pub const GRANT_UNKNOWN: &str = "ACC-E008";
/// `ACC-E009`: too many requests from the agent ([`crate::rate`]).
pub const RATE_LIMITED: &str = "ACC-E009";
/// `ACC-E010`: no valid right keeps every function the grant carries (a
/// right revoked or replaced by one with fewer functions since the grant).
pub const FUNCTIONS_REDUCED: &str = "ACC-E010";
/// `ACC-E012`: the account is only used under the eyes of a supervisor, in
/// a session of the portal (ADR-0045, section 7).
pub const SUPERVISED_ONLY: &str = "ACC-E012";
/// `ACC-E013`: a supervisor is required since the grant was issued.
pub const SUPERVISION_NEEDED: &str = "ACC-E013";
/// `ACC-E014`: the target may still hold the Windows session that someone
/// else had with this account ([`crate::target_hold`]).
pub const TARGET_HELD: &str = "ACC-E014";
/// `ACC-E015`: a machine joined to Entra ID, where only the portal has the
/// user sign in (ADR-0049, section 3).
pub const ENTRA_PORTAL_ONLY: &str = "ACC-E015";
/// `GTW-E003`: no agent of the group connected to the core (ADR-0020).
pub const NO_AGENT: &str = "GTW-E003";
/// `GTW-E001`: grant presented on the gateway absent, unknown, expired,
/// already presented or issued for another session (ADR-0020).
pub const GATEWAY_GRANT: &str = "GTW-E001";
/// `GTW-E011`: the agent refused to open the session, for a cause that only
/// the audit chain and the journal of the agent tell.
pub const AGENT_REFUSED: &str = "GTW-E011";
/// `POL-E002`: a refusing rule of the access policy applies (ADR-0022).
pub const POLICY_DENIED: &str = "POL-E002";
/// `POL-E007`: an allowing rule would apply, outside its window
/// (ADR-0031).
pub const OUTSIDE_WINDOW: &str = "POL-E007";
/// `POL-E008`: an allowing rule would apply, from another network
/// (ADR-0064).
pub const OUTSIDE_NETWORK: &str = "POL-E008";
/// `POL-E003`: no access policy in place, or it could not be reloaded
/// (ADR-0022).
pub const POLICY_UNAVAILABLE: &str = "POL-E003";
/// `INV-E001`: resource unknown (or disabled).
pub const RESOURCE_UNKNOWN: &str = "INV-E001";
/// `INV-E002`: resource of another gateway group.
pub const OTHER_GROUP: &str = "INV-E002";
/// `INV-E003`: account unknown on the resource (or disabled).
pub const ACCOUNT_UNKNOWN: &str = "INV-E003";
/// `INV-E004`: host key of the target not pinned.
pub const HOST_KEY_MISSING: &str = "INV-E004";
/// `INV-E005`: no SSH host name for the group (no host certificate).
pub const NO_HOST_NAME: &str = "INV-E005";
/// `INV-E006`: the resource has no RDP settings (ADR-0019).
pub const RDP_NOT_CONFIGURED: &str = "INV-E006";
/// `INV-E009`: the resource has no VNC settings (ADR-0029).
pub const VNC_NOT_CONFIGURED: &str = "INV-E009";
/// `INV-E007`: the resource is not a web application (ADR-0030).
pub const WEB_NOT_CONFIGURED: &str = "INV-E007";
/// `INV-E008`: the web application asks for the isolated browser (mode 3,
/// ADR-0013), of an agent too old to have one, or with an account that has
/// a secret, which never enters it.
pub const WEB_ISOLATED: &str = "INV-E008";
/// `INV-E011`: the password is in Windows LAPS, which serves neither this
/// protocol nor these settings (ADR-0049).
pub const LAPS_NOT_USABLE: &str = "INV-E011";
/// `GTW-E007`: no domain of the web applications (`core.web.apps_domain`).
pub const NO_APPS_DOMAIN: &str = "GTW-E007";

/// The public side of the web applications: `core.web.apps_domain` and the
/// port of the portal origin (ADR-0030, section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsSite {
    /// The domain of the web applications.
    pub domain: String,
    /// The port of the public origins.
    pub port: u16,
}

impl AppsSite {
    /// The public side of `web`: `None` without `apps_domain`. The port is
    /// the one of the portal origin, 443 by default.
    pub fn of(web: &ostena_common::config::CoreWebConfig) -> Option<Self> {
        let domain = web.apps_domain.as_ref()?.to_ascii_lowercase();
        let authority = web.origin.strip_prefix("https://").unwrap_or(&web.origin);
        let port = authority
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(443);
        Some(Self { domain, port })
    }
}

/// The label of the public origin of a web session: 26 characters of the
/// base32 alphabet, lower case, 130 random bits (ADR-0030, section 3).
///
/// # Errors
///
/// [`Refusal`] `CORE-E006` if the random generator fails.
pub fn new_site_label() -> Result<String, Refusal> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = [0u8; 26];
    ostena_crypto::rand::fill(&mut bytes).map_err(|e| Refusal::new("CORE-E006", e.to_string()))?;
    Ok(bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect())
}

/// What an agent asks for a native SSH user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshRequest {
    /// The user, principal of the certificate.
    pub subject: Uuid,
    /// The login session, key identifier of the certificate.
    pub login_session: Uuid,
    /// SHA-256 of the certificate.
    pub certificate_sha256: [u8; 32],
    /// Account on the target.
    pub account: String,
    /// Resource name.
    pub resource: String,
    /// Address of the SSH client.
    pub client_address: String,
}

/// What a right or an access rule allows, after every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// The rule the access policy retained: a right or an access rule.
    pub rule: Uuid,
    /// The same, when it is a right of ADR-0014.
    pub right: Option<Uuid>,
    /// The refusal of functions that narrowed the access, if any.
    pub restricted_by: Option<Uuid>,
    /// The resource.
    pub resource: Uuid,
    /// Its gateway group.
    pub group: Uuid,
    /// The account.
    pub account: Uuid,
    /// Target host.
    pub host: String,
    /// Target port, for the protocol asked.
    pub port: u16,
    /// What the agent needs of the target, for the protocol asked.
    pub target: Target,
    /// Longest session the right allows now: its maximum, and no later
    /// than its end.
    pub max_session_secs: u32,
    /// Functions of the right beyond the terminal and the commands.
    pub functions: Functions,
    /// Largest file transferred, MiB (`None`: no limit, or no transfer).
    pub max_file_mib: Option<NonZeroU16>,
    /// Version of the access policy that decided (ADR-0022).
    pub pdp_version: u64,
    /// When the rule has a window (ADR-0031): the end of the window open
    /// now, which bounds `max_session_secs`.
    pub window_until: Option<u64>,
    /// Who keeps the secret that the agent plays.
    pub custody: Custody,
    /// The emergency access the rule comes from (ADR-0039).
    pub emergency: Option<Uuid>,
    /// Nothing typed reaches the target without a supervisor (ADR-0045,
    /// section 7); never for an emergency access.
    pub supervised: bool,
    /// Where on the portal a web application opened by an agent asks who is
    /// there, when it trusts Ostena (ADR-0047).
    pub assertion: Option<&'static str>,
}

impl Allowed {
    /// A machine where the user signs in to Entra ID.
    fn is_entra(&self) -> bool {
        matches!(
            self.target,
            Target::Rdp {
                mode: RdpMode::Entra,
                ..
            }
        )
    }

    /// Refuses an application that no agent opens: only its own request
    /// lets a person in.
    fn by_an_agent(self) -> Result<Self, Refusal> {
        if self.target != Target::Federated {
            return Ok(self);
        }
        Err(Refusal::new(
            WEB_NOT_CONFIGURED,
            "application fédérée : elle demande elle-même la connexion".to_owned(),
        )
        .version(Some(self.pdp_version)))
    }

    /// Refuses a door where nobody can be asked to wait for a supervisor.
    fn unsupervised(self, door: &str) -> Result<Self, Refusal> {
        if !self.supervised {
            return Ok(self);
        }
        Err(Refusal::new(
            SUPERVISED_ONLY,
            format!("surveillance d'un superviseur exigée : accès {door} refusé"),
        )
        .version(Some(self.pdp_version)))
    }

    /// `event` with the fields of the decision: the right (`right_id`, when
    /// the rule is one), the rule, the version and the refusal of functions
    /// that narrowed the access, the emergency access behind the rule.
    fn record(&self, event: Event) -> Event {
        let event = match self.right {
            Some(right) => event.uuid(field::RIGHT_ID, right.to_bytes()),
            None => event,
        }
        .uuid(field::RULE_ID, self.rule.to_bytes())
        .u64(field::PDP_VERSION, self.pdp_version);
        let event = match self.window_until {
            Some(until) => event.u64(field::WINDOW_UNTIL, until),
            None => event,
        };
        let event = match self.emergency {
            Some(id) => event.uuid(field::EMERGENCY_ACCESS, id.to_bytes()),
            None => event,
        };
        match self.restricted_by {
            Some(rule) => event.uuid(field::RESTRICTED_BY, rule.to_bytes()),
            None => event,
        }
    }
}

/// What the agent needs of a target, by protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// SSH: the pinned host key of the target.
    Ssh {
        /// Uncompressed SEC1 point.
        host_p256_public: [u8; 65],
    },
    /// A web application (ADR-0030).
    Web(crate::inventory::WebSettings),
    /// A web application that trusts Ostena to sign its users in, and that
    /// no agent opens (ADR-0047).
    Federated,
    /// VNC (ADR-0029).
    Vnc(crate::inventory::VncSettings),
    /// RDP (ADR-0019).
    Rdp {
        /// DNS name of the target.
        target_name: Option<String>,
        /// Pinned SHA-256 of its certificate.
        certificate_sha256: Option<[u8; 32]>,
        /// Authentication mode.
        mode: RdpMode,
        /// The farm behind it (ADR-0042).
        farm: Option<RdpFarmParams>,
        /// The application it opens instead of the desktop (ADR-0048).
        remote_app: Option<RdpRemoteAppParams>,
        /// The target ends its Windows sessions itself (ADR-0026, section 8).
        target_ends_sessions: bool,
    },
}

/// The protocol of the access policy (ADR-0022) for `protocol`.
const fn policy_protocol(protocol: AccessProtocol) -> PolicyProtocol {
    match protocol {
        AccessProtocol::Ssh => PolicyProtocol::Ssh,
        AccessProtocol::Rdp => PolicyProtocol::Rdp,
        AccessProtocol::Vnc => PolicyProtocol::Vnc,
        AccessProtocol::Web => PolicyProtocol::Web,
    }
}

/// The user, read with `FOR SHARE` before the login session (the lock
/// order of ADR-0014); checked by [`UserLock::active`].
struct UserLock {
    user: Uuid,
    active: bool,
}

impl UserLock {
    async fn take(tx: &mut Tx<'_>, user: Uuid) -> Result<Self, Refusal> {
        let active = sqlx::query_scalar!(
            "SELECT state = 'active' FROM app_user WHERE id = $1::text::uuid FOR SHARE",
            user.to_string(),
        )
        .fetch_optional(&mut **tx)
        .await?
        .flatten();
        Ok(Self {
            user,
            active: active == Some(true),
        })
    }

    /// The user must exist and be active.
    fn active(&self) -> Result<(), Refusal> {
        if self.active {
            Ok(())
        } else {
            Err(Refusal::new(
                USER_INACTIVE,
                format!("utilisateur {} inconnu ou désactivé", self.user),
            ))
        }
    }
}

/// The resource, the account and a valid right of `user` (already locked
/// and checked), read with `FOR SHARE` in `tx`. `group` is the group of the
/// asking agent (`None`: any, for the dry run). The right is the one the
/// access policy retains (ADR-0022): among several valid rights, one that
/// has every function of `wanted` comes first, then the one that lasts
/// longest.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one call site per caller; one query, then one column set per protocol"
)]
async fn allowed(
    tx: &mut Tx<'_>,
    policies: &Policies,
    pool: &PgPool,
    user: Uuid,
    resource: &str,
    account: &str,
    group: Option<Uuid>,
    protocol: AccessProtocol,
    wanted: (Functions, u32),
    origin: Origin,
    now: u64,
) -> Result<Allowed, Refusal> {
    let Some(r) = sqlx::query!(
        r#"SELECT id::text AS "id!", gateway_group::text AS "group!", host, port,
                  ssh_host_p256_public, rdp_port, rdp_target_name, rdp_certificate_sha256,
                  rdp_mode, rdp_load_balance_info, rdp_remote_app,
                  rdp_remote_app_arguments, rdp_target_ends_sessions, web_origins, web_spki_sha256, web_mode, web_tls12, web_paths,
                  web_auth, web_auth_params, vnc_port, vnc_security, vnc_target_name, vnc_certificate_sha256,
                  vnc_legacy, vnc_credentials,
                  (SELECT f.protocol FROM federation_client f
                   WHERE f.resource_id = resource.id AND f.removed_at IS NULL) AS federated
           FROM resource WHERE name = $1 AND disabled_at IS NULL FOR SHARE"#,
        resource,
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(Refusal::new(
            RESOURCE_UNKNOWN,
            format!(
                "ressource « {} » inconnue ou désactivée",
                truncate(resource)
            ),
        ));
    };
    let resource_group = uuid(&r.group)?;
    if let Some(group) = group
        && group != resource_group
    {
        return Err(Refusal::new(
            OTHER_GROUP,
            format!(
                "ressource « {resource} » du groupe {resource_group}, demandée par le groupe {group}"
            ),
        ));
    }
    // Under the lock of the resource, which a change of the farm takes too.
    let farm = if protocol == AccessProtocol::Rdp && r.rdp_port.is_some() {
        farm_of(tx, &r.id, r.rdp_load_balance_info).await?
    } else {
        None
    };
    let is_farm = farm.is_some();
    let web = crate::inventory::WebSettings::stored(
        r.web_origins,
        r.web_spki_sha256,
        r.web_mode.as_deref(),
        r.web_tls12,
        r.web_paths,
        (&r.web_auth, &r.web_auth_params),
    );
    let federated = r.federated.is_some() && web.is_none() && protocol == AccessProtocol::Web;
    let assertion = r
        .federated
        .filter(|_| web.is_some())
        .map(|by| crate::federation::carried::path(&by));
    let (port, target) = if federated {
        (r.port, Target::Federated)
    } else {
        target_of(
            protocol,
            resource,
            r.port,
            r.ssh_host_p256_public,
            TargetRdp {
                port: r.rdp_port,
                target_name: r.rdp_target_name.clone(),
                certificate_sha256: r.rdp_certificate_sha256,
                mode: r.rdp_mode,
                farm,
                remote_app: r.rdp_remote_app.map(|program| RdpRemoteAppParams {
                    program,
                    arguments: r.rdp_remote_app_arguments,
                }),
                // A farm belongs to a domain: the agent logs its sessions off.
                target_ends_sessions: r.rdp_target_ends_sessions && !is_farm,
            },
            web,
            crate::inventory::VncSettings::stored(
                r.vnc_port,
                r.vnc_security.as_deref(),
                r.vnc_target_name,
                r.vnc_certificate_sha256,
                &r.vnc_legacy,
                r.vnc_credentials.as_deref(),
            ),
        )?
    };
    let Some(found) = sqlx::query!(
        r#"SELECT id::text AS "id!", secret_source FROM target_account
           WHERE resource_id = $1::text::uuid AND name = $2 AND disabled_at IS NULL FOR SHARE"#,
        r.id,
        account,
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(Refusal::new(
            ACCOUNT_UNKNOWN,
            format!(
                "compte « {} » inconnu ou désactivé sur « {resource} »",
                truncate(account)
            ),
        ));
    };
    let account_uuid = uuid(&found.id)?;
    // Nothing is asked of the vault for an application where the user logs in
    // by hand.
    let plays_secret = match &target {
        Target::Web(w) => w.auth != (WebAuth::None {}),
        Target::Federated => false,
        _ => true,
    };
    let right = decided(
        tx,
        policies,
        pool,
        user,
        account_uuid,
        protocol,
        wanted,
        origin,
        now,
        &format!("{}@{resource}", truncate(account)),
    )
    .await?;
    // For SSH, a certificate made for the session (ADR-0038, section 11),
    // and never the key of the gateway: LAPS keeps nothing for it.
    let custody = match Custody::parse(&found.secret_source) {
        Some(custody) if plays_secret => custody,
        Some(_) => Custody::Local,
        None => return Err(Refusal::new(LAPS_NOT_USABLE, "source de secret inconnue")),
    };
    let custody = match (custody, &target) {
        (Custody::Laps, Target::Ssh { .. }) => Custody::Local,
        (
            Custody::Laps,
            Target::Rdp {
                target_name,
                mode,
                farm,
                ..
            },
        ) if crate::inventory::laps_admits(
            account,
            *mode,
            target_name.as_deref(),
            farm.is_some(),
        ) =>
        {
            Custody::Laps
        }
        // Never the file of the gateway instead.
        (Custody::Laps, _) => {
            return Err(Refusal::new(
                LAPS_NOT_USABLE,
                format!(
                    "compte « {}@{resource} » : mot de passe dans LAPS, pour RDP en Restricted \
                     Admin seulement, avec le nom DNS de la machine et hors d'une ferme",
                    truncate(account)
                ),
            )
            .version(Some(right.pdp_version)));
        }
        (custody, _) => custody,
    };
    if let Target::Rdp {
        mode: RdpMode::Entra,
        farm,
        target_ends_sessions,
        ..
    } = &target
        && let Some(why) =
            crate::inventory::entra_refusal(account, custody, farm.is_some(), *target_ends_sessions)
    {
        return Err(Refusal::new(
            RDP_NOT_CONFIGURED,
            format!("« {}@{resource} », Entra ID : {why}", truncate(account)),
        )
        .version(Some(right.pdp_version)));
    }
    if let Target::Rdp {
        target_name,
        target_ends_sessions: true,
        ..
    } = &target
        && let Some(left) = target_hold::held_secs(
            tx,
            (&r.host, target_name.as_deref()),
            account,
            &user.to_string(),
            now,
        )
        .await?
    {
        return Err(Refusal::new(
            TARGET_HELD,
            format!(
                "« {}@{resource} » peut encore tenir la session d'une autre personne : libre dans \
                 {left} s au plus",
                truncate(account)
            ),
        )
        .version(Some(right.pdp_version)));
    }
    // Changed with the version of nothing: read in the same transaction.
    let supervised = right.emergency.is_none()
        && crate::inventory::supervision_required(tx, account_uuid).await?;
    let max = u64::from(right.max_session_secs)
        .min(right.valid_until.saturating_sub(now))
        .max(1);
    Ok(Allowed {
        rule: right.rule,
        right: right.right.then_some(right.rule),
        restricted_by: right.restricted_by,
        resource: uuid(&r.id)?,
        group: resource_group,
        account: account_uuid,
        host: r.host,
        port: u16::try_from(port).unwrap_or(0),
        target,
        max_session_secs: u32::try_from(max).unwrap_or(u32::MAX),
        functions: right.functions,
        max_file_mib: right.max_file_mib,
        pdp_version: right.pdp_version,
        window_until: right.window_until,
        custody,
        emergency: right.emergency,
        supervised,
        assertion,
    })
}

/// The farm of the RDP resource `id` (ADR-0042): `None` without declared
/// member, and the agent then refuses any redirection.
async fn farm_of(
    tx: &mut Tx<'_>,
    id: &str,
    load_balance_info: Option<String>,
) -> Result<Option<RdpFarmParams>, Refusal> {
    let members = crate::inventory::members_of(tx, id).await?;
    Ok((!members.is_empty()).then(|| RdpFarmParams {
        members: members
            .into_iter()
            .map(|m| RdpFarmMemberParams {
                name: m.name,
                certificate_sha256: m.certificate_sha256,
            })
            .collect(),
        load_balance_info,
    }))
}

/// The RDP columns of a resource, as read, and its farm.
struct TargetRdp {
    port: Option<i32>,
    target_name: Option<String>,
    certificate_sha256: Option<Vec<u8>>,
    mode: Option<String>,
    farm: Option<RdpFarmParams>,
    remote_app: Option<RdpRemoteAppParams>,
    target_ends_sessions: bool,
}

/// The port and what the agent needs of `resource` for `protocol`: the
/// pinned SSH host key (`INV-E004` without), the RDP settings (`INV-E006`
/// without), the VNC settings (`INV-E009` without), or the settings of a
/// web application (`INV-E007` without, `INV-E008` for a secret in the
/// isolated browser).
fn target_of(
    protocol: AccessProtocol,
    resource: &str,
    port: i32,
    ssh_host_p256_public: Option<Vec<u8>>,
    rdp: TargetRdp,
    web: Option<crate::inventory::WebSettings>,
    vnc: Option<crate::inventory::VncSettings>,
) -> Result<(i32, Target), Refusal> {
    match protocol {
        AccessProtocol::Ssh => {
            let Some(host_p256_public) =
                ssh_host_p256_public.and_then(|k| <[u8; 65]>::try_from(k.as_slice()).ok())
            else {
                return Err(Refusal::new(
                    HOST_KEY_MISSING,
                    format!("clé d'hôte de « {resource} » non épinglée"),
                ));
            };
            Ok((port, Target::Ssh { host_p256_public }))
        }
        AccessProtocol::Rdp => {
            let (Some(port), Some(mode)) = (rdp.port, rdp.mode.as_deref().and_then(RdpMode::parse))
            else {
                return Err(Refusal::new(
                    RDP_NOT_CONFIGURED,
                    format!("« {resource} » sans réglages RDP"),
                ));
            };
            Ok((
                port,
                Target::Rdp {
                    target_name: rdp.target_name,
                    certificate_sha256: rdp
                        .certificate_sha256
                        .and_then(|c| <[u8; 32]>::try_from(c.as_slice()).ok()),
                    mode,
                    farm: rdp.farm,
                    remote_app: rdp.remote_app,
                    target_ends_sessions: rdp.target_ends_sessions,
                },
            ))
        }
        AccessProtocol::Web => match web {
            None => Err(Refusal::new(
                WEB_NOT_CONFIGURED,
                format!("« {resource} » n'est pas une application web"),
            )),
            Some(w) if w.mode == WebMode::Isolated && w.auth != (WebAuth::None {}) => {
                Err(Refusal::new(
                    WEB_ISOLATED,
                    format!(
                        "« {resource} » demande le navigateur isolé (mode 3), où aucun secret \
                         n'entre"
                    ),
                ))
            }
            Some(w) => {
                let port = w
                    .origins
                    .first()
                    .and_then(|o| ostena_webproxy::AppOrigin::parse(o).ok())
                    .map_or(443, |o| i32::from(o.port()));
                Ok((port, Target::Web(w)))
            }
        },
        AccessProtocol::Vnc => match vnc {
            Some(v) => Ok((i32::from(v.port), Target::Vnc(v))),
            None => Err(Refusal::new(
                VNC_NOT_CONFIGURED,
                format!("« {resource} » sans réglages VNC"),
            )),
        },
    }
}

/// The rule the decision point retained, confirmed in the database.
struct DecidedRight {
    rule: Uuid,
    /// Whether the rule is a right of ADR-0014.
    right: bool,
    valid_until: u64,
    max_session_secs: u32,
    functions: Functions,
    max_file_mib: Option<NonZeroU16>,
    pdp_version: u64,
    restricted_by: Option<Uuid>,
    window_until: Option<u64>,
    emergency: Option<Uuid>,
}

/// What the database says of a decision.
enum Confirmed {
    Right(DecidedRight),
    /// The policy in place is behind the database: reload, then decide again.
    Stale,
    Refused(Refusal),
}

/// The decision of the access policy (ADR-0022) for `user` on `account`
/// with `protocol`, confirmed in `tx`: the version of the policy in the database
/// is read with `FOR SHARE` and must be the one that decided. A change of
/// the rules raises it, so it waits for the grant, then the next decision
/// sees it. A policy behind the database is reloaded once and asked again,
/// so the decision is never older than the rules the transaction sees.
#[allow(clippy::too_many_arguments, reason = "one call site per caller")]
async fn decided(
    tx: &mut Tx<'_>,
    policies: &Policies,
    pool: &PgPool,
    user: Uuid,
    account: Uuid,
    protocol: AccessProtocol,
    wanted: (Functions, u32),
    origin: Origin,
    now: u64,
    target: &str,
) -> Result<DecidedRight, Refusal> {
    let request = Request {
        user: UserId(policy::id128(user)),
        account: AccountId(policy::id128(account)),
        protocol: policy_protocol(protocol),
        wanted: policy::functions(wanted.0),
        wanted_file_mib: wanted.1,
        origin,
        now,
    };
    let stored = sqlx::query_scalar!("SELECT version FROM policy_version FOR SHARE")
        .fetch_one(&mut **tx)
        .await?;
    let stored = u64::try_from(stored).unwrap_or(0);
    let mut reloaded = false;
    loop {
        let decision = policies.decide(&request);
        match confirm(tx, decision, stored, user, protocol, target).await? {
            Confirmed::Right(right) => return Ok(right),
            Confirmed::Refused(refusal) => return Err(refusal),
            Confirmed::Stale if !reloaded => {
                reloaded = true;
                policies.reload(pool, now).await?;
            }
            Confirmed::Stale => {
                return Err(Refusal::new(
                    POLICY_UNAVAILABLE,
                    format!(
                        "{} : politique d'accès en retard sur la base après rechargement \
                         (version {stored} attendue)",
                        Code::Unavailable.as_str()
                    ),
                )
                .version(decision.version()));
            }
        }
    }
}

async fn confirm(
    tx: &mut Tx<'_>,
    decision: Decision,
    stored: u64,
    user: Uuid,
    protocol: AccessProtocol,
    target: &str,
) -> Result<Confirmed, Refusal> {
    let name = protocol.as_str().to_uppercase();
    // Another version than the one of the database: the policy in place is
    // behind (or ahead of a change rolled back), or there is none.
    if decision.version() != Some(stored) {
        return Ok(Confirmed::Stale);
    }
    match decision {
        Decision::Allow(a) => {
            let rule = policy::uuid_of(a.rule.0);
            let right = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM access_right WHERE id = $1::text::uuid) AS "right!""#,
                rule.to_string(),
            )
            .fetch_one(&mut **tx)
            .await?;
            let emergency = sqlx::query_scalar!(
                r#"SELECT emergency_id::text AS "id!" FROM access_rule
                   WHERE id = $1::text::uuid AND emergency_id IS NOT NULL"#,
                rule.to_string(),
            )
            .fetch_optional(&mut **tx)
            .await?
            .map(|id| uuid(&id))
            .transpose()?;
            Ok(Confirmed::Right(DecidedRight {
                rule,
                right,
                valid_until: a.valid_until,
                max_session_secs: a.max_session_secs,
                functions: functions_of(
                    Rights::from_bits(a.functions.bits()).unwrap_or(Rights::NONE),
                ),
                max_file_mib: a.max_file_mib,
                pdp_version: a.version,
                restricted_by: a.restricted_by.map(|r| policy::uuid_of(r.0)),
                window_until: a.window_until,
                emergency,
            }))
        }
        Decision::Deny(d) if d.code == Code::NoRule => Ok(Confirmed::Refused(
            Refusal::new(
                NO_RIGHT,
                match d.rule {
                    // Withdrawn by a review, or unused for long (ADR-0040,
                    // section 10): restored by an administrator.
                    Some(rule) => format!(
                        "{} : droit {name} de {user} sur « {target} » suspendu (règle {})",
                        d.code.as_str(),
                        policy::uuid_of(rule.0)
                    ),
                    None => format!(
                        "{} : aucun droit {name} valide de {user} sur « {target} »",
                        d.code.as_str()
                    ),
                },
            )
            .version(d.version),
        )),
        Decision::Deny(d) if d.code == Code::Unavailable => Ok(Confirmed::Stale),
        Decision::Deny(d) if d.code == Code::OutsideWindow => Ok(Confirmed::Refused(
            Refusal::new(
                OUTSIDE_WINDOW,
                format!(
                    "{} : accès {name} de {user} sur « {target} » hors de la fenêtre de la règle {}",
                    d.code.as_str(),
                    d.rule
                        .map_or_else(|| "?".to_owned(), |r| policy::uuid_of(r.0).to_string())
                ),
            )
            .version(d.version),
        )),
        Decision::Deny(d) if d.code == Code::OutsideNetwork => Ok(Confirmed::Refused(
            Refusal::new(
                OUTSIDE_NETWORK,
                format!(
                    "{} : accès {name} de {user} sur « {target} » hors du réseau de la règle {}",
                    d.code.as_str(),
                    d.rule
                        .map_or_else(|| "?".to_owned(), |r| policy::uuid_of(r.0).to_string())
                ),
            )
            .version(d.version),
        )),
        Decision::Deny(d) => Ok(Confirmed::Refused(
            Refusal::new(
                POLICY_DENIED,
                format!(
                    "{} : accès {name} de {user} sur « {target} » interdit par la règle {}",
                    d.code.as_str(),
                    d.rule
                        .map_or_else(|| "?".to_owned(), |r| policy::uuid_of(r.0).to_string())
                ),
            )
            .version(d.version),
        )),
    }
}

/// The login session, read with `FOR SHARE`: it must exist, name the
/// subject and the certificate (when given), and be neither revoked nor
/// expired. Returns its expiry.
async fn login_session(
    tx: &mut Tx<'_>,
    session: Uuid,
    subject: Uuid,
    certificate_sha256: Option<&[u8; 32]>,
    now: u64,
) -> Result<u64, Refusal> {
    let Some(s) = sqlx::query!(
        r#"SELECT user_id::text AS "user!", certificate_sha256, expires_at,
                  revoked_at IS NOT NULL AS "revoked!"
           FROM login_session WHERE id = $1::text::uuid FOR SHARE"#,
        session.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(Refusal::new(
            LOGIN_UNKNOWN,
            format!("session de connexion {session} inconnue"),
        ));
    };
    if uuid(&s.user)? != subject
        || certificate_sha256.is_some_and(|c| s.certificate_sha256.as_deref() != Some(c.as_slice()))
    {
        return Err(Refusal::new(
            LOGIN_MISMATCH,
            format!("sujet {subject} ou certificat différent de la session de connexion {session}"),
        ));
    }
    if s.revoked {
        return Err(Refusal::new(
            LOGIN_REVOKED,
            format!("session de connexion {session} révoquée"),
        ));
    }
    let expires_at = u64::try_from(s.expires_at).unwrap_or(0);
    if expires_at <= now {
        return Err(Refusal::new(
            LOGIN_EXPIRED,
            format!("session de connexion {session} expirée"),
        ));
    }
    Ok(expires_at)
}

/// What a dry run finds: the right that would be used, or the refusal.
/// Nothing is written, not even to the audit chain.
///
/// # Errors
///
/// The refusal.
pub async fn check(
    pool: &PgPool,
    user: &str,
    resource: &str,
    account: &str,
    now: u64,
) -> Result<Allowed, Refusal> {
    let mut tx = pool.begin().await?;
    let user = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM app_user WHERE name = $1"#,
        user
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        Refusal::new(
            USER_INACTIVE,
            format!("utilisateur « {} » inconnu", truncate(user)),
        )
    })?;
    let user = uuid(&user)?;
    let found = match UserLock::take(&mut tx, user).await?.active() {
        Ok(()) => {
            // The command runs outside the core: the policy is read here.
            let policies = Policies::new();
            policies.reload(pool, now).await?;
            allowed(
                &mut tx,
                &policies,
                pool,
                user,
                resource,
                account,
                None,
                AccessProtocol::Ssh,
                (Functions::NONE, 0),
                Origin::Any,
                now,
            )
            .await
        }
        Err(refusal) => Err(refusal),
    };
    tx.rollback().await?;
    found
}

/// A grant issued for an SSH request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The grant, text form.
    pub grant: String,
    /// Its content.
    pub content: Grant,
    /// The audit record, for the head signer.
    pub appended: Appended,
}

/// A record of a decision taken at the request of a user: the actor is the
/// user (ADR-0014), the principal of a certificate of the user authority
/// that the agent verified; the agent that relayed it is in `agent_id`.
fn access_event(kind: EventKind, outcome: Outcome, agent: Uuid, request: &SshRequest) -> Event {
    Event::new(kind, outcome, ActorKind::User, request.subject.to_string())
        .uuid(field::AGENT_ID, agent.to_bytes())
        .uuid(field::USER_ID, request.subject.to_bytes())
        .uuid(field::LOGIN_SESSION, request.login_session.to_bytes())
        .bytes(field::CERTIFICATE_SHA256, request.certificate_sha256)
        .text(field::RESOURCE, truncate(&request.resource))
        .text(field::ACCOUNT, truncate(&request.account))
        .text(field::CLIENT_ADDR, truncate(&request.client_address))
}

/// The `access.ssh_refused` record of a refused request.
pub fn ssh_refused_event(agent: Uuid, request: &SshRequest, refusal: &Refusal) -> Event {
    let event = access_event(
        EventKind::AccessSshRefused,
        Outcome::Refused,
        agent,
        request,
    )
    .text(field::CODE, refusal.code)
    .text(field::REASON, truncate(&refusal.reason));
    match refusal.pdp_version {
        Some(version) => event.u64(field::PDP_VERSION, version),
        None => event,
    }
}

/// Decides `request` from `agent` of `group` at `now`; on success, a grant
/// for the group, bound to the login session and the account, recorded
/// with its granting `access.ssh_granted` record.
///
/// # Errors
///
/// The refusal; the caller records `access.ssh_refused`
/// ([`ssh_refused_event`]).
#[allow(
    clippy::too_many_arguments,
    reason = "the state of the core, then the request"
)]
pub async fn ssh_grant(
    pool: &PgPool,
    policies: &Policies,
    authority: &GrantAuthority,
    agent: Uuid,
    group: Uuid,
    hybrid: bool,
    request: &SshRequest,
    now: u64,
) -> Result<Issued, Refusal> {
    let mut tx = pool.begin().await?;
    // Lock order (ADR-0014): the user, then the login session.
    let user = UserLock::take(&mut tx, request.subject).await?;
    let login_expires = login_session(
        &mut tx,
        request.login_session,
        request.subject,
        Some(&request.certificate_sha256),
        now,
    )
    .await?;
    user.active()?;
    let origin = policy::origin_of(&request.client_address);
    let allowed = allowed(
        &mut tx,
        policies,
        pool,
        request.subject,
        &request.resource,
        &request.account,
        Some(group),
        AccessProtocol::Ssh,
        (Functions::NONE, 0),
        origin,
        now,
    )
    .await?
    .unsupervised("SSH natif")?;
    // Nor later than the login session.
    let max_session_secs = session_secs(
        &[u64::from(allowed.max_session_secs)],
        login_expires.saturating_sub(now),
    );
    let claims = Claims {
        subject: SubjectId::from_bytes(request.subject.to_bytes()),
        resource: ResourceId::from_bytes(allowed.resource.to_bytes()),
        audience: GatewayGroupId::from_bytes(group.to_bytes()),
        protocol: Protocol::Ssh,
        rights: allowed.functions.rights(),
        max_session_secs,
        max_file_mib: allowed.max_file_mib,
        binding: Binding::of(request.login_session.to_bytes(), &request.account),
    };
    let (content, signed) = issue(authority, &claims, now, hybrid)
        .map_err(|e| Refusal::new("CORE-E006", format!("signature du grant : {e}")))?;
    sqlx::query!(
        "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id, gateway_group,
                                   resource_id, account, protocol, max_session_secs,
                                   issued_at, expires_at, rights, rule_id, max_file_mib,
                                   client_addr)
         VALUES ($1, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5::text::uuid,
                 $6::text::uuid, $7, 'ssh', $8, $9, $10, $11, $12::text::uuid, $13,
                 $14::text::inet)",
        &content.jti.to_bytes()[..],
        request.login_session.to_string(),
        allowed.right.map(|r| r.to_string()),
        agent.to_string(),
        group.to_string(),
        allowed.resource.to_string(),
        request.account,
        i32::try_from(max_session_secs).unwrap_or(i32::MAX),
        i64_of(content.issued_at),
        i64_of(content.expires_at),
        i32::try_from(claims.rights.bits()).unwrap_or(0),
        allowed.right.is_none().then(|| allowed.rule.to_string()),
        claims.max_file_mib.map(|m| i32::from(m.get())),
        policy::stored_origin(origin),
    )
    .execute(&mut *tx)
    .await?;
    let event = access_event(
        EventKind::AccessSshGranted,
        Outcome::Success,
        agent,
        request,
    )
    .bytes(field::JTI, content.jti.to_bytes())
    .uuid(field::RESOURCE_ID, allowed.resource.to_bytes())
    .uuid(field::GROUP_ID, group.to_bytes())
    .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
    .u64(field::EXPIRES_AT, content.expires_at)
    .text(field::FUNCTIONS, allowed.functions.label())
    .u64(field::RIGHTS, u64::from(claims.rights.bits()));
    let event = with_file_limit(event, claims.max_file_mib);
    let event = allowed.record(event);
    // Granting, last statement before the commit.
    let appended = audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| Refusal::new("CORE-E010", e.to_string()))?;
    Ok(Issued {
        grant: signed.to_text(),
        content,
        appended,
    })
}

/// What a browser session asks (`POST /api/v1/access`, ADR-0020): the
/// user and the login session come from the session cookie, checked by the
/// web listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRequest {
    /// The user of the browser session.
    pub subject: Uuid,
    /// Its login session (channel `web`).
    pub login_session: Uuid,
    /// Account on the target.
    pub account: String,
    /// Resource name.
    pub resource: String,
    /// The protocol: SSH, RDP (ADR-0019) or web (ADR-0030).
    pub protocol: AccessProtocol,
    /// RDP: the size of the desktop of the portal; none on the direct door.
    pub desktop: Option<Desktop>,
    /// Where the grant is presented: the browser gateway, or the direct
    /// door of the native RDP server (ADR-0028).
    pub channel: AccessChannel,
    /// Address of the browser.
    pub client_address: String,
}

/// The protocol of a grant (ADR-0004) for `protocol`.
const fn grant_protocol(protocol: AccessProtocol) -> Protocol {
    match protocol {
        AccessProtocol::Ssh => Protocol::Ssh,
        AccessProtocol::Rdp => Protocol::Rdp,
        AccessProtocol::Vnc => Protocol::Vnc,
        AccessProtocol::Web => Protocol::Web,
    }
}

/// A grant issued for a browser session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebIssued {
    /// The grant, text form.
    pub grant: String,
    /// Its content.
    pub content: Grant,
    /// The agent chosen to open the session (another agent of the group
    /// may open it if this one is gone).
    pub agent: Uuid,
    /// The audit record, for the head signer.
    pub appended: Appended,
    /// Web: the label of the public origin of the session, and its
    /// number of origins.
    pub site: Option<(String, usize)>,
    /// Channel `rdp-file`: the signed `.rdp` file (ADR-0028).
    pub rdp_file: Option<String>,
}

/// The rights a web session may carry: upload, download, write (ADR-0030);
/// the clipboard too in an isolated browser ([`granted_rights`]).
const WEB_RIGHTS: Rights = Rights::FILE_UPLOAD
    .with(Rights::FILE_DOWNLOAD)
    .with(Rights::WEB_WRITE);

/// Only the bits of `rights` that are in `mask`.
const fn masked(rights: Rights, mask: Rights) -> Rights {
    match Rights::from_bits(rights.bits() & mask.bits()) {
        Some(r) => r,
        None => Rights::NONE,
    }
}

fn web_event(kind: EventKind, outcome: Outcome, request: &WebRequest) -> Event {
    Event::new(kind, outcome, ActorKind::User, request.subject.to_string())
        .uuid(field::USER_ID, request.subject.to_bytes())
        .uuid(field::LOGIN_SESSION, request.login_session.to_bytes())
        .text(field::CHANNEL, "web")
        .text(field::DOOR, request.channel.as_str())
        .text(field::PROTOCOL, request.protocol.as_str())
        .text(field::RESOURCE, truncate(&request.resource))
        .text(field::ACCOUNT, truncate(&request.account))
        .text(field::CLIENT_ADDR, truncate(&request.client_address))
}

/// The `access.web_refused` record of a refused browser request.
pub fn web_refused_event(request: &WebRequest, refusal: &Refusal) -> Event {
    let event = web_event(EventKind::AccessWebRefused, Outcome::Refused, request)
        .text(field::CODE, refusal.code)
        .text(field::REASON, truncate(&refusal.reason));
    match refusal.pdp_version {
        Some(version) => event.u64(field::PDP_VERSION, version),
        None => event,
    }
}

/// Both ways of the clipboard.
const CLIPBOARD_RIGHTS: Rights = Rights::CLIPBOARD_TO_TARGET.with(Rights::CLIPBOARD_FROM_TARGET);

/// The rights a session of `protocol` opened by `channel` may carry: only
/// what its door serves, so that a grant never promises more. The drives of
/// the workstation are those of a native RDP client (ADR-0028): a browser
/// has none.
const fn servable(protocol: AccessProtocol, channel: AccessChannel) -> Rights {
    match protocol {
        AccessProtocol::Ssh => Rights::NONE,
        AccessProtocol::Web => WEB_RIGHTS.with(CLIPBOARD_RIGHTS),
        AccessProtocol::Rdp if channel.is_native_rdp() => CLIPBOARD_RIGHTS
            .with(Rights::DRIVE_REDIRECTION)
            .with(Rights::FILE_UPLOAD)
            .with(Rights::FILE_DOWNLOAD),
        AccessProtocol::Rdp | AccessProtocol::Vnc => CLIPBOARD_RIGHTS,
    }
}

/// Whether a session can stay shut until a supervisor watches it: one that
/// can be watched, whose user is told (ADR-0045, section 5).
fn can_wait(protocol: AccessProtocol, channel: AccessChannel, target: &Target) -> bool {
    channel == AccessChannel::Web && (protocol != AccessProtocol::Web || is_isolated(target))
}

/// Whether `target` is a web application of the isolated browser (ADR-0013).
fn is_isolated(target: &Target) -> bool {
    matches!(target, Target::Web(w) if w.mode == WebMode::Isolated)
}

/// `event`, which says so when `rights` ask for a supervisor.
fn with_supervision(event: Event, rights: Rights) -> Event {
    if rights.contains(Rights::SUPERVISED) {
        event.bool(field::SUPERVISED, true)
    } else {
        event
    }
}

/// The rights of the grant: those of the rule that the session can carry.
/// Over RDP, files only cross on a drive, and a drive is only there for
/// files: one without the other gives neither. The clipboard of a web
/// application is that of its isolated browser (ADR-0013): behind the
/// proxy, it is the one of the workstation, which no right holds back.
fn granted_rights(allowed: &Allowed, protocol: AccessProtocol, channel: AccessChannel) -> Rights {
    let rights = masked(allowed.functions.rights(), servable(protocol, channel));
    if protocol == AccessProtocol::Rdp
        && !(transfers(rights) && rights.contains(Rights::DRIVE_REDIRECTION))
    {
        return masked(rights, CLIPBOARD_RIGHTS);
    }
    if protocol == AccessProtocol::Web && !is_isolated(&allowed.target) {
        return masked(rights, WEB_RIGHTS);
    }
    rights
}

/// The functions a portal access asks for: all those the session can carry.
fn wanted_functions(protocol: AccessProtocol, channel: AccessChannel) -> Functions {
    functions_of(servable(protocol, channel))
}

/// The desktop of a grant: part of an RDP grant of the browser gateway
/// (ADR-0019); none on the direct door, whose native client chooses its own
/// (ADR-0028), which serves RDP only; none for VNC, whose target imposes
/// its screen, in the portal or on the native listener (ADR-0029), which
/// serves VNC only.
fn desktop_of(request: &WebRequest) -> Result<Option<Desktop>, Refusal> {
    if request.channel == AccessChannel::VncNative && request.protocol != AccessProtocol::Vnc {
        return Err(Refusal::new(
            GRANT_UNKNOWN,
            "l'écoute VNC native ne sert que VNC".to_owned(),
        ));
    }
    if request.protocol == AccessProtocol::Vnc {
        return match request.desktop {
            None => Ok(None),
            Some(_) => Err(Refusal::new(
                GRANT_UNKNOWN,
                "taille du bureau dans une demande VNC".to_owned(),
            )),
        };
    }
    let direct = request.channel.is_native_rdp();
    match (request.protocol, request.desktop) {
        (AccessProtocol::Rdp, None) if direct => Ok(None),
        (AccessProtocol::Rdp, Some(_)) if direct => Err(Refusal::new(
            GRANT_UNKNOWN,
            "taille du bureau dans une demande de la porte directe".to_owned(),
        )),
        (AccessProtocol::Rdp, Some(d)) => Ok(Some(d)),
        (AccessProtocol::Rdp, None) => Err(Refusal::new(
            GRANT_UNKNOWN,
            "taille du bureau absente d'une demande RDP".to_owned(),
        )),
        _ if direct => Err(Refusal::new(
            GRANT_UNKNOWN,
            "la porte directe ne sert que RDP".to_owned(),
        )),
        _ => Ok(None),
    }
}

/// Web: the label of the public origin and the number of origins
/// (ADR-0030); nothing for the isolated browser (ADR-0013) nor for the
/// other protocols.
fn site_of(allowed: &Allowed) -> Result<Option<(String, usize)>, Refusal> {
    match &allowed.target {
        Target::Web(w) if w.mode == WebMode::Isolated => Ok(None),
        Target::Web(w) => Ok(Some((new_site_label()?, w.origins.len()))),
        _ => Ok(None),
    }
}

/// Decides `request` at `now` as for native SSH ([`ssh_grant`]): the user,
/// its login session, the resource, the account and a valid right for the
/// protocol asked (SSH, or RDP with the size of the desktop) are read and
/// locked in one transaction. On success, a grant for the group of
/// the resource, bound to the login session and the account, is recorded
/// by jti with its channel (`web`, `rdp-direct`: ADR-0028, or
/// `vnc-native`: ADR-0029) and its granting `access.web_granted`
/// (`access.native_granted` for a native channel) record.
/// `pick` chooses a connected agent of the group: without one, nothing is
/// issued (`GTW-E003`).
///
/// # Errors
///
/// The refusal; the caller records `access.web_refused`
/// ([`web_refused_event`]).
pub async fn web_grant<P: Into<Picked>>(
    pool: &PgPool,
    policies: &Policies,
    authority: &GrantAuthority,
    request: &WebRequest,
    pick: impl FnOnce(Uuid) -> Option<P>,
    now: u64,
) -> Result<WebIssued, Refusal> {
    issue_web(pool, (policies, authority, None), request, pick, now).await
}

/// As [`web_grant`], for every channel, the `.rdp` files of `files`
/// included (ADR-0028, section 3): a grant of channel `rdp-file` lives
/// `files.ttl_secs`, and its signed file is written with it, the granting
/// `access.rdp_file_issued` in the same transaction. Without `files`, a
/// file is refused (`ACC-E011`); without a DNS name of the group to write
/// in it, too (`INV-E005`).
///
/// # Errors
///
/// As [`web_grant`].
pub async fn portal_grant<P: Into<Picked>>(
    pool: &PgPool,
    (policies, authority, files): (&Policies, &GrantAuthority, Option<&RdpFiles>),
    request: &WebRequest,
    pick: impl FnOnce(Uuid) -> Option<P>,
    now: u64,
) -> Result<WebIssued, Refusal> {
    issue_web(pool, (policies, authority, files), request, pick, now).await
}

/// The DNS name the file of `group` names: the first of the group.
async fn file_host(tx: &mut Tx<'_>, group: Uuid) -> Result<String, Refusal> {
    crate::pushes::host_names_in(tx, group)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Refusal::new(
                NO_HOST_NAME,
                format!("aucun nom DNS pour le groupe {group} (gateway_group.ssh_host_names)"),
            )
        })
}

/// An agent chosen for a session of the portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Picked {
    /// The agent.
    pub agent: Uuid,
    /// Whether it verifies the grants in double signature.
    pub hybrid: bool,
}

impl From<Uuid> for Picked {
    /// An agent of this version.
    fn from(agent: Uuid) -> Self {
        Self {
            agent,
            hybrid: true,
        }
    }
}

/// A grant in the strongest format the core signs, for an agent that
/// verifies it; a grant v2 for an older one (`hybrid` false).
fn issue(
    authority: &GrantAuthority,
    claims: &Claims,
    now: u64,
    hybrid: bool,
) -> Result<(Grant, SignedGrant), ostena_crypto::CryptoError> {
    let issuer = authority.issuer();
    if hybrid {
        issuer.issue_grant(claims, now)
    } else {
        issuer.issue_compact_grant(claims, now, None)
    }
}

#[allow(clippy::too_many_lines, reason = "one transaction, read in order")]
async fn issue_web<P: Into<Picked>>(
    pool: &PgPool,
    (policies, authority, files): (&Policies, &GrantAuthority, Option<&RdpFiles>),
    request: &WebRequest,
    pick: impl FnOnce(Uuid) -> Option<P>,
    now: u64,
) -> Result<WebIssued, Refusal> {
    let file_of = match (request.channel, files) {
        (AccessChannel::RdpFile, None) => {
            return Err(Refusal::new(
                RDP_FILES_DISABLED,
                "[core.rdp_files] absente : aucun fichier .rdp".to_owned(),
            ));
        }
        (AccessChannel::RdpFile, Some(files)) => Some(files),
        _ => None,
    };
    let mut tx = pool.begin().await?;
    // Lock order (ADR-0014): the user, then the login session.
    let user = UserLock::take(&mut tx, request.subject).await?;
    let login_expires =
        login_session(&mut tx, request.login_session, request.subject, None, now).await?;
    user.active()?;
    let origin = policy::origin_of(&request.client_address);
    let allowed = allowed(
        &mut tx,
        policies,
        pool,
        request.subject,
        &request.resource,
        &request.account,
        None,
        request.protocol,
        (wanted_functions(request.protocol, request.channel), 0),
        origin,
        now,
    )
    .await?;
    let allowed = allowed.by_an_agent()?;
    let allowed = if can_wait(request.protocol, request.channel, &allowed.target) {
        allowed
    } else {
        allowed.unsupervised(request.channel.as_str())?
    };
    let native = request.channel != AccessChannel::Web;
    if native && allowed.is_entra() {
        return Err(Refusal::new(
            ENTRA_PORTAL_ONLY,
            format!(
                "machine jointe à Entra ID : accès {} refusé",
                request.channel.as_str()
            ),
        )
        .version(Some(allowed.pdp_version)));
    }
    let functions = granted_rights(&allowed, request.protocol, request.channel);
    let rights = if allowed.supervised {
        functions.with(Rights::SUPERVISED)
    } else {
        functions
    };
    let site = site_of(&allowed)?;
    let desktop = desktop_of(request)?;
    let group = allowed.group;
    let Picked { agent, hybrid } = pick(group).map(Into::into).ok_or_else(|| {
        Refusal::new(
            NO_AGENT,
            format!("aucun agent du groupe {group} connecté au core"),
        )
    })?;
    let max_session_secs = session_secs(
        &[u64::from(allowed.max_session_secs)],
        login_expires.saturating_sub(now),
    );
    let claims = Claims {
        subject: SubjectId::from_bytes(request.subject.to_bytes()),
        resource: ResourceId::from_bytes(allowed.resource.to_bytes()),
        audience: GatewayGroupId::from_bytes(group.to_bytes()),
        protocol: grant_protocol(request.protocol),
        rights,
        max_session_secs,
        // Only with a transfer: an agent too old for the limit still opens
        // the sessions it says nothing about.
        max_file_mib: allowed.max_file_mib.filter(|_| transfers(rights)),
        binding: Binding::of(request.login_session.to_bytes(), &request.account),
    };
    let host = match file_of {
        Some(_) => Some(file_host(&mut tx, group).await?),
        None => None,
    };
    // A native client carries it in a password field, or its file does.
    let issued = if native {
        let ttl_secs = file_of.map(|files| files.ttl_secs);
        authority
            .issuer()
            .issue_compact_grant(&claims, now, ttl_secs)
    } else {
        issue(authority, &claims, now, hybrid)
    };
    let (content, signed) =
        issued.map_err(|e| Refusal::new("CORE-E006", format!("signature du grant : {e}")))?;
    let rdp_file = match (file_of, &host) {
        (Some(files), Some(host)) => {
            let mode = files.mode(host);
            let text = crate::rdp_file::file(
                files,
                &request.account,
                &request.resource,
                functions,
                mode,
                &signed.to_text(),
            )
            .map_err(|e| Refusal::new("CORE-E006", format!("fichier .rdp : {e}")))?;
            Some((text, files, mode.as_str()))
        }
        _ => None,
    };
    sqlx::query!(
        "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id, gateway_group,
                                   resource_id, account, protocol, max_session_secs,
                                   issued_at, expires_at, channel, rule_id,
                                   desktop_width, desktop_height, rights, web_token,
                                   max_file_mib, client_addr)
         VALUES ($1, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5::text::uuid,
                 $6::text::uuid, $7, $8, $9, $10, $11, $17, $12::text::uuid, $13, $14,
                 $15, $16, $18, $19::text::inet)",
        &content.jti.to_bytes()[..],
        request.login_session.to_string(),
        allowed.right.map(|r| r.to_string()),
        agent.to_string(),
        group.to_string(),
        allowed.resource.to_string(),
        request.account,
        request.protocol.as_str(),
        i32::try_from(max_session_secs).unwrap_or(i32::MAX),
        i64_of(content.issued_at),
        i64_of(content.expires_at),
        allowed.right.is_none().then(|| allowed.rule.to_string()),
        desktop.map(|d| i32::from(d.width)),
        desktop.map(|d| i32::from(d.height)),
        i32::try_from(rights.bits()).unwrap_or(0),
        site.as_ref().map(|s| s.0.as_str()),
        request.channel.as_str(),
        claims.max_file_mib.map(|m| i32::from(m.get())),
        policy::stored_origin(origin),
    )
    .execute(&mut *tx)
    .await?;
    let kind = if native {
        EventKind::AccessNativeGranted
    } else {
        EventKind::AccessWebGranted
    };
    let event = with_supervision(web_event(kind, Outcome::Success, request), rights)
        .text(field::FUNCTIONS, functions_of(rights).label())
        .bytes(field::JTI, content.jti.to_bytes())
        .uuid(field::RESOURCE_ID, allowed.resource.to_bytes())
        .uuid(field::GROUP_ID, group.to_bytes())
        .uuid(field::AGENT_ID, agent.to_bytes())
        .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
        .u64(field::EXPIRES_AT, content.expires_at);
    let event = with_file_limit(allowed.record(event), claims.max_file_mib);
    // Granting, last statements before the commit.
    let mut appended = audit::append(&mut tx, event).await?;
    if let Some((_, files, mode)) = &rdp_file {
        let issued = web_event(EventKind::AccessRdpFileIssued, Outcome::Success, request)
            .bytes(field::JTI, content.jti.to_bytes())
            .uuid(field::GROUP_ID, group.to_bytes())
            .u64(field::TTL_SECS, content.expires_at - content.issued_at)
            .u64(field::EXPIRES_AT, content.expires_at)
            .text(field::RDP_FILE_MODE, *mode)
            .text(field::SIGNATURE_ALGORITHM, files.algorithm());
        appended = audit::append(&mut tx, issued).await?;
    }
    tx.commit()
        .await
        .map_err(|e| Refusal::new("CORE-E010", e.to_string()))?;
    Ok(WebIssued {
        grant: signed.to_text(),
        content,
        agent,
        appended,
        site,
        rdp_file: rdp_file.map(|(text, _, _)| text),
    })
}

/// What the core shows of itself to a web application (ADR-0030).
#[derive(Debug, Clone, Copy, Default)]
pub struct Public<'a> {
    /// The public side of the applications of the proxy.
    pub apps: Option<&'a AppsSite>,
    /// The origin of the portal, where the applications that trust Ostena
    /// ask who is there, for an agent that carries the answer (ADR-0047).
    pub assertions: Option<&'a str>,
}

impl<'a> From<Option<&'a AppsSite>> for Public<'a> {
    fn from(apps: Option<&'a AppsSite>) -> Self {
        Self {
            apps,
            assertions: None,
        }
    }
}

/// A grant of the portal presented by its browser session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    /// The jti.
    pub jti: Uuid,
    /// The group of the resource, audience of the grant.
    pub group: Uuid,
    /// The agent chosen when the grant was issued.
    pub agent: Uuid,
    /// The `gateway.opened` record, for the head signer.
    pub appended: Appended,
    /// Web (ADR-0030): the label of the public origin of the session, the
    /// number of origins of the application and its first allowed path
    /// prefix, if any (where the launch leads).
    pub site: Option<(String, usize, Option<String>)>,
    /// Web in an isolated browser (ADR-0013).
    pub isolated: bool,
}

/// Who presents a grant on the gateway.
#[derive(Debug, Clone, Copy)]
pub struct Presenter<'a> {
    /// The user of the browser session.
    pub subject: Uuid,
    /// Its login session.
    pub login_session: Uuid,
    /// Address of the browser.
    pub client_address: &'a str,
}

fn gateway_event(kind: EventKind, outcome: Outcome, by: &Presenter<'_>) -> Event {
    Event::new(kind, outcome, ActorKind::User, by.subject.to_string())
        .uuid(field::USER_ID, by.subject.to_bytes())
        .uuid(field::LOGIN_SESSION, by.login_session.to_bytes())
        .text(field::CHANNEL, "web")
        .text(field::CLIENT_ADDR, truncate(by.client_address))
}

/// The `gateway.refused` record.
pub fn gateway_refused_event(by: &Presenter<'_>, refusal: &Refusal) -> Event {
    gateway_event(EventKind::GatewayRefused, Outcome::Refused, by)
        .text(field::CODE, refusal.code)
        .text(field::REASON, truncate(&refusal.reason))
}

/// The `gateway.closed` record of the session `session` of grant `jti`.
pub fn gateway_closed_event(
    by: &Presenter<'_>,
    session: Uuid,
    jti: Uuid,
    reason: &str,
    bytes_from_browser: u64,
    bytes_to_browser: u64,
) -> Event {
    gateway_event(EventKind::GatewayClosed, Outcome::Success, by)
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .bytes(field::JTI, jti.to_bytes())
        .text(field::REASON, truncate(reason))
        .u64(field::BYTES_TO_TARGET, bytes_from_browser)
        .u64(field::BYTES_FROM_TARGET, bytes_to_browser)
}

/// The `web_app.launched` record: `host`, a public host of the web
/// application session `session`, opened by its user (ADR-0030).
pub fn web_app_launched_event(by: &Presenter<'_>, session: Uuid, jti: Uuid, host: &str) -> Event {
    gateway_event(EventKind::WebAppLaunched, Outcome::Success, by)
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .bytes(field::JTI, jti.to_bytes())
        .text(field::WEB_HOST, truncate(host))
}

/// Checks a grant presented on the gateway (ADR-0020, § 4) and marks it
/// presented, atomically: its signature for the group it names, then
/// its row, which must be of channel `web`, issued for this login session,
/// unexpired, never presented nor consumed. The granting `gateway.opened`
/// record is written in the same transaction.
///
/// # Errors
///
/// `GTW-E001` for any grant refusal; the caller records `gateway.refused`
/// ([`gateway_refused_event`]).
pub async fn present_web_grant(
    pool: &PgPool,
    authority: &GrantAuthority,
    by: &Presenter<'_>,
    grant: &str,
    web_app: bool,
    now: u64,
) -> Result<Presented, Refusal> {
    let refused = |reason: String| Refusal::new(GATEWAY_GRANT, reason);
    let audience = SignedGrant::from_text(grant)
        .map_err(|e| refused(format!("grant illisible : {e}")))?
        .claimed_audience();
    let group = Uuid::from_bytes(audience.to_bytes());
    let checked = verify(authority, group, grant, now).map_err(|r| refused(r.reason))?;
    let jti = Uuid::from_bytes(checked.jti.to_bytes());
    let mut tx = pool.begin().await?;
    let row = sqlx::query!(
        r#"UPDATE access_grant g SET presented_at = $3
           WHERE jti = $1 AND channel = 'web' AND login_session_id = $2::text::uuid
             AND presented_at IS NULL AND consumed_at IS NULL AND expires_at > $3
             AND (web_token IS NOT NULL) = $4
           RETURNING agent_id::text AS "agent!", web_token, protocol = 'web' AS "web!",
                     (SELECT cardinality(r.web_origins) FROM resource r
                      WHERE r.id = g.resource_id) AS origins,
                     (SELECT r.web_paths[1] FROM resource r
                      WHERE r.id = g.resource_id) AS entry"#,
        &jti.to_bytes()[..],
        by.login_session.to_string(),
        i64_of(now),
        web_app,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Err(refused(format!(
            "grant {jti} inconnu, déjà présenté, consommé, expiré ou d'une autre session"
        )));
    };
    let agent = uuid(&row.agent)?;
    let site = match (web_app, row.web_token, row.origins) {
        (false, _, _) => None,
        (true, Some(site), Some(n)) if n > 0 => {
            Some((site, usize::try_from(n).unwrap_or(1), row.entry))
        }
        (true, _, _) => {
            return Err(refused(format!(
                "grant {jti} : application web sans origine publique"
            )));
        }
    };
    let isolated = row.web && !web_app;
    let event = gateway_event(EventKind::GatewayOpened, Outcome::Success, by)
        .bytes(field::JTI, jti.to_bytes())
        .uuid(field::GROUP_ID, group.to_bytes())
        .uuid(field::AGENT_ID, agent.to_bytes());
    // Granting, last statement before the commit.
    let appended = audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| Refusal::new("CORE-E010", e.to_string()))?;
    Ok(Presented {
        jti,
        group,
        agent,
        appended,
        site,
        isolated,
    })
}

/// The parameters of an opened session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The session.
    pub session: Uuid,
    /// The answer to the agent.
    pub params: CoreMessage,
    /// The audit record, for the head signer.
    pub appended: Appended,
}

/// The `access.session_refused` record of a refused session request.
pub fn session_refused_event(agent: Uuid, jti: Option<[u8; 16]>, refusal: &Refusal) -> Event {
    let event = Event::new(
        EventKind::AccessSessionRefused,
        Outcome::Refused,
        ActorKind::Agent,
        agent.to_string(),
    )
    .uuid(field::AGENT_ID, agent.to_bytes())
    .text(field::CODE, refusal.code)
    .text(field::REASON, truncate(&refusal.reason));
    match jti {
        Some(jti) => event.bytes(field::JTI, jti),
        None => event,
    }
}

/// The jti of a grant (bytes 16 to 32, ADR-0004), if it can be read: for
/// the refusal record only, the grant is not verified.
pub fn jti_of(grant: &str) -> Option<[u8; 16]> {
    SignedGrant::from_text(grant)
        .ok()
        .and_then(|g| g.as_bytes().get(16..32)?.try_into().ok())
}

/// Every check of `grant` but the jti, with the keys of the core. A grant v2
/// passes: what the core issued is in its register ([`as_registered`]).
fn verify(
    authority: &GrantAuthority,
    group: Uuid,
    grant: &str,
    now: u64,
) -> Result<Grant, Refusal> {
    let verifier = Verifier::new(
        authority.keys().clone(),
        GatewayGroupId::from_bytes(group.to_bytes()),
        ostena_grant::Policy::default(),
    );
    SignedGrant::from_text(grant)
        .and_then(|signed| verifier.check_compact(signed.as_bytes(), now))
        .map_err(|e| Refusal::new(e.code(), e.to_string()))
}

/// The grant to show to the vault instead of `grant`: the vault of a core
/// that signs in double signature refuses the grants v2, those of the
/// password fields included.
fn shown_to_vault(
    authority: &GrantAuthority,
    grant: &str,
    checked: &Grant,
) -> Result<Option<String>, Refusal> {
    if grant.len() != ostena_grant::TEXT_LEN {
        return Ok(None);
    }
    let signed = authority
        .issuer()
        .countersign(checked)
        .map_err(|e| Refusal::new("CORE-E006", format!("signature du grant : {e}")))?;
    Ok(signed.map(|s| s.to_text()))
}

/// What a grant says must be what the core registered under its jti: a
/// signature forged over a jti seen elsewhere, by whoever broke P-256
/// alone, changes neither the rights nor the account.
fn as_registered(checked: &Grant, registered: &Registered<'_>) -> Result<(), Refusal> {
    let claims = &checked.claims;
    let same = i64::from(claims.rights.bits()) == i64::from(registered.rights)
        && claims.max_file_mib.map(|m| i32::from(m.get())) == registered.max_file_mib
        && i64::from(claims.max_session_secs) == i64::from(registered.max_session_secs)
        && claims.resource.to_string() == registered.resource
        && claims.binding == Binding::of(registered.login.to_bytes(), registered.account);
    if same {
        return Ok(());
    }
    Err(Refusal::new(
        GRANT_UNKNOWN,
        format!(
            "grant {} différent de celui que le core a émis",
            checked.jti
        ),
    ))
}

/// The row of a grant in the register.
struct Registered<'a> {
    login: Uuid,
    resource: &'a str,
    account: &'a str,
    rights: i32,
    max_file_mib: Option<i32>,
    max_session_secs: i32,
}

/// A grant of the registry must not be consumed yet (`GRT-E010`) and must
/// be for SSH, for RDP from the portal (ADR-0019) or its direct door
/// (ADR-0028), for a web application (ADR-0030) or for VNC from the portal
/// or its native listener (ADR-0029); returns its protocol.
fn unused_grant(
    consumed: bool,
    protocol: &str,
    channel: &str,
    checked: &Grant,
) -> Result<AccessProtocol, Refusal> {
    if consumed {
        return Err(Refusal::new(
            "GRT-E010",
            format!("grant {} déjà consommé", checked.jti),
        ));
    }
    match AccessProtocol::parse(protocol) {
        Some(AccessProtocol::Ssh) => Ok(AccessProtocol::Ssh),
        // RDP is served to the browser gateway and to the direct door of
        // the native server (ADR-0028), never to `ostena login`.
        Some(AccessProtocol::Rdp) if matches!(channel, "web" | "rdp-direct" | "rdp-file") => {
            Ok(AccessProtocol::Rdp)
        }
        // A web application, to the portal only (ADR-0030).
        Some(AccessProtocol::Web) if channel == "web" => Ok(AccessProtocol::Web),
        // VNC, to the portal and to the native listener (ADR-0029).
        Some(AccessProtocol::Vnc) if matches!(channel, "web" | "vnc-native") => {
            Ok(AccessProtocol::Vnc)
        }
        _ => Err(Refusal::new(
            GRANT_UNKNOWN,
            format!("grant {} d'un protocole non servi", checked.jti),
        )),
    }
}

/// Whether `rights` transfers files, one way at least.
fn transfers(rights: Rights) -> bool {
    rights.contains(Rights::FILE_UPLOAD) || rights.contains(Rights::FILE_DOWNLOAD)
}

/// The right retained at the opening must keep every function of the grant
/// and files as large as it lets through, which the agent enforces
/// (`ACC-E010`). A supervisor required meanwhile is required of this session
/// too (`ACC-E013`).
fn keeps_functions(allowed: Allowed, checked: &Grant) -> Result<Allowed, Refusal> {
    if allowed.supervised && !checked.claims.rights.contains(Rights::SUPERVISED) {
        return Err(Refusal::new(
            SUPERVISION_NEEDED,
            format!(
                "surveillance d'un superviseur exigée depuis le grant {}",
                checked.jti
            ),
        ));
    }
    if allowed
        .functions
        .rights()
        .contains(checked.claims.rights.functions())
    {
        let signed = checked.claims.max_file_mib;
        if !transfers(checked.claims.rights)
            || file_reach(signed) <= file_reach(allowed.max_file_mib)
        {
            return Ok(allowed);
        }
        let label = |limit: Option<NonZeroU16>| {
            limit.map_or_else(|| "sans limite".to_owned(), |m| format!("{m} Mio"))
        };
        return Err(Refusal::new(
            FUNCTIONS_REDUCED,
            format!(
                "aucun droit valide ne garde la taille de fichier du grant {} ({}) ; droit retenu : {}",
                checked.jti,
                label(signed),
                label(allowed.max_file_mib),
            ),
        ));
    }
    Err(Refusal::new(
        FUNCTIONS_REDUCED,
        format!(
            "aucun droit valide ne garde les fonctions du grant {} ({}) ; droit retenu : {}",
            checked.jti,
            functions_of(checked.claims.rights).label(),
            allowed.functions.label()
        ),
    ))
}

/// The functions whose rights `rights` carries in full; `transfer` stands
/// for `upload` and `download` together.
fn functions_of(rights: Rights) -> Functions {
    let set = Function::ALL
        .into_iter()
        .filter(|f| rights.contains(f.rights()))
        .fold(Functions::NONE, Functions::with);
    if set.contains(Function::Transfer) {
        set.iter()
            .filter(|f| !matches!(f, Function::Upload | Function::Download))
            .fold(Functions::NONE, Functions::with)
    } else {
        set
    }
}

/// The longest session allowed: the smallest of `limits` and of
/// `login_left`, at least one second.
fn session_secs(limits: &[u64], login_left: u64) -> u32 {
    let max = limits.iter().copied().fold(login_left, u64::min).max(1);
    u32::try_from(max).unwrap_or(u32::MAX)
}

/// Consumes the jti for `agent` and records a new session ending at the
/// latest `max_session_secs` after `now` (ADR-0031); returns it.
async fn consume(
    tx: &mut Tx<'_>,
    jti: [u8; 16],
    agent: Uuid,
    now: u64,
    max_session_secs: u32,
) -> Result<Uuid, Refusal> {
    let session = Uuid::random().map_err(|e| Refusal::new("CORE-E006", e.to_string()))?;
    sqlx::query!(
        "UPDATE access_grant SET consumed_at = $2, consumed_by = $3::text::uuid WHERE jti = $1",
        &jti[..],
        i64_of(now),
        agent.to_string(),
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO access_session (id, jti, agent_id, opened_at, deadline_at)
         VALUES ($1::text::uuid, $2, $3::text::uuid, $4, $5)",
        session.to_string(),
        &jti[..],
        agent.to_string(),
        i64_of(now),
        i64_of(now.saturating_add(u64::from(max_session_secs))),
    )
    .execute(&mut **tx)
    .await?;
    Ok(session)
}

/// A grant of the portal opens a session only once presented by its
/// browser session on the gateway (ADR-0020, § 4).
fn presented_if_web(unpresented: bool, checked: &Grant) -> Result<(), Refusal> {
    if unpresented {
        return Err(Refusal::new(
            GRANT_UNKNOWN,
            format!("grant {} du portail jamais présenté", checked.jti),
        ));
    }
    Ok(())
}

/// Web (ADR-0030): the label of the public origin of the grant and the
/// public side of the core, both required; neither for the isolated browser.
fn web_site(
    target: &Target,
    token: Option<String>,
    apps: Option<&AppsSite>,
    checked: &Grant,
) -> Result<Option<(String, AppsSite)>, Refusal> {
    match (target, token, apps) {
        // A grant with an origin was opened by the core, not by the page.
        (Target::Web(w), None, _) if w.mode == WebMode::Isolated => Ok(None),
        (Target::Web(w), Some(_), _) if w.mode == WebMode::Isolated => Err(Refusal::new(
            WEB_ISOLATED,
            format!("grant {} : émis pour le proxy", checked.jti),
        )),
        (Target::Web(_), Some(site), Some(apps)) => Ok(Some((site, apps.clone()))),
        (Target::Web(_), _, _) => Err(Refusal::new(
            NO_APPS_DOMAIN,
            format!(
                "grant {} : application web sans domaine des applications",
                checked.jti
            ),
        )),
        _ => Ok(None),
    }
}

/// Opens the session of `grant` presented by `agent` of `group` at `now`:
/// verified with the keys of the core, its jti consumed once for the whole
/// group, its login session, user, resource and account checked again, and
/// a valid right of the user on the account looked for again (not
/// necessarily the one of the grant); recorded with its granting
/// `access.session_opened` record, which names the right used.
///
/// # Errors
///
/// The refusal; the caller records `access.session_refused`
/// ([`session_refused_event`]).
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the state of the core, then the request; one transaction"
)]
pub async fn open_session(
    pool: &PgPool,
    policies: &Policies,
    authority: &GrantAuthority,
    agent: Uuid,
    group: Uuid,
    hybrid: bool,
    request_id: u64,
    grant: &str,
    public: impl Into<Public<'_>>,
    now: u64,
) -> Result<Opened, Refusal> {
    let Public { apps, assertions } = public.into();
    let checked = verify(authority, group, grant, now)?;
    let jti = checked.jti.to_bytes();
    let mut tx = pool.begin().await?;
    let Some(row) = sqlx::query!(
        r#"SELECT login_session_id::text AS "login!",
                  resource_id::text AS "resource!", account, protocol, max_session_secs,
                  consumed_at IS NOT NULL AS "consumed!", channel,
                  (channel = 'web' AND presented_at IS NULL) AS "unpresented!",
                  desktop_width, desktop_height, web_token, rights, max_file_mib,
                  host(client_addr) AS client_addr
           FROM access_grant WHERE jti = $1 AND gateway_group = $2::text::uuid FOR UPDATE"#,
        &jti[..],
        group.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(Refusal::new(
            GRANT_UNKNOWN,
            format!("grant {} non émis par le core pour ce groupe", checked.jti),
        ));
    };
    let protocol = unused_grant(row.consumed, &row.protocol, &row.channel, &checked)?;
    presented_if_web(row.unpresented, &checked)?;
    let subject = Uuid::from_bytes(checked.claims.subject.to_bytes());
    let login = uuid(&row.login)?;
    as_registered(
        &checked,
        &Registered {
            login,
            resource: &row.resource,
            account: &row.account,
            rights: row.rights,
            max_file_mib: row.max_file_mib,
            max_session_secs: row.max_session_secs,
        },
    )?;
    // Lock order (ADR-0014): the grant, the user, then the login session.
    let user = UserLock::take(&mut tx, subject).await?;
    let login_expires = login_session(&mut tx, login, subject, None, now).await?;
    user.active()?;
    let resource_name = sqlx::query_scalar!(
        "SELECT name FROM resource WHERE id = $1::text::uuid",
        row.resource
    )
    .fetch_one(&mut *tx)
    .await?;
    // Any valid right of the user on the account will do, the one of the grant
    // may have been replaced since (a longer one); none: `ACC-E006`.
    let allowed = allowed(
        &mut tx,
        policies,
        pool,
        subject,
        &resource_name,
        &row.account,
        Some(group),
        protocol,
        (
            functions_of(checked.claims.rights),
            if transfers(checked.claims.rights) {
                file_reach(checked.claims.max_file_mib)
            } else {
                0
            },
        ),
        // Where the access was asked from: the grant says nothing of it.
        policy::origin_of(row.client_addr.as_deref().unwrap_or_default()),
        now,
    )
    .await
    .and_then(Allowed::by_an_agent)
    .and_then(|allowed| keeps_functions(allowed, &checked))?;
    let web = web_site(&allowed.target, row.web_token, apps, &checked)?;
    // Computed again now: no longer than the grant (its row and its
    // claims), than the right used (its maximum and its end), nor than the
    // login session.
    let max_session_secs = session_secs(
        &[
            u64::try_from(row.max_session_secs).unwrap_or(0),
            u64::from(checked.claims.max_session_secs),
            u64::from(allowed.max_session_secs),
        ],
        login_expires.saturating_sub(now),
    );
    let session = consume(&mut tx, jti, agent, now, max_session_secs).await?;
    // The user of the grant, verified with the keys of the core, is the
    // actor; the agent that presented it is in `agent_id`.
    let event = Event::new(
        EventKind::AccessSessionOpened,
        Outcome::Success,
        ActorKind::User,
        subject.to_string(),
    )
    .uuid(field::AGENT_ID, agent.to_bytes())
    .uuid(field::ACCESS_SESSION, session.to_bytes())
    .bytes(field::JTI, jti)
    .uuid(field::USER_ID, subject.to_bytes())
    .uuid(field::LOGIN_SESSION, login.to_bytes())
    .uuid(field::RESOURCE_ID, allowed.resource.to_bytes())
    .text(field::PROTOCOL, protocol.as_str())
    .text(field::ACCOUNT, truncate(&row.account))
    .text(field::HOST, truncate(&allowed.host))
    .u64(field::PORT, u64::from(allowed.port))
    .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
    .text(
        field::FUNCTIONS,
        functions_of(checked.claims.rights).label(),
    );
    let event = with_file_limit(allowed.record(event), checked.claims.max_file_mib);
    let event = with_supervision(event, checked.claims.rights);
    // What `ostena audit reconcile` expects a release of the vault for.
    let event = if allowed.custody == Custody::Local {
        event
    } else {
        event.text(field::CUSTODY, allowed.custody.as_str())
    };
    let event = match &allowed.target {
        Target::Rdp {
            remote_app: Some(app),
            ..
        } => event.text(field::REMOTE_APP, truncate(&app.program)),
        target if is_isolated(target) => event.bool(field::ISOLATED, true),
        _ => event,
    };
    // Granting, last statement before the commit.
    let appended = audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| Refusal::new("CORE-E010", e.to_string()))?;
    let opening = Opening::of(
        (&row.channel, allowed.custody == Custody::Vault),
        (row.desktop_width, row.desktop_height),
        login,
        resource_name,
    );
    let mut params = session_params(
        request_id,
        session,
        allowed,
        max_session_secs,
        row.account,
        opening,
        (web, assertions),
    );
    if let CoreMessage::SessionParams {
        vault: true,
        vault_grant,
        ..
    } = &mut params
        && hybrid
    {
        *vault_grant = shown_to_vault(authority, grant, &checked)?;
    }
    Ok(Opened {
        session,
        params,
        appended,
    })
}

/// What the opening of a grant row sends beyond the target: the size of
/// the desktop of an RDP grant (ADR-0019), the login session a grant of a
/// native channel is bound to (ADR-0028, ADR-0029) and the name of the
/// resource.
struct Opening {
    desktop: (Option<i32>, Option<i32>),
    login_session: Option<String>,
    resource: String,
}

impl Opening {
    /// The agent checks the binding of a grant of a native channel itself
    /// (the direct door of RDP, the native VNC listener), and the vault
    /// checks the one of every grant: they need the login session.
    fn of(
        (channel, vault): (&str, bool),
        desktop: (Option<i32>, Option<i32>),
        login: Uuid,
        resource: String,
    ) -> Self {
        let native = [
            AccessChannel::RdpDirect,
            AccessChannel::RdpFile,
            AccessChannel::VncNative,
        ]
        .iter()
        .any(|c| c.as_str() == channel);
        Self {
            desktop,
            login_session: (native || vault).then(|| login.to_string()),
            resource,
        }
    }
}

/// The session parameters of an opened session (ADR-0008): the pinned host
/// key for SSH, the RDP part for RDP (ADR-0019), the VNC part for VNC
/// (ADR-0029), the web part for a web application (ADR-0030).
#[allow(clippy::too_many_lines, reason = "one arm per protocol")]
fn session_params(
    request_id: u64,
    session: Uuid,
    allowed: Allowed,
    max_session_secs: u32,
    account: String,
    opening: Opening,
    (web, assertions): (Option<(String, AppsSite)>, Option<&str>),
) -> CoreMessage {
    match allowed.target {
        // Never here: refused by `by_an_agent`.
        Target::Federated => CoreMessage::SessionRefused {
            request_id,
            code: WEB_NOT_CONFIGURED.to_owned(),
            message: label(WEB_NOT_CONFIGURED).to_owned(),
        },
        // The agent pins the entry origin of the application; the engine
        // pins each origin again at its first use.
        Target::Web(w) => {
            let entry = w
                .origins
                .first()
                .and_then(|o| ostena_webproxy::AppOrigin::parse(o).ok());
            let (host, port) = entry.map_or_else(
                || (allowed.host.clone(), allowed.port),
                |o| (o.host().to_string(), o.port()),
            );
            let (site, apps) = web.unwrap_or_else(|| {
                (
                    String::new(),
                    AppsSite {
                        domain: String::new(),
                        port: 443,
                    },
                )
            });
            CoreMessage::SessionParams {
                request_id,
                session_id: session.to_string(),
                protocol: SessionProtocol::Web,
                host,
                port,
                max_session_secs,
                account: None,
                target_p256_public: None,
                rdp: None,
                login_session: opening.login_session,
                web: Some(
                    WebTargetParams {
                        account,
                        site,
                        apps_domain: apps.domain,
                        public_port: apps.port,
                        origins: w.origins,
                        spki_sha256: w.spki_sha256.iter().flatten().map(|p| hex(*p)).collect(),
                        tls12: w.tls12,
                        paths: w.paths,
                        auth: w.auth,
                        isolated: w.mode == WebMode::Isolated,
                        assertion_url: allowed
                            .assertion
                            .zip(assertions)
                            .map(|(path, portal)| format!("{portal}{path}")),
                    }
                    .to_value(),
                ),
                vnc: None,
                vault: allowed.custody == Custody::Vault,
                vault_grant: None,
            }
        }
        Target::Ssh { host_p256_public } => CoreMessage::SessionParams {
            request_id,
            session_id: session.to_string(),
            protocol: SessionProtocol::Ssh,
            host: allowed.host,
            port: allowed.port,
            max_session_secs,
            account: Some(account),
            target_p256_public: Some(URL_SAFE_NO_PAD.encode(host_p256_public)),
            rdp: None,
            login_session: opening.login_session,
            web: None,
            vnc: None,
            vault: allowed.custody == Custody::Vault,
            vault_grant: None,
        },
        // The account and the target travel in the RDP part, which the
        // driver of the Windows agent reads (ADR-0019); never a secret.
        Target::Rdp {
            target_name,
            certificate_sha256,
            mode,
            farm,
            remote_app,
            target_ends_sessions,
        } => CoreMessage::SessionParams {
            request_id,
            session_id: session.to_string(),
            protocol: SessionProtocol::Rdp,
            host: allowed.host,
            port: allowed.port,
            max_session_secs,
            account: None,
            target_p256_public: None,
            rdp: Some(
                RdpTargetParams {
                    account,
                    target_name,
                    certificate_sha256: certificate_sha256.map(hex),
                    mode,
                    width: desktop_side(opening.desktop.0),
                    height: desktop_side(opening.desktop.1),
                    farm,
                    laps: allowed.custody == Custody::Laps,
                    remote_app,
                    target_ends_sessions,
                }
                .to_value(),
            ),
            login_session: opening.login_session,
            web: None,
            vnc: None,
            vault: allowed.custody == Custody::Vault,
            vault_grant: None,
        },
        // The account names the secret the agent reads itself; the resource
        // is the name a native client may type (ADR-0029).
        Target::Vnc(v) => CoreMessage::SessionParams {
            request_id,
            session_id: session.to_string(),
            protocol: SessionProtocol::Vnc,
            host: allowed.host,
            port: allowed.port,
            max_session_secs,
            account: None,
            target_p256_public: None,
            rdp: None,
            login_session: opening.login_session,
            web: None,
            vnc: Some(
                VncTargetParams {
                    account,
                    resource: opening.resource,
                    security: v.security,
                    target_name: v.target_name,
                    certificate_sha256: v.certificate_sha256.map(hex),
                    legacy: v.legacy,
                    credentials: v.credentials,
                }
                .to_value(),
            ),
            vault: allowed.custody == Custody::Vault,
            vault_grant: None,
        },
    }
}

/// Lower-case hexadecimal.
fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A side of the desktop of an RDP grant: the database bounds it (200 to
/// 8192), the agent checks it again.
fn desktop_side(side: Option<i32>) -> u16 {
    side.and_then(|s| u16::try_from(s).ok()).unwrap_or(0)
}

/// The report of the agent on a session that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closing<'a> {
    /// Why.
    pub reason: &'a str,
    /// Bytes sent to the target.
    pub bytes_to_target: u64,
    /// Bytes received from the target.
    pub bytes_from_target: u64,
    /// When, Unix seconds.
    pub closed_at: u64,
    /// The host of the farm it was redirected to and lived on (ADR-0042).
    pub redirected_to: Option<&'a str>,
}

/// Records the end of `session` of `agent` as `closing` tells it (never before
/// its opening: the report of the agent may come late, from its queue) and
/// appends its `access.session_closed` record in the same transaction, so that
/// the caller acknowledges the report only once the record is durable. Returns
/// the record, or `None` for a session unknown to this agent or already
/// closed.
///
/// A host the session was redirected to is recorded with whether it is a
/// declared member of the farm of the resource. The agent follows no other:
/// `false` tells a member removed while the session was open, or an agent
/// that cannot be trusted.
///
/// # Errors
///
/// [`CoreError::Database`], or those of [`audit::append`]: the session is then
/// still open, and the agent sends its report again.
pub async fn close_session(
    pool: &PgPool,
    agent: Uuid,
    session: Uuid,
    closing: Closing<'_>,
) -> Result<Option<Appended>, CoreError> {
    let Closing {
        reason,
        bytes_to_target,
        bytes_from_target,
        closed_at,
        redirected_to,
    } = closing;
    let reason: String = truncate(reason).chars().take(128).collect();
    let mut tx = pool.begin().await?;
    let found = sqlx::query!(
        "UPDATE access_session SET closed_at = GREATEST(opened_at, $3), close_reason = $4,
                bytes_to_target = $5, bytes_from_target = $6,
                target_free_at = (SELECT $7::bigint FROM access_grant g
                                  JOIN resource r ON r.id = g.resource_id
                                  WHERE g.jti = access_session.jti AND g.protocol = 'rdp'
                                    AND r.rdp_target_ends_sessions)
         WHERE id = $1::text::uuid AND agent_id = $2::text::uuid AND closed_at IS NULL",
        session.to_string(),
        agent.to_string(),
        i64_of(closed_at),
        reason,
        i64_of(bytes_to_target),
        i64_of(bytes_from_target),
        // From the clock of the core, when it learns it: a late report holds
        // the account longer, never less.
        target_hold::free_at(&reason, unix_now()),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if found == 0 {
        return Ok(None);
    }
    let event = Event::new(
        EventKind::AccessSessionClosed,
        Outcome::Success,
        ActorKind::Agent,
        agent.to_string(),
    )
    .uuid(field::AGENT_ID, agent.to_bytes())
    .uuid(field::ACCESS_SESSION, session.to_bytes())
    .text(field::REASON, reason)
    .u64(field::BYTES_TO_TARGET, bytes_to_target)
    .u64(field::BYTES_FROM_TARGET, bytes_from_target);
    let event = match redirected_to {
        None => event,
        Some(host) => {
            let declared = crate::inventory::is_member_of_session(&mut tx, session, host).await?;
            if !declared {
                tracing::warn!(
                    event = "access.session_redirected_undeclared",
                    agent = %agent,
                    session = %session,
                    host = %truncate(host),
                    "session redirigée vers un hôte qui n'est pas membre déclaré de la ferme"
                );
            }
            event
                .text(field::REDIRECTED_TO, truncate(host))
                .bool(field::REDIRECTED_TO_DECLARED, declared)
        }
    };
    let appended = audit::append(&mut tx, event).await?;
    tx.commit().await?;
    Ok(Some(appended))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_a_label_and_the_message_hides_the_reason() {
        for code in [
            LOGIN_UNKNOWN,
            LOGIN_EXPIRED,
            LOGIN_REVOKED,
            LOGIN_MISMATCH,
            USER_INACTIVE,
            NO_RIGHT,
            SSH_DISABLED,
            GRANT_UNKNOWN,
            RATE_LIMITED,
            FUNCTIONS_REDUCED,
            NO_AGENT,
            GATEWAY_GRANT,
            AGENT_REFUSED,
            RESOURCE_UNKNOWN,
            OTHER_GROUP,
            ACCOUNT_UNKNOWN,
            HOST_KEY_MISSING,
            NO_HOST_NAME,
            SUPERVISED_ONLY,
            SUPERVISION_NEEDED,
        ] {
            assert_ne!(label(code), "accès refusé", "{code}");
        }
        let refusal = Refusal::new(NO_RIGHT, "aucun droit de 1234 sur root@srv");
        let message = refusal.to_message(7);
        message.validate().unwrap();
        let CoreMessage::SessionRefused {
            request_id,
            code,
            message,
        } = message
        else {
            panic!("pas un refus");
        };
        assert_eq!((request_id, code.as_str()), (7, NO_RIGHT));
        assert!(!message.contains("root@srv"));
    }

    #[test]
    fn the_session_length_is_the_smallest_limit() {
        assert_eq!(session_secs(&[3600, 1800, 900], 7200), 900);
        assert_eq!(session_secs(&[3600], 120), 120);
        assert_eq!(session_secs(&[3600, 0], 120), 1);
        assert_eq!(session_secs(&[u64::MAX], u64::MAX), u32::MAX);
    }

    #[test]
    fn jti_is_read_from_the_grant() {
        let (key, _) = ostena_crypto::p256::SigningKey::generate().unwrap();
        let issuer = ostena_grant::Issuer::new(key);
        let claims = Claims {
            subject: SubjectId::from_bytes([1; 16]),
            resource: ResourceId::from_bytes([2; 16]),
            audience: GatewayGroupId::from_bytes([3; 16]),
            protocol: Protocol::Ssh,
            rights: Rights::NONE,
            max_session_secs: 60,
            max_file_mib: None,
            binding: Binding::of([4; 16], "root"),
        };
        let (content, signed) = issuer.issue_grant(&claims, 1_800_000_000).unwrap();
        assert_eq!(jti_of(&signed.to_text()), Some(content.jti.to_bytes()));
        assert_eq!(jti_of("pas un grant"), None);
    }
}
