//! The static route table of the web listener (ADR-0020, § 2).
//!
//! [`ROUTES`] is at once the router and the list that the tests walk: the
//! enumeration test checks every refusal on every route, and the `OpenAPI`
//! test checks that `api/openapi.json` describes exactly these routes. A
//! path is made of fixed segments and typed parameters (`{id}`, a
//! canonical UUID), never a wildcard.

use hyper::Method;
use ostena_common::api::administration::Permission;
use ostena_common::api::review::MAX_DECISION_BODY;
use ostena_tunnel::Uuid;

use crate::federation::listener::ServerRoute;
use crate::federation::saml::{SAML_METADATA_PATH, SAML_METADATA_RSA_PATH, SAML_SSO_PATH};
use crate::federation::{AUTHORIZE_PATH, DISCOVERY_PATH, KEYS_PATH, TOKEN_PATH, USERINFO_PATH};

/// The methods of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `GET`, never an effect, but for the return of a provider
    /// (`/api/v1/sso/oidc/callback`), which the provider sends as a
    /// navigation.
    Get,
    /// `POST`.
    Post,
    /// `DELETE`.
    Delete,
}

impl Verb {
    /// The HTTP method.
    pub fn method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Delete => Method::DELETE,
        }
    }

    /// Lower-case name, as in `OpenAPI`.
    pub const fn openapi(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Delete => "delete",
        }
    }
}

/// Who may call a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Anyone: a closed list, checked by the tests.
    Public,
    /// A valid browser session.
    Session,
    /// A valid browser session whose user holds one of these permissions
    /// (ADR-0057).
    May(&'static [Permission]),
}

/// The administration of the people (`/api/v1/admin/users`,
/// `/api/v1/admin/user-groups`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeopleRoute {
    /// The people.
    List,
    /// A person.
    Page,
    /// Where they may go.
    Accesses,
    /// Invites a person: a new account and its link.
    Invite,
    /// A new link for a person.
    Renew,
    /// Disables a person.
    Disable,
    /// Enables a person again.
    Enable,
    /// Says all that a person may administer.
    Administration,
    /// What may limit it.
    Scopes,
    /// The groups.
    Groups,
    /// A group and its members.
    Group,
    /// Creates a group.
    NewGroup,
    /// Puts a person into a group.
    AddMember,
    /// Takes a person out of a group.
    RemoveMember,
}

/// The administration of the rights (`/api/v1/admin/rights`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RightsRoute {
    /// Who may go where.
    List,
    /// The same, gathered.
    Map,
    /// Those in place between some people and some accounts.
    InPlace,
    /// What a right may be made of.
    Choices,
    /// Gives a right, or puts it in the place of another one.
    Give,
    /// Takes a right back.
    TakeBack,
    /// What the decision point answers about a person and a destination.
    Check,
}

/// The security page (`/api/v1/security`, ADR-0060).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityRoute {
    /// How things stand, in numbers.
    State,
    /// The people or the destinations that a question may be about.
    Choices,
    /// Who had access to what at a past instant.
    Past,
}

/// The accounts of the vault (`/api/v1/vault/accounts`, ADR-0059).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultRoute {
    /// Those it keeps, and where they stand.
    List,
    /// The same, counted.
    Summary,
    /// One of them, and who saw its password.
    Account,
    /// Orders to change their passwords.
    Change,
}

/// The administration of the destinations (`/api/v1/admin/destinations`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationsRoute {
    /// The destinations, the disabled ones included.
    List,
    /// One of them, and what changes it.
    Page,
    /// Which names are taken.
    Known,
    /// The groups of accounts.
    Groups,
    /// One of them, and some of its accounts.
    Group,
    /// Creates one, with its accounts.
    Create,
    /// Has the gateways of a group try a target.
    Test,
    /// Replaces what one is.
    Change,
    /// Nobody opens it any more.
    Disable,
    /// It serves again.
    Enable,
    /// Deletes one that never served.
    Delete,
    /// Disables or enables one of its accounts.
    AccountState,
    /// Who keeps the password of one of its accounts (ADR-0055).
    Custody,
    /// The RDS farm behind one (ADR-0068).
    Farm,
    /// Sets the load balancing information of its farm.
    FarmInfo,
    /// Declares a host of its farm.
    FarmMember,
    /// Removes a host of its farm.
    FarmMemberDelete,
}

/// What the requests require (`/api/v1/admin/requirements`, ADR-0068).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequirementsRoute {
    /// What applies, and to what.
    List,
    /// Sets what applies to one scope.
    Set,
}

/// The machines of the directories (`/api/v1/admin/discovery`, ADR-0067).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryRoute {
    /// The directories, and what was read of each.
    Sources,
    /// Reads one now.
    Read,
    /// The machines that match.
    Machines,
}

/// The alerts outside the portal (`/api/v1/admin/alerts`, ADR-0066).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertsRoute {
    /// The destinations and how their last messages went.
    List,
    /// Creates one.
    Create,
    /// Sets one.
    Change,
    /// Sends it a trial message.
    Test,
    /// Deletes it.
    Delete,
}

/// The administration of the gateways (`/api/v1/admin/gateways`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewaysRoute {
    /// The groups, their machines and how they are linked now.
    List,
    /// What the command of a new machine is made of.
    Setup,
    /// Creates a group.
    Create,
    /// Its name and its SSH names.
    Names,
    /// What it may reach.
    Scope,
    /// A token for one new machine.
    Token,
    /// The name to read of a machine.
    NameMachine,
    /// Revokes a machine.
    RevokeMachine,
    /// Starts the deposit of a signed file of update (ADR-0063).
    Deposit,
    /// A piece of it.
    Piece,
    /// All of it was sent.
    Deposited,
    /// Orders the update of machines.
    Update,
    /// Withdraws orders that have not left.
    CancelUpdate,
}

/// What a route does; the dispatch is a `match` on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    /// The root of the portal.
    Portal,
    /// `204`, no body.
    Health,
    /// A CSP violation report, logged at a limited rate.
    CspReport,
    /// Opens a browser session (name, password, TOTP).
    Login,
    /// The current session.
    WhoAmI,
    /// Closes the current session.
    Logout,
    /// Both factors again: a new cookie value.
    Reauthenticate,
    /// Opens a browser session with a Kerberos ticket (`Negotiate`) and a
    /// TOTP code.
    Negotiate,
    /// The `OpenAPI` document.
    OpenApi,
    /// The open login sessions.
    ListLoginSessions,
    /// Revokes a login session.
    RevokeLoginSession,
    /// Decides an access and issues a grant for the browser gateway.
    Access,
    /// The WebSocket of the browser gateway.
    Gateway,
    /// The identity providers of the login page.
    Providers,
    /// The information notice of the login page (`[core.notice]`).
    Notice,
    /// Starts a login at an OIDC provider.
    OidcStart,
    /// The return of an OIDC provider.
    OidcCallback,
    /// Starts a login at a SAML provider.
    SamlStart,
    /// The assertion consumer service (HTTP-POST binding).
    SamlAcs,
    /// A logout message posted by a SAML provider.
    SamlLogout,
    /// The return of the browser from the logout of a SAML provider.
    SamlLogoutReturn,
    /// A back-channel logout sent by an OIDC provider.
    BackchannelLogout,
    /// The second factor of a session opened by a provider.
    SecondFactor,
    /// A session opened by a provider authenticates again there.
    SsoReauthenticate,
    /// The options of a WebAuthn assertion, its challenge bound to the
    /// browser.
    WebAuthnChallenge,
    /// The options of a WebAuthn registration.
    WebAuthnCreation,
    /// Registers a WebAuthn authenticator.
    WebAuthnRegister,
    /// The WebAuthn authenticators of the user.
    WebAuthnList,
    /// Removes a WebAuthn authenticator.
    WebAuthnDisable,
    /// The pending device authorization of a user code.
    DeviceLookup,
    /// Approves or denies a device authorization.
    DeviceDecision,
    /// The catalogue of the accesses of the user.
    Catalog,
    /// The sessions of the user.
    AccessSessions,
    /// The sealed recording of a session, for the player (ADR-0023).
    Recording,
    /// The sessions of every user, for the audit role (plan M3, R8).
    AuditSessions,
    /// `POST /api/v1/audit/journal` (ADR-0055): the audit chain, to read.
    Journal,
    /// `POST /api/v1/search` (ADR-0046).
    Search,
    /// `POST /api/v1/invitation` (ADR-0052): what the holder of a link has
    /// to choose.
    Invitation,
    /// `POST /api/v1/invitation/accept`: the factors chosen, then a login.
    AcceptInvitation,
    /// The people and their groups, for the role `admin` (ADR-0052).
    People(PeopleRoute),
    /// The rights, for the role `policy` (ADR-0052).
    Rights(RightsRoute),
    /// The destinations, for the role `admin` (ADR-0054).
    Destinations(DestinationsRoute),
    /// The gateways, for the role `admin` (ADR-0053).
    Gateways(GatewaysRoute),
    /// The machines of the directories (ADR-0067).
    Discovery(DiscoveryRoute),
    /// The alerts outside the portal (ADR-0066).
    Alerts(AlertsRoute),
    /// What the requests require.
    Requirements(RequirementsRoute),
    /// `GET /api/v1/supervision/sessions` (ADR-0045).
    LiveSessions,
    /// `POST /api/v1/supervision/sessions/{id}/cut`.
    CutSession,
    /// `POST /api/v1/supervision/sessions/{id}/message`.
    TellSession,
    /// `POST /api/v1/supervision/sessions/{id}/watch`.
    WatchSession,
    /// `GET /api/v1/supervision/sessions/{id}/watch`.
    WatchedWindow,
    /// `DELETE /api/v1/supervision/sessions/{id}/watch`.
    UnwatchSession,
    /// The request of an application that trusts Ostena, brought by the
    /// browser (ADR-0047).
    FederationAuthorize,
    /// A SAML request of an application (HTTP-Redirect).
    FederationSamlRedirect,
    /// The same (HTTP-POST).
    FederationSamlPost,
    /// The SAML metadata of the core.
    FederationSamlMetadata {
        /// For the applications admitted to RSA.
        rsa: bool,
    },
    /// The answer that the browser posts to a SAML application.
    FederationSamlResponse,
    /// What the server of such an application asks.
    FederationServer(ServerRoute),
    /// What an application asks the person who signed in.
    FederationRequest,
    /// The account the person enters it with.
    FederationAnswer,
    /// The person gives it up.
    FederationDecline,
    /// The minimal inventory, for its administration.
    AdminInventory,
    /// Adds a resource.
    AdminAddResource,
    /// Sets or clears the display name of a resource.
    AdminDisplayName,
    /// Adds an account to a resource.
    AdminAddAccount,
    /// Creates a group of accounts.
    AdminAddAccountGroup,
    /// Adds an account to a group of accounts.
    AdminAddMember,
    /// Removes an account from a group of accounts.
    AdminRemoveMember,
    /// The access requests of the user (ADR-0031, § 8).
    AccessRequests,
    /// Asks for an access out of its window or out of any rule.
    CreateAccessRequest,
    /// Withdraws a pending request of the user.
    CancelAccessRequest,
    /// The pending requests of the others, for the role `policy`.
    Approvals,
    /// Approves a request: an allowing rule for its range.
    Approve,
    /// Denies a request, with a reason.
    Deny,
    /// The emergency accesses of the user (ADR-0039, section 11).
    EmergencyAccesses,
    /// Opens an access at once, without approver.
    OpenEmergency,
    /// Ends an emergency access before its time.
    EndEmergency,
    /// The emergency accesses of the others, for the role `policy`.
    EmergencyReviews,
    /// Reviews an emergency access of someone else.
    ReviewEmergency,
    /// The security page, for who may read the journal (ADR-0060).
    Security(SecurityRoute),
    /// The accounts of the vault, for the role `admin` (ADR-0059).
    Vault(VaultRoute),
    /// The accounts whose password the user may ask to see.
    Requestable,
    /// The requests of the user to see a password (ADR-0038, section 13).
    Checkouts,
    /// Asks to see a password of the vault.
    CreateCheckout,
    /// Gives up such a request.
    CancelCheckout,
    /// Shows the password, once, encrypted to the page.
    ShowCheckout,
    /// The pending requests of the others, for the role `policy`.
    CheckoutApprovals,
    /// Approves the request of someone else.
    ApproveCheckout,
    /// Refuses it, with a reason.
    DenyCheckout,
    /// The access windows (ADR-0031, § 1).
    AdminSchedules,
    /// Creates an access window.
    AdminAddSchedule,
    /// The networks of origin (ADR-0064).
    AdminNetworks,
    /// Creates a network of origin.
    AdminAddNetwork,
    /// The campaigns of review the user decides on (ADR-0040, section 10).
    Reviews,
    /// The rights of a campaign still to decide.
    ReviewRights,
    /// Confirms rights of a campaign.
    ReviewConfirm,
    /// Withdraws rights of a campaign.
    ReviewWithdraw,
    /// Every campaign of review.
    AdminReviews,
    /// Opens a campaign.
    AdminOpenReview,
    /// Puts the deadline of a campaign off.
    AdminExtendReview,
    /// Stops a campaign.
    AdminCancelReview,
    /// The rights suspended, and those unused for long.
    AdminSuspendedRights,
    /// Gives a suspended right back.
    AdminRestoreRight,
}

impl Handler {
    /// Whether it reads the scope of the permission used and keeps to it
    /// (ADR-0057, section 4). Every other one is refused to a permission
    /// limited to a group.
    pub const fn keeps_to_a_scope(self) -> bool {
        matches!(
            self,
            Self::People(
                PeopleRoute::List
                    | PeopleRoute::Page
                    | PeopleRoute::Invite
                    | PeopleRoute::Renew
                    | PeopleRoute::Disable
                    | PeopleRoute::Enable
            ) | Self::Rights(_)
                | Self::Approvals
                | Self::Approve
                | Self::Deny
                | Self::LiveSessions
                | Self::CutSession
                | Self::TellSession
                | Self::WatchSession
                | Self::WatchedWindow
                | Self::UnwatchSession
        )
    }
}

/// One route.
#[derive(Debug, Clone, Copy)]
pub struct Route {
    /// Method.
    pub method: Verb,
    /// Path pattern, as written in the `OpenAPI` document.
    pub path: &'static str,
    /// Who may call it.
    pub access: Access,
    /// The CSRF checks apply to it when its method changes state: only the
    /// CSP reports, sent by the browser itself, the back-channel logouts,
    /// sent by a provider and signed, and the calls of the servers of the
    /// applications, without cookie, are exempt.
    pub csrf: bool,
    /// It needs an authentication of less than five minutes (`WEB-E007`).
    pub fresh: bool,
    /// Largest body.
    pub max_body: usize,
    /// What it does.
    pub handler: Handler,
}

impl Route {
    /// How old the authentication may be, seconds, on a route that needs a
    /// fresh one. An emergency access has no approver, and a password seen
    /// leaves the bastion: a local account gives its factors again for each
    /// one. A session of an identity
    /// source goes through its provider, and keeps the usual time.
    pub const fn fresh_secs(&self, local: bool) -> u64 {
        match self.handler {
            Handler::OpenEmergency | Handler::ShowCheckout if local => EMERGENCY_REAUTH_SECS,
            _ => super::session::REAUTH_SECS,
        }
    }
}

/// Oldest authentication of a local account that opens an emergency access
/// or sees a password of the vault, seconds.
pub const EMERGENCY_REAUTH_SECS: u64 = 120;

const JSON: usize = ostena_common::api::web::MAX_BODY;
const MAX_RELEASE_BODY: usize = ostena_common::api::gateways::MAX_RELEASE_BODY;

const fn route(method: Verb, path: &'static str, access: Access, handler: Handler) -> Route {
    Route {
        method,
        path,
        access,
        csrf: true,
        fresh: false,
        max_body: JSON,
        handler,
    }
}

/// Every route of the web listener.
pub static ROUTES: &[Route] = &[
    route(Verb::Get, "/", Access::Public, Handler::Portal),
    route(Verb::Get, "/api/v1/health", Access::Public, Handler::Health),
    Route {
        csrf: false,
        max_body: ostena_common::api::web::MAX_CSP_REPORT,
        ..route(
            Verb::Post,
            "/api/v1/csp-report",
            Access::Public,
            Handler::CspReport,
        )
    },
    route(
        Verb::Post,
        "/api/v1/session",
        Access::Public,
        Handler::Login,
    ),
    route(
        Verb::Post,
        "/api/v1/session/negotiate",
        Access::Public,
        Handler::Negotiate,
    ),
    route(
        Verb::Get,
        "/api/v1/session",
        Access::Session,
        Handler::WhoAmI,
    ),
    route(
        Verb::Delete,
        "/api/v1/session",
        Access::Session,
        Handler::Logout,
    ),
    route(
        Verb::Post,
        "/api/v1/session/reauthenticate",
        Access::Session,
        Handler::Reauthenticate,
    ),
    route(
        Verb::Get,
        "/api/v1/openapi.json",
        Access::Session,
        Handler::OpenApi,
    ),
    route(
        Verb::Get,
        "/api/v1/login-sessions",
        Access::May(&[Permission::PeopleView]),
        Handler::ListLoginSessions,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Delete,
            "/api/v1/login-sessions/{id}",
            Access::May(&[Permission::PeopleDisable]),
            Handler::RevokeLoginSession,
        )
    },
    route(
        Verb::Post,
        "/api/v1/access",
        Access::Session,
        Handler::Access,
    ),
    route(
        Verb::Get,
        "/api/v1/gateway",
        Access::Session,
        Handler::Gateway,
    ),
    route(
        Verb::Get,
        "/api/v1/sso/providers",
        Access::Public,
        Handler::Providers,
    ),
    route(Verb::Get, "/api/v1/notice", Access::Public, Handler::Notice),
    route(
        Verb::Get,
        "/api/v1/sso/oidc/start",
        Access::Public,
        Handler::OidcStart,
    ),
    route(
        Verb::Get,
        crate::identity::oidc::CALLBACK_PATH,
        Access::Public,
        Handler::OidcCallback,
    ),
    route(
        Verb::Get,
        "/api/v1/sso/saml/start",
        Access::Public,
        Handler::SamlStart,
    ),
    Route {
        csrf: false,
        max_body: super::sso::MAX_SAML_BODY,
        ..route(
            Verb::Post,
            crate::identity::saml::ACS_PATH,
            Access::Public,
            Handler::SamlAcs,
        )
    },
    Route {
        csrf: false,
        max_body: super::sso::MAX_SAML_BODY,
        ..route(
            Verb::Post,
            crate::identity::saml::SLO_PATH,
            Access::Public,
            Handler::SamlLogout,
        )
    },
    route(
        Verb::Get,
        crate::identity::saml::SLO_PATH,
        Access::Public,
        Handler::SamlLogoutReturn,
    ),
    Route {
        csrf: false,
        max_body: super::sso::MAX_LOGOUT_BODY,
        ..route(
            Verb::Post,
            "/api/v1/sso/oidc/backchannel-logout",
            Access::Public,
            Handler::BackchannelLogout,
        )
    },
    route(
        Verb::Post,
        "/api/v1/session/second-factor",
        Access::Session,
        Handler::SecondFactor,
    ),
    route(
        Verb::Post,
        "/api/v1/sso/reauthenticate",
        Access::Session,
        Handler::SsoReauthenticate,
    ),
    route(
        Verb::Post,
        "/api/v1/webauthn/challenge",
        Access::Public,
        Handler::WebAuthnChallenge,
    ),
    route(
        Verb::Get,
        "/api/v1/webauthn/credentials",
        Access::Session,
        Handler::WebAuthnList,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/webauthn/credentials/challenge",
            Access::Session,
            Handler::WebAuthnCreation,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/webauthn/credentials",
            Access::Session,
            Handler::WebAuthnRegister,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Delete,
            "/api/v1/webauthn/credentials/{id}",
            Access::Session,
            Handler::WebAuthnDisable,
        )
    },
    route(
        Verb::Post,
        "/api/v1/device/lookup",
        Access::Session,
        Handler::DeviceLookup,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/device/decision",
            Access::Session,
            Handler::DeviceDecision,
        )
    },
    // Ostena as an identity provider (ADR-0047): `404` without
    // `[core.federation]`. An application only gets something with the code
    // that a person signed in here obtained for it.
    route(
        Verb::Get,
        AUTHORIZE_PATH,
        Access::Public,
        Handler::FederationAuthorize,
    ),
    route(
        Verb::Get,
        DISCOVERY_PATH,
        Access::Public,
        Handler::FederationServer(ServerRoute::Discovery),
    ),
    route(
        Verb::Get,
        KEYS_PATH,
        Access::Public,
        Handler::FederationServer(ServerRoute::Keys),
    ),
    Route {
        csrf: false,
        max_body: ostena_authn::provider::MAX_TOKEN_REQUEST,
        ..route(
            Verb::Post,
            TOKEN_PATH,
            Access::Public,
            Handler::FederationServer(ServerRoute::Token),
        )
    },
    route(
        Verb::Get,
        USERINFO_PATH,
        Access::Public,
        Handler::FederationServer(ServerRoute::UserInfo),
    ),
    Route {
        csrf: false,
        ..route(
            Verb::Post,
            USERINFO_PATH,
            Access::Public,
            Handler::FederationServer(ServerRoute::UserInfo),
        )
    },
    // The same by SAML 2.0: only the browser of the person comes here. A
    // request posted from the application opens nothing by itself.
    route(
        Verb::Get,
        SAML_SSO_PATH,
        Access::Public,
        Handler::FederationSamlRedirect,
    ),
    Route {
        csrf: false,
        max_body: ostena_authn::saml_provider::MAX_FORM,
        ..route(
            Verb::Post,
            SAML_SSO_PATH,
            Access::Public,
            Handler::FederationSamlPost,
        )
    },
    route(
        Verb::Get,
        SAML_METADATA_PATH,
        Access::Public,
        Handler::FederationSamlMetadata { rsa: false },
    ),
    route(
        Verb::Get,
        SAML_METADATA_RSA_PATH,
        Access::Public,
        Handler::FederationSamlMetadata { rsa: true },
    ),
    route(
        Verb::Get,
        "/api/v1/federation/requests/{id}/response",
        Access::Session,
        Handler::FederationSamlResponse,
    ),
    route(
        Verb::Get,
        "/api/v1/federation/requests/{id}",
        Access::Session,
        Handler::FederationRequest,
    ),
    route(
        Verb::Post,
        "/api/v1/federation/requests/{id}",
        Access::Session,
        Handler::FederationAnswer,
    ),
    route(
        Verb::Delete,
        "/api/v1/federation/requests/{id}",
        Access::Session,
        Handler::FederationDecline,
    ),
    route(
        Verb::Get,
        "/api/v1/catalog",
        Access::Session,
        Handler::Catalog,
    ),
    route(
        Verb::Get,
        "/api/v1/access-sessions",
        Access::Session,
        Handler::AccessSessions,
    ),
    // Of a session of the user, or of any session for the audit role: the
    // backend decides, and answers 404 alike for a session it hides.
    route(
        Verb::Get,
        "/api/v1/access-sessions/{id}/recording",
        Access::Session,
        Handler::Recording,
    ),
    // The sessions of every user, whose recordings the audit role replays
    // with a reason (plan M3, R8).
    route(
        Verb::Get,
        "/api/v1/audit/access-sessions",
        Access::May(&[Permission::SessionsReplay]),
        Handler::AuditSessions,
    ),
    // What was done on this core (ADR-0055): a `POST`, so that what is
    // looked for stays out of the addresses.
    route(
        Verb::Post,
        "/api/v1/audit/journal",
        Access::May(&[Permission::JournalRead]),
        Handler::Journal,
    ),
    route(
        Verb::Get,
        "/api/v1/security",
        Access::May(&[Permission::JournalRead]),
        Handler::Security(SecurityRoute::State),
    ),
    route(
        Verb::Get,
        "/api/v1/security/choices",
        Access::May(&[Permission::JournalRead]),
        Handler::Security(SecurityRoute::Choices),
    ),
    // Names people, and is recorded: a `POST`.
    route(
        Verb::Post,
        "/api/v1/security/access-at",
        Access::May(&[Permission::JournalRead]),
        Handler::Security(SecurityRoute::Past),
    ),
    // In the recordings of the user, or of everyone for the audit role with
    // a reason: the backend decides (ADR-0046).
    route(
        Verb::Post,
        "/api/v1/search",
        Access::Session,
        Handler::Search,
    ),
    // The sessions in progress of every user (ADR-0045). A cut only takes
    // away, and is urgent; a message grants nothing: neither asks for a
    // fresh authentication.
    route(
        Verb::Get,
        "/api/v1/supervision/sessions",
        Access::May(&[Permission::SessionsView]),
        Handler::LiveSessions,
    ),
    route(
        Verb::Post,
        "/api/v1/supervision/sessions/{id}/cut",
        Access::May(&[Permission::SessionsCut]),
        Handler::CutSession,
    ),
    route(
        Verb::Post,
        "/api/v1/supervision/sessions/{id}/message",
        Access::May(&[Permission::SessionsMessage]),
        Handler::TellSession,
    ),
    // An observation shows, and lasts: the page asks for what follows until
    // it leaves.
    route(
        Verb::Post,
        "/api/v1/supervision/sessions/{id}/watch",
        Access::May(&[Permission::SessionsObserve]),
        Handler::WatchSession,
    ),
    route(
        Verb::Get,
        "/api/v1/supervision/sessions/{id}/watch",
        Access::May(&[Permission::SessionsObserve]),
        Handler::WatchedWindow,
    ),
    route(
        Verb::Delete,
        "/api/v1/supervision/sessions/{id}/watch",
        Access::May(&[Permission::SessionsObserve]),
        Handler::UnwatchSession,
    ),
    route(
        Verb::Get,
        "/api/v1/admin/inventory",
        Access::May(&[Permission::MachinesView]),
        Handler::AdminInventory,
    ),
    // A change that grants needs an authentication of less than five
    // minutes, as a revocation does; a removal only takes away.
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/resources",
            Access::May(&[Permission::MachinesChange]),
            Handler::AdminAddResource,
        )
    },
    // Granting: it changes what the users read before they choose a target.
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/resource-display-names",
            Access::May(&[Permission::MachinesChange]),
            Handler::AdminDisplayName,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/accounts",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::AdminAddAccount,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/account-groups",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::AdminAddAccountGroup,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/account-group-members",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::AdminAddMember,
        )
    },
    route(
        Verb::Delete,
        "/api/v1/admin/account-group-members",
        Access::May(&[Permission::MachinesAccounts]),
        Handler::AdminRemoveMember,
    ),
    // The link of an invitation (ADR-0052): its token is the proof, and the
    // attempts count with those of the logins.
    route(
        Verb::Post,
        "/api/v1/invitation",
        Access::Public,
        Handler::Invitation,
    ),
    route(
        Verb::Post,
        "/api/v1/invitation/accept",
        Access::Public,
        Handler::AcceptInvitation,
    ),
    // The people (ADR-0052). Taking someone out of a group only takes away.
    route(
        Verb::Get,
        "/api/v1/admin/users",
        Access::May(&[Permission::PeopleView]),
        Handler::People(PeopleRoute::List),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/users",
            Access::May(&[Permission::PeopleInvite]),
            Handler::People(PeopleRoute::Invite),
        )
    },
    route(
        Verb::Get,
        "/api/v1/admin/users/{id}",
        Access::May(&[Permission::PeopleView]),
        Handler::People(PeopleRoute::Page),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/users/{id}/invitation",
            Access::May(&[Permission::PeopleUnlock]),
            Handler::People(PeopleRoute::Renew),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/users/{id}/disable",
            Access::May(&[Permission::PeopleDisable]),
            Handler::People(PeopleRoute::Disable),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/users/{id}/enable",
            Access::May(&[Permission::PeopleDisable]),
            Handler::People(PeopleRoute::Enable),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/users/{id}/administration",
            Access::May(&[Permission::RolesGive]),
            Handler::People(PeopleRoute::Administration),
        )
    },
    route(
        Verb::Get,
        "/api/v1/admin/users/{id}/accesses",
        Access::May(&[Permission::PeopleView]),
        Handler::People(PeopleRoute::Accesses),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/scopes",
        Access::May(&[Permission::RolesGive]),
        Handler::People(PeopleRoute::Scopes),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/user-groups",
        Access::May(&[Permission::PeopleView]),
        Handler::People(PeopleRoute::Groups),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/user-groups",
            Access::May(&[Permission::GroupsChange]),
            Handler::People(PeopleRoute::NewGroup),
        )
    },
    route(
        Verb::Get,
        "/api/v1/admin/user-groups/{id}",
        Access::May(&[Permission::PeopleView]),
        Handler::People(PeopleRoute::Group),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/user-groups/{id}/members",
            Access::May(&[Permission::GroupsChange]),
            Handler::People(PeopleRoute::AddMember),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/user-groups/{id}/members/remove",
        Access::May(&[Permission::GroupsChange]),
        Handler::People(PeopleRoute::RemoveMember),
    ),
    // The rights (ADR-0052, section 5): the role `policy`. Taking one back
    // only takes away; a question changes nothing.
    route(
        Verb::Get,
        "/api/v1/admin/rights",
        Access::May(&[Permission::AccessesView]),
        Handler::Rights(RightsRoute::List),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/rights/map",
        Access::May(&[Permission::AccessesView]),
        Handler::Rights(RightsRoute::Map),
    ),
    route(
        Verb::Post,
        "/api/v1/admin/rights/in-place",
        Access::May(&[Permission::AccessesView]),
        Handler::Rights(RightsRoute::InPlace),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/rights/choices",
        Access::May(&[Permission::AccessesView]),
        Handler::Rights(RightsRoute::Choices),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/rights",
            Access::May(&[Permission::AccessesGive]),
            Handler::Rights(RightsRoute::Give),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/rights/check",
        Access::May(&[Permission::AccessesView]),
        Handler::Rights(RightsRoute::Check),
    ),
    route(
        Verb::Post,
        "/api/v1/admin/rights/{id}/revoke",
        Access::May(&[Permission::AccessesWithdraw]),
        Handler::Rights(RightsRoute::TakeBack),
    ),
    // The destinations (ADR-0054): what grants or changes where people go
    // asks for a fresh authentication; what only takes away does not.
    route(
        Verb::Get,
        "/api/v1/admin/destinations",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::List),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/destinations/{id}",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::Page),
    ),
    route(
        Verb::Post,
        "/api/v1/admin/destinations/known",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::Known),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/account-groups",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::Groups),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/account-groups/{id}",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::Group),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::Create),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/destinations/test",
        Access::May(&[Permission::MachinesChange]),
        Handler::Destinations(DestinationsRoute::Test),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::Change),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/destinations/{id}/disable",
        Access::May(&[Permission::MachinesChange]),
        Handler::Destinations(DestinationsRoute::Disable),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/enable",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::Enable),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/delete",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::Delete),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/accounts/state",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::Destinations(DestinationsRoute::AccountState),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/accounts/custody",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::Destinations(DestinationsRoute::Custody),
        )
    },
    // The RDS farm behind one (ADR-0068). Removing a host only takes away.
    route(
        Verb::Get,
        "/api/v1/admin/destinations/{id}/farm",
        Access::May(&[Permission::MachinesView]),
        Handler::Destinations(DestinationsRoute::Farm),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/farm",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::FarmInfo),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/destinations/{id}/farm/members",
            Access::May(&[Permission::MachinesChange]),
            Handler::Destinations(DestinationsRoute::FarmMember),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/destinations/{id}/farm/members/delete",
        Access::May(&[Permission::MachinesChange]),
        Handler::Destinations(DestinationsRoute::FarmMemberDelete),
    ),
    // The gateways (ADR-0053): the role `admin`. Revoking only takes away;
    // the name of a machine is only read.
    route(
        Verb::Get,
        "/api/v1/admin/gateways",
        Access::May(&[Permission::GatewaysManage, Permission::MachinesView]),
        Handler::Gateways(GatewaysRoute::List),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/gateways/setup",
        Access::May(&[Permission::GatewaysManage]),
        Handler::Gateways(GatewaysRoute::Setup),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateways",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Create),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateways/{id}/names",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Names),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateways/{id}/scope",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Scope),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateways/{id}/tokens",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Token),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/gateway-machines/{id}/name",
        Access::May(&[Permission::GatewaysManage]),
        Handler::Gateways(GatewaysRoute::NameMachine),
    ),
    route(
        Verb::Post,
        "/api/v1/admin/gateway-machines/{id}/revoke",
        Access::May(&[Permission::GatewaysManage]),
        Handler::Gateways(GatewaysRoute::RevokeMachine),
    ),
    // The updates of the machines (ADR-0063). The pieces follow a deposit
    // that needed a fresh authentication, by the same person: a slow link
    // may take longer than that. Withdrawing only takes away.
    Route {
        fresh: true,
        max_body: MAX_RELEASE_BODY,
        ..route(
            Verb::Post,
            "/api/v1/admin/agent-release",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Deposit),
        )
    },
    Route {
        max_body: MAX_RELEASE_BODY,
        ..route(
            Verb::Post,
            "/api/v1/admin/agent-release/{id}/pieces",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Piece),
        )
    },
    route(
        Verb::Post,
        "/api/v1/admin/agent-release/{id}/complete",
        Access::May(&[Permission::GatewaysManage]),
        Handler::Gateways(GatewaysRoute::Deposited),
    ),
    Route {
        fresh: true,
        max_body: MAX_RELEASE_BODY,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateway-updates",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::Update),
        )
    },
    Route {
        max_body: MAX_RELEASE_BODY,
        ..route(
            Verb::Post,
            "/api/v1/admin/gateway-updates/cancel",
            Access::May(&[Permission::GatewaysManage]),
            Handler::Gateways(GatewaysRoute::CancelUpdate),
        )
    },
    // The machines of the directories (ADR-0067): read, never written.
    route(
        Verb::Get,
        "/api/v1/admin/discovery",
        Access::May(&[Permission::MachinesChange]),
        Handler::Discovery(DiscoveryRoute::Sources),
    ),
    route(
        Verb::Post,
        "/api/v1/admin/discovery",
        Access::May(&[Permission::MachinesChange]),
        Handler::Discovery(DiscoveryRoute::Read),
    ),
    route(
        Verb::Get,
        "/api/v1/admin/discovery/machines",
        Access::May(&[Permission::MachinesChange]),
        Handler::Discovery(DiscoveryRoute::Machines),
    ),
    // What the requests require and which sessions are watched (ADR-0068): a
    // change may ask for less than before.
    route(
        Verb::Get,
        "/api/v1/admin/requirements",
        Access::May(&[Permission::RequirementsManage]),
        Handler::Requirements(RequirementsRoute::List),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/requirements",
            Access::May(&[Permission::RequirementsManage]),
            Handler::Requirements(RequirementsRoute::Set),
        )
    },
    // The alerts outside the portal (ADR-0066). They tell another system
    // what waits here: a fresh authentication for all that says where.
    route(
        Verb::Get,
        "/api/v1/admin/alerts",
        Access::May(&[Permission::AlertsManage]),
        Handler::Alerts(AlertsRoute::List),
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/alerts",
            Access::May(&[Permission::AlertsManage]),
            Handler::Alerts(AlertsRoute::Create),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/alerts/{id}",
            Access::May(&[Permission::AlertsManage]),
            Handler::Alerts(AlertsRoute::Change),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/alerts/{id}/test",
            Access::May(&[Permission::AlertsManage]),
            Handler::Alerts(AlertsRoute::Test),
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/alerts/{id}/delete",
            Access::May(&[Permission::AlertsManage]),
            Handler::Alerts(AlertsRoute::Delete),
        )
    },
    // Access requests (ADR-0031, § 8): any user asks and withdraws; the
    // role `policy` decides, never on its own request (checked by the
    // backend). An approval grants: fresh authentication, as any change
    // that grants; a denial only refuses.
    route(
        Verb::Get,
        "/api/v1/access-requests",
        Access::Session,
        Handler::AccessRequests,
    ),
    route(
        Verb::Post,
        "/api/v1/access-requests",
        Access::Session,
        Handler::CreateAccessRequest,
    ),
    route(
        Verb::Post,
        "/api/v1/access-requests/{id}/cancel",
        Access::Session,
        Handler::CancelAccessRequest,
    ),
    route(
        Verb::Get,
        "/api/v1/approvals",
        Access::May(&[Permission::RequestsAnswer]),
        Handler::Approvals,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/approvals/{id}/approve",
            Access::May(&[Permission::RequestsAnswer]),
            Handler::Approve,
        )
    },
    route(
        Verb::Post,
        "/api/v1/approvals/{id}/deny",
        Access::May(&[Permission::RequestsAnswer]),
        Handler::Deny,
    ),
    // Emergency accesses (ADR-0039, section 11): whoever a rule covers opens
    // one, with a fresh authentication ([`Route::fresh_secs`]); the role
    // `policy` reviews it, never its own (checked by the backend). An end
    // only takes away.
    route(
        Verb::Get,
        "/api/v1/emergency-accesses",
        Access::Session,
        Handler::EmergencyAccesses,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/emergency-accesses",
            Access::Session,
            Handler::OpenEmergency,
        )
    },
    route(
        Verb::Post,
        "/api/v1/emergency-accesses/{id}/end",
        Access::Session,
        Handler::EndEmergency,
    ),
    route(
        Verb::Get,
        "/api/v1/emergency-reviews",
        Access::May(&[Permission::EmergencyReview]),
        Handler::EmergencyReviews,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/emergency-reviews/{id}",
            Access::May(&[Permission::EmergencyReview]),
            Handler::ReviewEmergency,
        )
    },
    // The vault (ADR-0038, section 13): whoever may use an account asks to
    // see its password, someone else approves (checked by the backend), and
    // the envelope that comes back opens in the page alone.
    route(
        Verb::Get,
        "/api/v1/vault/accounts",
        Access::May(&[Permission::VaultView]),
        Handler::Vault(VaultRoute::List),
    ),
    route(
        Verb::Get,
        "/api/v1/vault/summary",
        Access::May(&[Permission::VaultView]),
        Handler::Vault(VaultRoute::Summary),
    ),
    route(
        Verb::Get,
        "/api/v1/vault/accounts/{id}",
        Access::May(&[Permission::VaultView]),
        Handler::Vault(VaultRoute::Account),
    ),
    // The vault does it with its own rules; the core only asks (ADR-0059).
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/vault/accounts/change",
            Access::May(&[Permission::MachinesAccounts]),
            Handler::Vault(VaultRoute::Change),
        )
    },
    route(
        Verb::Get,
        "/api/v1/vault/requestable",
        Access::Session,
        Handler::Requestable,
    ),
    route(
        Verb::Get,
        "/api/v1/vault/checkouts",
        Access::Session,
        Handler::Checkouts,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/vault/checkouts",
            Access::Session,
            Handler::CreateCheckout,
        )
    },
    route(
        Verb::Post,
        "/api/v1/vault/checkouts/{id}/cancel",
        Access::Session,
        Handler::CancelCheckout,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/vault/checkouts/{id}/show",
            Access::Session,
            Handler::ShowCheckout,
        )
    },
    route(
        Verb::Get,
        "/api/v1/vault/checkout-approvals",
        Access::May(&[Permission::PasswordsApprove]),
        Handler::CheckoutApprovals,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/vault/checkout-approvals/{id}/approve",
            Access::May(&[Permission::PasswordsApprove]),
            Handler::ApproveCheckout,
        )
    },
    route(
        Verb::Post,
        "/api/v1/vault/checkout-approvals/{id}/deny",
        Access::May(&[Permission::PasswordsApprove]),
        Handler::DenyCheckout,
    ),
    route(
        Verb::Get,
        "/api/v1/admin/schedules",
        Access::May(&[Permission::AccessesView]),
        Handler::AdminSchedules,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/schedules",
            Access::May(&[Permission::AccessesGive]),
            Handler::AdminAddSchedule,
        )
    },
    route(
        Verb::Get,
        "/api/v1/admin/networks",
        Access::May(&[Permission::AccessesView]),
        Handler::AdminNetworks,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/networks",
            Access::May(&[Permission::AccessesGive]),
            Handler::AdminAddNetwork,
        )
    },
    // The review of the rights (ADR-0040, section 10): the role `policy`
    // decides, never on its own rights (checked by the backend); the role
    // `admin` opens the campaigns and gives the suspended rights back. A
    // confirmation keeps an access: fresh authentication, as a change that
    // grants. A withdrawal only takes away. Putting a deadline off, or
    // stopping a campaign, keeps rights nobody confirmed.
    route(
        Verb::Get,
        "/api/v1/reviews",
        Access::May(&[Permission::ReviewsAnswer]),
        Handler::Reviews,
    ),
    Route {
        max_body: MAX_DECISION_BODY,
        ..route(
            Verb::Post,
            "/api/v1/reviews/{id}/withdraw",
            Access::May(&[Permission::ReviewsAnswer]),
            Handler::ReviewWithdraw,
        )
    },
    Route {
        fresh: true,
        max_body: MAX_DECISION_BODY,
        ..route(
            Verb::Post,
            "/api/v1/reviews/{id}/confirm",
            Access::May(&[Permission::ReviewsAnswer]),
            Handler::ReviewConfirm,
        )
    },
    route(
        Verb::Get,
        "/api/v1/reviews/{id}/rights",
        Access::May(&[Permission::ReviewsAnswer]),
        Handler::ReviewRights,
    ),
    route(
        Verb::Get,
        "/api/v1/admin/reviews",
        Access::May(&[Permission::ReviewsLaunch]),
        Handler::AdminReviews,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/reviews",
            Access::May(&[Permission::ReviewsLaunch]),
            Handler::AdminOpenReview,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/reviews/{id}/extend",
            Access::May(&[Permission::ReviewsLaunch]),
            Handler::AdminExtendReview,
        )
    },
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/reviews/{id}/cancel",
            Access::May(&[Permission::ReviewsLaunch]),
            Handler::AdminCancelReview,
        )
    },
    route(
        Verb::Get,
        "/api/v1/admin/suspended-rights",
        Access::May(&[Permission::ReviewsLaunch]),
        Handler::AdminSuspendedRights,
    ),
    Route {
        fresh: true,
        ..route(
            Verb::Post,
            "/api/v1/admin/suspended-rights/restore",
            Access::May(&[Permission::ReviewsLaunch]),
            Handler::AdminRestoreRight,
        )
    },
];

/// The typed parameters of a matched path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Params {
    /// `{id}`.
    pub id: Option<Uuid>,
}

/// Matches `path` against `pattern`.
fn matches(pattern: &str, path: &str) -> Option<Params> {
    let mut params = Params::default();
    let mut want = pattern.split('/');
    let mut got = path.split('/');
    loop {
        match (want.next(), got.next()) {
            (None, None) => return Some(params),
            (Some("{id}"), Some(segment)) => {
                // Canonical form only: one spelling per resource.
                if !ostena_common::api::login::is_uuid(segment) {
                    return None;
                }
                params.id = Some(Uuid::parse(segment)?);
            }
            (Some(a), Some(b)) if a == b => {}
            _ => return None,
        }
    }
}

/// The route of `method` and `path`, with its parameters. `HEAD` is never
/// routed: the API has no use for it.
pub fn find(method: &Method, path: &str) -> Option<(&'static Route, Params)> {
    ROUTES
        .iter()
        .filter(|r| r.method.method() == *method)
        .find_map(|r| matches(r.path, path).map(|p| (r, p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An emergency access and a password shown ask for more than the other
    /// actions, and only of the accounts whose factors the core holds.
    #[test]
    fn an_emergency_needs_a_very_recent_authentication() {
        for route in ROUTES {
            let usual = super::super::session::REAUTH_SECS;
            let strict = [Handler::OpenEmergency, Handler::ShowCheckout];
            let expected = if strict.contains(&route.handler) {
                assert!(route.fresh);
                EMERGENCY_REAUTH_SECS
            } else {
                usual
            };
            assert_eq!(route.fresh_secs(true), expected, "{}", route.path);
            assert_eq!(route.fresh_secs(false), usual, "{}", route.path);
        }
        const { assert!(EMERGENCY_REAUTH_SECS < super::super::session::REAUTH_SECS) };
        let opening = find(&Method::POST, "/api/v1/emergency-accesses").unwrap().0;
        assert!(opening.fresh);
    }

    #[test]
    fn paths_are_matched_exactly() {
        let id = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";
        let (route, params) =
            find(&Method::DELETE, &format!("/api/v1/login-sessions/{id}")).unwrap();
        assert_eq!(route.handler, Handler::RevokeLoginSession);
        assert_eq!(params.id, Uuid::parse(id));
        for path in [
            "/api/v1/login-sessions/0B8F4C1E-7A52-4D0E-9F3B-2C6D1A9E8F70",
            "/api/v1/login-sessions/x",
            "/api/v1/login-sessions/",
            "/api/v1/login-sessions",
        ] {
            assert!(find(&Method::DELETE, path).is_none(), "{path}");
        }
        for path in [
            "/api/v1/session/",
            "/api/v1//session",
            "/api/v1/session/x",
            "/API/v1/session",
        ] {
            assert!(find(&Method::GET, path).is_none(), "{path}");
        }
        assert!(find(&Method::PUT, "/api/v1/session").is_none());
        assert!(find(&Method::HEAD, "/api/v1/health").is_none());
        assert_eq!(find(&Method::GET, "/").unwrap().0.handler, Handler::Portal);
    }

    #[test]
    fn the_table_is_sound() {
        for (i, r) in ROUTES.iter().enumerate() {
            assert!(r.path.starts_with('/'), "{}", r.path);
            // No two routes for one method and path.
            assert!(
                !ROUTES[..i]
                    .iter()
                    .any(|o| o.method == r.method && o.path == r.path),
                "{:?} {}",
                r.method,
                r.path
            );
            // The CSRF exemption is a closed list. The servers of the
            // applications prove themselves by a secret or a token, never
            // by the cookie of a browser.
            assert!(
                r.csrf
                    || matches!(
                        r.handler,
                        Handler::CspReport
                            | Handler::BackchannelLogout
                            | Handler::SamlAcs
                            | Handler::SamlLogout
                            | Handler::FederationSamlPost
                            | Handler::FederationServer(ServerRoute::Token | ServerRoute::UserInfo)
                    ),
                "{}",
                r.path
            );
            // A fresh authentication only makes sense with a session.
            assert!(!r.fresh || r.access != Access::Public, "{}", r.path);
            // Every route but the portal root is under /api/v1, and the
            // discovery document, whose address is that of the standard.
            assert!(
                r.path == "/" || r.path == DISCOVERY_PATH || r.path.starts_with("/api/v1/"),
                "{}",
                r.path
            );
        }
    }
}
