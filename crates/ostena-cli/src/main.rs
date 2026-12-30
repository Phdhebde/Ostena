//! Entry point of the single `ostena` binary.
//!
//! Roles are enabled at installation time; subcommands are added as lots
//! deliver them.

#![forbid(unsafe_code)]

mod agent;
mod agent_update;
mod agent_vault;
#[cfg(target_os = "linux")]
mod appliance;
mod audit;
mod audit_read;
mod audit_reconcile;
mod audit_siem;
mod backup;
#[cfg(target_os = "linux")]
mod backup_db;
mod ca;
mod control;
#[cfg(target_os = "linux")]
mod core;
#[cfg(target_os = "linux")]
mod core_credential;
#[cfg(target_os = "linux")]
mod core_epochs;
#[cfg(target_os = "linux")]
mod core_inventory;
mod core_link;
mod core_term;
#[cfg(target_os = "linux")]
mod core_vault;
#[cfg(any(target_os = "linux", all(windows, feature = "rdp")))]
mod directory_tls;
mod enroll;
#[cfg(any(all(windows, feature = "rdp"), all(test, target_os = "linux")))]
mod entra;
#[cfg(target_os = "linux")]
mod federation;
mod invitation;
mod keyset_state;
#[cfg(any(all(windows, feature = "rdp"), all(test, target_os = "linux")))]
mod laps;
#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
mod listener_cert;
mod login;
mod metrics;
#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
mod native_grace;
#[cfg(all(windows, feature = "rdp"))]
mod native_rdp;
#[cfg(feature = "vnc")]
mod native_vnc;
#[cfg(target_os = "linux")]
mod pair;
#[cfg(feature = "ssh")]
mod probe;
#[cfg(any(all(windows, feature = "rdp"), test))]
mod rd_gateway;
mod rdp_secret;
mod release;
#[cfg(target_os = "linux")]
mod review;
#[cfg(target_os = "linux")]
mod scim;
mod sessions;
mod setup;
#[cfg(feature = "ssh")]
mod ssh;
#[cfg(target_os = "linux")]
mod update;
#[cfg(target_os = "linux")]
mod update_pair;
#[cfg(any(all(windows, feature = "rdp"), all(test, target_os = "linux")))]
mod upstream_gateway;
#[cfg(target_os = "linux")]
mod vault;
#[cfg(target_os = "linux")]
mod vault_checkout;
#[cfg(target_os = "linux")]
mod vault_peer;
#[cfg(target_os = "linux")]
mod vault_rotation;
#[cfg(target_os = "linux")]
mod vault_ssh_ca;
#[cfg(target_os = "linux")]
mod vault_targets;
#[cfg(feature = "vnc")]
mod vnc_recording;
#[cfg(feature = "web")]
mod web_apps;
#[cfg(all(target_os = "linux", feature = "web"))]
mod web_isolated;
#[cfg(all(windows, feature = "rdp"))]
mod web_rdp;
#[cfg(feature = "ssh")]
mod web_ssh;
#[cfg(feature = "vnc")]
mod web_vnc;
#[cfg(all(target_os = "linux", feature = "web"))]
mod webiso;
#[cfg(target_os = "linux")]
mod witness;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use ostena_common::config::LoggingConfig;
use ostena_crypto::release_key::KeyUse;

/// Ostena administration bastion.
#[derive(Debug, Parser)]
#[command(name = "ostena", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Gateway agent operations.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// The console of the appliance (Linux): its menu, and what it runs.
    #[cfg(target_os = "linux")]
    Appliance {
        #[command(subcommand)]
        command: appliance::ApplianceCommand,
    },
    /// Audit chain: offline verification of an export (any workstation),
    /// keyed hash of a login name (audit role).
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Encrypted backups: recovery key, opening of a backup, check of an
    /// audit chain after a restoration (offline workstation).
    Backup {
        #[command(subcommand)]
        command: backup::BackupCommand,
    },
    /// Root ceremony and certification of the core keys (offline workstation).
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Signed manifests of the deliverables: sign them, verify them offline.
    Release {
        #[command(subcommand)]
        command: ReleaseCommand,
    },
    /// Update from an offline bundle (Linux), checked against the release
    /// keys pinned on this machine before anything is installed.
    #[cfg(target_os = "linux")]
    Update {
        #[command(subcommand)]
        command: update::UpdateCommand,
    },
    /// The core (Linux): run it, migrate its database, administer the agents.
    #[cfg(target_os = "linux")]
    Core {
        #[command(subcommand)]
        command: CoreCommand,
    },
    /// The vault (Linux, on a machine of its own): run it, open it, keep the
    /// secrets of the targets.
    #[cfg(target_os = "linux")]
    Vault {
        #[command(subcommand)]
        command: vault::VaultCommand,
    },
    /// The relay between the two nodes of a pair (Linux): run it. The pair
    /// itself is administered by `ostena core pair`.
    #[cfg(target_os = "linux")]
    Pair {
        #[command(subcommand)]
        command: pair::PairCommand,
    },
    /// Isolated browser of the web applications, beside an agent (Linux).
    #[cfg(all(target_os = "linux", feature = "web"))]
    Webiso {
        #[command(subcommand)]
        command: webiso::WebisoCommand,
    },
    /// Automatic failover of a pair, decided by a third machine (Linux).
    #[cfg(target_os = "linux")]
    Witness {
        #[command(subcommand)]
        command: witness::WitnessCommand,
    },
    /// Open a session on the bastion: password, TOTP code, then an SSH
    /// certificate for the session in ~/.ostena (administrator workstation).
    Login(LoginArgs),
    /// Close the session on the core, then delete its key and certificate.
    Logout {
        /// The directory of the session files, ~/.ostena by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Client configuration from the open session (administrator
    /// workstation).
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

/// `ostena config`.
#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Write `Host` aliases for the SSH accesses held now (`~/.ostena/ssh_hosts`,
    /// included by the fragment of `ostena login`).
    Ssh {
        /// The directory of the session files, ~/.ostena by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

/// `ostena login`.
#[derive(Debug, clap::Args)]
#[allow(clippy::struct_excessive_bools, reason = "independent flags of clap")]
struct LoginArgs {
    /// The core, host:port (port 8445 if left out). Remembered. The two
    /// nodes of a pair, separated by a comma, are tried in order.
    #[arg(long)]
    core: Option<String>,
    /// The root certificate to pin (root.pem given by the administrator).
    #[arg(long)]
    root: Option<PathBuf>,
    /// The user name. Remembered.
    #[arg(long)]
    user: Option<String>,
    /// Session length in hours, from 1 to 8 (the core may give less).
    #[arg(long)]
    hours: Option<u64>,
    /// The directory of the session files, ~/.ostena by default.
    #[arg(long)]
    dir: Option<PathBuf>,
    /// Accept another root than the pinned one.
    #[arg(long)]
    replace_root: bool,
    /// Add the Include line of the fragment at the top of ~/.ssh/config.
    #[arg(long)]
    install_include: bool,
    /// Read the password, then the TOTP code, from standard input, one
    /// line each (scripts).
    #[arg(long, conflicts_with = "device")]
    stdin: bool,
    /// Confirm the login in the portal with a code shown here (RFC 8628),
    /// instead of typing the password and the TOTP code: for the users who
    /// sign in to the portal with Kerberos.
    #[arg(long)]
    device: bool,
}

impl From<LoginArgs> for login::Options {
    fn from(a: LoginArgs) -> Self {
        Self {
            core: a.core,
            root: a.root,
            user: a.user,
            hours: a.hours,
            dir: a.dir,
            replace_root: a.replace_root,
            install_include: a.install_include,
            factors: if a.device {
                login::Factors::Device
            } else if a.stdin {
                login::Factors::Stdin
            } else {
                login::Factors::Prompt
            },
        }
    }
}

/// Configuration of the core written by the `ostena-core` package
/// (ADR-0032): distinct from the agent's, so that both run on one node.
#[cfg(target_os = "linux")]
const CORE_CONFIG: &str = "/etc/ostena/core.toml";
/// Configuration of a core installed by hand (core-installation.md), which
/// is also the agent's path.
#[cfg(target_os = "linux")]
const CORE_CONFIG_LEGACY: &str = "/etc/ostena/ostena.toml";

/// Default `--config` of the core commands: [`CORE_CONFIG`] when it exists,
/// otherwise [`CORE_CONFIG_LEGACY`].
#[cfg(target_os = "linux")]
fn core_config() -> PathBuf {
    core_config_in(
        std::path::Path::new(CORE_CONFIG),
        std::path::Path::new(CORE_CONFIG_LEGACY),
    )
}

#[cfg(target_os = "linux")]
fn core_config_in(packaged: &std::path::Path, legacy: &std::path::Path) -> PathBuf {
    if packaged.exists() {
        packaged.to_path_buf()
    } else {
        legacy.to_path_buf()
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreDbCommand {
    /// Create the roles (schema owner, service role and the two login roles
    /// of the configuration) and the database owned by the schema owner; take
    /// over what an M1 installation left to the service account. Run as
    /// the PostgreSQL superuser (sudo -u postgres). Idempotent.
    Init {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// The role allowed to create roles and databases, authenticated
        /// as the configuration says (peer on the socket in production).
        #[arg(long, default_value = "postgres")]
        superuser: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreCommand {
    /// Encrypted backups of the database (ADR-0043).
    Backup {
        #[command(subcommand)]
        command: backup_db::DbBackupCommand,
    },
    /// Run the core (in the foreground, or as started by systemd): check
    /// that the schema is the one of this binary, then serve the tunnel and
    /// enrolment listeners. Connects as `user`, with the service role.
    Run {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Apply the embedded migrations, or only check them (exit code 1 if
    /// some are pending). Connects as `migration_user`, with the role
    /// of the schema owner (run it under the administration account).
    Migrate {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Check only, change nothing.
        #[arg(long, conflicts_with = "revert_to")]
        check: bool,
        /// Take the schema back to this version with the down migrations
        /// (before an older binary is reinstalled).
        #[arg(long, value_name = "VERSION")]
        revert_to: Option<i64>,
    },
    /// The database: create its roles and the database itself.
    Db {
        #[command(subcommand)]
        command: CoreDbCommand,
    },
    /// The other node of a pair (ADR-0041): prepare PostgreSQL, state,
    /// go on without a lost standby, carry the shared keys. No automatic
    /// failover, and no command that promotes a standby yet.
    Pair {
        #[command(subcommand)]
        command: pair::CorePairCommand,
    },
    /// The vault of this core: pairing, state.
    Vault {
        #[command(subcommand)]
        command: core_vault::CoreVaultCommand,
    },
    /// Administer the agents (the running core applies changes at once).
    Agent {
        #[command(subcommand)]
        command: CoreAgentCommand,
    },
    /// The SCIM clients of the identity providers (`[core.scim]`): create,
    /// list, new token, revoke, admit a departure in number.
    Scim {
        #[command(subcommand)]
        command: scim::ScimCommand,
    },
    /// The web applications that trust Ostena as their identity provider
    /// (`[core.federation]`): declare, list, new secret, remove.
    Federation {
        #[command(subcommand)]
        command: federation::FederationCommand,
    },
    /// The audit chain: export, last head, online verification, break
    /// acknowledgement.
    Audit {
        #[command(subcommand)]
        command: CoreAuditCommand,
    },
    /// Gateway groups: SSH host names and scope policy pushed to their
    /// agents.
    Group {
        #[command(subcommand)]
        command: CoreGroupCommand,
    },
    /// Users of the bastion.
    User {
        #[command(subcommand)]
        command: CoreUserCommand,
    },
    /// Resources (targets) and their pinned SSH host key.
    Resource {
        #[command(subcommand)]
        command: CoreResourceCommand,
    },
    /// Accounts on the resources.
    Account {
        #[command(subcommand)]
        command: CoreAccountCommand,
    },
    /// Rights: user, account, until a date.
    Right {
        #[command(subcommand)]
        command: CoreRightCommand,
    },
    /// Access rules: users or groups, accounts or groups of accounts,
    /// allowing or refusing (ADR-0022).
    Rule {
        #[command(subcommand)]
        command: CoreRuleCommand,
    },
    /// Campaigns of review of the rights (ADR-0040): open, follow, put off,
    /// stop. The rights are confirmed or withdrawn in the portal only, by
    /// the role `policy`.
    Review {
        #[command(subcommand)]
        command: review::ReviewCommand,
    },
    /// Rights suspended for one person, by a review or for want of use:
    /// list, restore.
    SuspendedRight {
        #[command(subcommand)]
        command: review::SuspendedCommand,
    },
    /// Groups of target accounts (ADR-0022).
    AccountGroup {
        #[command(subcommand)]
        command: CoreAccountGroupCommand,
    },
    /// Access windows of the allowing rules: days and ranges of local
    /// time in an IANA time zone (ADR-0031).
    Schedule {
        #[command(subcommand)]
        command: CoreScheduleCommand,
    },
    /// Networks of origin that the rules name (ADR-0064).
    Network {
        #[command(subcommand)]
        command: CoreNetworkCommand,
    },
    /// Access requests of the portal and their decisions (ADR-0031): they
    /// are asked and decided in the portal only, by a second account with
    /// the role `policy`.
    AccessRequest {
        #[command(subcommand)]
        command: CoreAccessRequestCommand,
    },
    /// What the access requests require (ADR-0039): one or two approvals
    /// by different people, a ticket number. The strictest setting that
    /// applies to the account wins.
    Approval {
        #[command(subcommand)]
        command: CoreApprovalCommand,
    },
    /// Whose sessions need a supervisor who watches them (ADR-0045): nothing
    /// typed reaches the target while nobody does, and the native clients
    /// are refused. The sessions in progress are not changed.
    Supervision {
        #[command(subcommand)]
        command: CoreSupervisionCommand,
    },
    /// Emergency accesses and their reviews (ADR-0039): they are opened,
    /// ended and reviewed in the portal only.
    Emergency {
        #[command(subcommand)]
        command: CoreEmergencyCommand,
    },
    /// Login sessions (`ostena login`).
    Login {
        #[command(subcommand)]
        command: CoreLoginCommand,
    },
    /// Retention (ADR-0033): litigation holds, which keep a session and
    /// its recording out of the purge.
    Retention {
        #[command(subcommand)]
        command: CoreRetentionCommand,
    },
    /// Dry run of the access decision.
    Access {
        #[command(subcommand)]
        command: CoreAccessCommand,
    },
    /// The portal embedded in this binary: checks every embedded file
    /// against its SHA-256, then prints the digest of the manifest
    /// (`SHA256SUMS`) and the manifest itself, to compare with a rebuild of
    /// the portal from the sources (ADR-0020). Exit code 1 without a
    /// portal or if a file differs.
    PortalManifest,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreGroupCommand {
    /// Create a gateway group; prints its identifier.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Name, `[a-z0-9][a-z0-9._-]{0,62}`.
        name: String,
        /// The UUID its agents were enrolled with (`agent token --group`).
        #[arg(long)]
        id: Option<String>,
        /// SSH host name users type after the last `@` (repeatable, at most
        /// 16): principals of the host certificates of its agents.
        #[arg(long = "host-name")]
        host_names: Vec<String>,
    },
    /// Replace the SSH host names of a group.
    HostNames {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Group name.
        name: String,
        /// SSH host name (repeatable; none removes them all).
        #[arg(long = "host-name")]
        host_names: Vec<String>,
    },
    /// Set the scope policy of a group from a TOML file (the fields of a
    /// `[[scope.policies]]` entry); it is compiled as in production first.
    Policy {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Group name.
        name: String,
        /// The policy file.
        file: PathBuf,
    },
    /// List the groups.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreUserCommand {
    /// Create a user; prints its identifier.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name, `[a-z0-9][a-z0-9._-]{0,63}`.
        name: String,
        /// Display name.
        #[arg(long)]
        display_name: String,
    },
    /// List the users.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Disable a user, revoke their login sessions and delete their
    /// factors (password, TOTP, `WebAuthn` keys): there is no way back.
    Disable {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
    },
    /// Erase a disabled user now, without waiting for
    /// `core.retention.accounts_days` (ADR-0033): names, identifiers,
    /// roles, rights. Needs the command MAC key of the core.
    Erase {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
        /// Why (required, 10 to 256 characters). Not kept: the audit chain
        /// has its length and keyed hash only.
        #[arg(long)]
        reason: String,
    },
    /// Set the password of a user (typed twice without echo); clears the
    /// lockout.
    SetPassword {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
        /// Read the password from standard input, one line (scripts).
        #[arg(long)]
        stdin: bool,
    },
    /// Generate a new TOTP secret, pending and shown once; with --confirm,
    /// activate it with a code of the application. Needs the TOTP key of the core.
    TotpEnroll {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
        /// Activate the pending secret with a code of the application.
        #[arg(long)]
        confirm: bool,
        /// Read the code from standard input, one line (scripts).
        #[arg(long, requires = "confirm")]
        stdin: bool,
    },
    /// Remove the TOTP secret of a user: login refused until a new
    /// enrolment is confirmed.
    TotpReset {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
    },
    /// Clear the failed logins and the lockout of a user.
    Unlock {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
    },
    /// Give a role to a user: `admin`, `policy`, `audit` or `supervisor`
    /// (the last two are advised against with the first two, ADR-0022).
    RoleGrant {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
        /// Role.
        role: String,
        /// Give it although it is incompatible with another role of the
        /// user: the core then starts in production, and the audit chain
        /// keeps the choice (ADR-0052).
        #[arg(long)]
        despite_advice: bool,
        /// Give this permission of the role alone (ADR-0057); may be
        /// repeated. By default, the whole role.
        #[arg(long = "permission", value_name = "PERMISSION")]
        permissions: Vec<String>,
        /// Limit it to this group: of people for `admin`, of accounts for
        /// `policy` and `supervisor`.
        #[arg(long, value_name = "GROUP", requires = "permissions")]
        scope: Option<String>,
        /// Take it back by itself after this many days.
        #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: Option<u32>,
    },
    /// Take a role of the portal from a user.
    RoleRevoke {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        name: String,
        /// Role: `admin`.
        role: String,
    },
}

/// The web application flags of `ostena core resource add`.
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
struct WebArgs {
    /// Origin of a web application, `https://host[:port]` (ADR-0030):
    /// repeat for each allowed origin, the first being the entry point.
    #[arg(id = "web_origin", long = "web-origin")]
    origin: Vec<String>,
    /// SHA-256 of the `SubjectPublicKeyInfo` of each origin, lower-case
    /// hex, in the order of `--web-origin` (pinned validation); none
    /// when the agents validate by PKI (`agent.web.ca_bundle`).
    #[arg(long = "web-spki-sha256", requires = "web_origin")]
    spki_sha256: Vec<String>,
    /// Allowed path prefix of the web application; repeat; none: every
    /// path.
    #[arg(long = "web-path", requires = "web_origin")]
    path: Vec<String>,
    /// Admit TLS 1.2 towards this web application (accepted deviation,
    /// logged at every session).
    #[arg(long = "web-tls12", requires = "web_origin")]
    tls12: bool,
    /// `proxy` (mode 1, default) or `isolated` (mode 3: the isolated
    /// browser of a Debian agent, without account secret).
    #[arg(long = "web-mode", requires = "web_origin", default_value = "proxy")]
    mode: String,
    /// Authentication of the agent to the web application: `none`
    /// (default), `basic`, `header` or `form`; the secret is the one of
    /// the account, read by the agent (`agent.web.accounts_dir`).
    #[arg(long = "web-auth", requires = "web_origin", default_value = "none")]
    auth: String,
    /// Parameters of `--web-auth`, in order: `header`: name, then prefix
    /// (may be empty); `form`: login path, user field, password field.
    #[arg(long = "web-auth-param", requires = "web_origin")]
    auth_param: Vec<String>,
    /// With `--web-auth form`: the agent reads the login page first and
    /// sends its hidden fields too (anti-CSRF token that changes at every
    /// display).
    #[arg(long = "web-form-hidden-fields", requires = "web_origin")]
    form_hidden_fields: bool,
}

/// The VNC flags of `ostena core resource add` (ADR-0029).
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
struct VncArgs {
    /// VNC port of the target (5900 usually): the target is served by VNC
    /// through the agents of the group.
    #[arg(id = "vnc_port", long = "vnc-port")]
    port: Option<u16>,
    /// `vencrypt` (VeNCrypt X.509 only, TLS 1.3, default) or `legacy`
    /// (the types of `--vnc-legacy` only, an accepted deviation logged at
    /// every session).
    #[arg(
        id = "vnc_security",
        long = "vnc-security",
        requires = "vnc_port",
        default_value = "vencrypt"
    )]
    security: String,
    /// DNS name of the VeNCrypt target, checked in its certificate.
    #[arg(id = "vnc_name", long = "vnc-name", requires = "vnc_port")]
    name: Option<String>,
    /// SHA-256 of the DER certificate of the VeNCrypt target, lower-case
    /// hex (pinned validation); none when the agents validate by PKI
    /// (`agent.vnc.pki_ca_bundle`).
    #[arg(
        id = "vnc_certificate_sha256",
        long = "vnc-certificate-sha256",
        requires = "vnc_port"
    )]
    certificate_sha256: Option<String>,
    /// A legacy type declared for the target: `ard`, `vnc_auth`, `none`,
    /// `plain`; repeat. Legacy security only.
    #[arg(id = "vnc_legacy", long = "vnc-legacy", requires = "vnc_port")]
    legacy: Vec<String>,
    /// What the agent plays: `none`, `password` (the secret of the
    /// account) or `account` (its name and secret).
    #[arg(
        id = "vnc_credentials",
        long = "vnc-credentials",
        requires = "vnc_port",
        default_value = "password"
    )]
    credentials: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreResourceCommand {
    /// Add a resource reached through a gateway group; prints its
    /// identifier.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Name users type, `[a-z0-9][a-z0-9.-]{0,62}`.
        name: String,
        /// Target host (name or address).
        #[arg(long)]
        host: String,
        /// Target port.
        #[arg(long, default_value_t = 22)]
        port: u16,
        /// Gateway group name.
        #[arg(long)]
        group: String,
        /// The `ssh_host_ecdsa_key.pub` file of the target: its pinned host
        /// key. Required unless the target is served by RDP or VNC or is a
        /// web application only.
        #[arg(long, required_unless_present_any = ["rdp_port", "web_origin", "vnc_port"])]
        host_key: Option<PathBuf>,
        /// RDP port of the target (3389 usually): the target is served by
        /// RDP through the Windows agents of the group (ADR-0019).
        #[arg(long)]
        rdp_port: Option<u16>,
        /// DNS name of the RDP target (Kerberos, TLS name, closing of the
        /// Windows sessions).
        #[arg(long, requires = "rdp_port")]
        rdp_name: Option<String>,
        /// SHA-256 of the DER certificate of the RDP target, lower-case hex
        /// (pinned validation); none when the agents validate by PKI.
        #[arg(long, requires = "rdp_port")]
        rdp_certificate_sha256: Option<String>,
        /// RDP authentication: `restricted_admin` (no password reaches the
        /// target), `delegation`, or `entra` for a machine joined to Entra ID
        /// (the user signs in, in the portal only; ADR-0049).
        #[arg(long, requires = "rdp_port", default_value = "restricted_admin")]
        rdp_mode: String,
        /// The settings of a web application (ADR-0030).
        #[command(flatten)]
        web: Box<WebArgs>,
        /// The VNC settings (ADR-0029).
        #[command(flatten)]
        vnc: Box<VncArgs>,
    },
    /// List the resources and their accounts.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Set the IANA time zone of a resource, for the windows that follow
    /// the target (ADR-0031); without a zone, clear it.
    TimeZone {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        name: String,
        /// IANA time zone, e.g. `America/New_York`.
        zone: Option<String>,
    },
    /// Set the display name of a resource, shown by the portal in place of
    /// its name; without one, clear it.
    DisplayName {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        name: String,
        /// 1 to 64 characters, e.g. `Base de production`.
        display_name: Option<String>,
    },
    /// Set the application an RDP resource opens instead of the desktop
    /// (ADR-0048); without a program, the whole desktop again.
    RemoteApp {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        resource: String,
        /// `||alias` of an application published on the target, or its path
        /// there.
        program: Option<String>,
        /// Its arguments, as one text; never a secret.
        #[arg(long, requires = "program", allow_hyphen_values = true)]
        arguments: Option<String>,
    },
    /// Say who ends the Windows sessions of an RDP resource (ADR-0026,
    /// section 8): `ostena`, the default, or `windows`, by the policy of the
    /// target, where the agent cannot.
    SessionEnd {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        resource: String,
        /// `ostena` or `windows`.
        by: SessionEnder,
    },
    /// Disable a resource (ADR-0054): nobody opens it any more, its
    /// sessions end; its rights stay.
    Disable {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        name: String,
    },
    /// Have a disabled resource serve again.
    Enable {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        name: String,
    },
    /// Delete a resource that never served and that nothing names, with its
    /// accounts; disable the others.
    Delete {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        name: String,
    },
    /// The RDS farm behind an RDP resource (ADR-0042): the hosts its
    /// Connection Broker may send the sessions to.
    Farm {
        #[command(subcommand)]
        command: CoreFarmCommand,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreFarmCommand {
    /// Declare a host of the farm, on the RDP port of the resource.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name: the entry point of the farm.
        resource: String,
        /// DNS name of the host, as in its certificate.
        member: String,
        /// SHA-256 of its DER certificate, lower-case hex; required when
        /// the certificate of the resource is pinned.
        #[arg(long)]
        certificate_sha256: Option<String>,
        /// The host is already declared: replace its fingerprint.
        #[arg(long)]
        replace: bool,
    },
    /// Remove a host of the farm; with the last one, the load balancing
    /// information goes too. The sessions open on it continue.
    Remove {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        resource: String,
        /// DNS name of the host.
        member: String,
    },
    /// List the farms and their hosts.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Only the farm of this resource.
        resource: Option<String>,
    },
    /// Set the load balancing information presented to the broker (the
    /// `loadbalanceinfo` line of a `.rdp` file); without one, clear it.
    LoadBalanceInfo {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        resource: String,
        /// 1 to 238 printable ASCII characters, e.g.
        /// `tsv://MS Terminal Services Plugin.1.Admins`.
        info: Option<String>,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAccountCommand {
    /// Add an account to a resource; prints its identifier.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        #[arg(long)]
        resource: String,
        /// Account on the target.
        name: String,
    },
    /// Disable an account of a resource (ADR-0054): nobody opens it any
    /// more, its sessions end.
    Disable {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        #[arg(long)]
        resource: String,
        /// Account on the target.
        name: String,
    },
    /// Have a disabled account of a resource serve again.
    Enable {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        #[arg(long)]
        resource: String,
        /// Account on the target.
        name: String,
    },
    /// Say who keeps the password of an account: the gateways, in a file of
    /// their own, or the vault. From the next session on, without fallback
    /// from one to the other (ADR-0038).
    Source {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Resource name.
        #[arg(long)]
        resource: String,
        /// Account on the target.
        name: String,
        /// `local`, `vault` or `laps`.
        source: SecretSourceArg,
    },
}

/// Who ends the Windows sessions of an RDP resource.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SessionEnder {
    /// The agent, at the end of each session and before the next one.
    Ostena,
    /// The target, by its own policy.
    Windows,
}

/// Who keeps the password of a target account.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SecretSourceArg {
    /// The gateways.
    Local,
    /// The vault.
    Vault,
    /// Windows LAPS, read by the gateways at each session (ADR-0049).
    Laps,
}

#[cfg(target_os = "linux")]
impl From<SecretSourceArg> for ostena_core::inventory::Custody {
    fn from(arg: SecretSourceArg) -> Self {
        match arg {
            SecretSourceArg::Local => Self::Local,
            SecretSourceArg::Vault => Self::Vault,
            SecretSourceArg::Laps => Self::Laps,
        }
    }
}

/// `ostena core right grant`.
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
struct RightGrant {
    /// Configuration file.
    #[arg(long, default_value_os_t = core_config())]
    config: PathBuf,
    /// Login name.
    #[arg(long)]
    user: String,
    /// Resource name.
    #[arg(long)]
    resource: String,
    /// Account on the resource.
    #[arg(long)]
    account: String,
    /// Validity in days, 1 to 366 (required).
    #[arg(long)]
    days: u64,
    /// Longest session in minutes, 1 to 720.
    #[arg(long, default_value_t = 60)]
    max_session_mins: u32,
    /// A function beyond the terminal and the commands, none by default:
    /// transfer (sftp, scp, rsync), port-forwarding (`-L`, `-R`, `-W`,
    /// `ProxyJump`), agent-forwarding, x11-forwarding. A right is for SSH:
    /// see `rule create` for the desktops and the web. Repeatable.
    #[arg(long = "allow", value_name = "FUNCTION")]
    allow: Vec<String>,
    /// Largest file transferred each way, in whole MiB, 1 to 65535; no
    /// limit by default. Goes with a function that transfers files; `rsync`
    /// is refused under a limit.
    #[arg(long, value_name = "MIB")]
    max_file_mib: Option<std::num::NonZeroU16>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreRightCommand {
    /// Grant a user SSH access to an account, for a number of days;
    /// prints the right identifier.
    Grant(RightGrant),
    /// List the rights.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Revoke a right: no new grant under it.
    Revoke {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Right identifier (UUID).
        right: String,
    },
}

/// `ostena core rule create`.
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mutually exclusive flags of clap"
)]
struct RuleCreate {
    /// Configuration file.
    #[arg(long, default_value_os_t = core_config())]
    config: PathBuf,
    /// One user (login name).
    #[arg(
        long,
        conflicts_with = "user_group",
        required_unless_present = "user_group"
    )]
    user: Option<String>,
    /// The members of a group of users.
    #[arg(long)]
    user_group: Option<String>,
    /// One account, `account@resource`.
    #[arg(
        long,
        conflicts_with = "account_group",
        required_unless_present = "account_group"
    )]
    account: Option<String>,
    /// Every account of a group of accounts.
    #[arg(long)]
    account_group: Option<String>,
    /// A protocol: ssh, rdp, vnc, web. Repeatable; ssh by default.
    #[arg(long = "protocol", value_name = "PROTOCOL")]
    protocols: Vec<String>,
    /// Refuse the access, whatever the allowing rules.
    #[arg(long, conflicts_with = "deny_function")]
    deny: bool,
    /// Take a function away, whatever the allowing rules. Repeatable.
    #[arg(long = "deny-function", value_name = "FUNCTION")]
    deny_function: Vec<String>,
    /// Validity in days: 1 to 366, required for an allowing rule; a
    /// refusal without it has no end.
    #[arg(long)]
    days: Option<u64>,
    /// An allowing rule without end. An end is advised.
    #[arg(long, conflicts_with_all = ["days", "deny", "deny_function"])]
    no_end: bool,
    /// An allowing rule that needs the agreement of someone each time: the
    /// user asks for the access in the portal, a holder of the role policy
    /// answers.
    #[arg(long, conflicts_with_all = ["schedule", "deny", "deny_function"])]
    on_request: bool,
    /// Longest session in minutes of an allowing rule, 1 to 720.
    #[arg(long, default_value_t = 60)]
    max_session_mins: u32,
    /// A function granted by an allowing rule beyond the terminal, the
    /// commands and the screen, none by default. SSH: transfer,
    /// port-forwarding, agent-forwarding, x11-forwarding. RDP and VNC:
    /// clipboard, or one way of it (clipboard-to-target,
    /// clipboard-from-target). Native RDP: drive-redirection with
    /// transfer, upload or download, for the files of the drives of the
    /// workstation. Web: write, upload, download. Repeatable.
    #[arg(long = "allow", value_name = "FUNCTION")]
    allow: Vec<String>,
    /// Largest file transferred each way, in whole MiB, 1 to 65535; no
    /// limit by default. Goes with a function that transfers files; `rsync`
    /// is refused under a limit.
    #[arg(long, value_name = "MIB", conflicts_with_all = ["deny", "deny_function"])]
    max_file_mib: Option<std::num::NonZeroU16>,
    /// Window of an allowing rule (`ostena core schedule`): outside it,
    /// the rule does not apply, and a session ends with it (ADR-0031).
    #[arg(long, conflicts_with_all = ["deny", "deny_function"])]
    schedule: Option<String>,
    /// Network of origin of an allowing rule (`ostena core network`): the
    /// rule applies to who comes from there only, and a session opened
    /// under it does not outlive it elsewhere (ADR-0064).
    #[arg(long, conflicts_with_all = ["deny", "deny_function"])]
    network: Option<String>,
    /// Let whoever the rule covers in at once, out of its window and
    /// without approver, for at most this long, in minutes, 5 to 240
    /// (ADR-0039): off by default. Each use alerts the SIEM and is
    /// reviewed. Needs `[core.approval.emergency]`.
    #[arg(
        long,
        value_name = "MINUTES",
        conflicts_with_all = ["deny", "deny_function"],
        value_parser = clap::value_parser!(u32).range(5..=240)
    )]
    emergency_mins: Option<u32>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreEmergencyCommand {
    /// List the emergency accesses, those not reviewed first (100 at most).
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Only those whose review is still to be made.
        #[arg(long)]
        unreviewed: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreScheduleCommand {
    /// Create a window; prints its identifier. A window is never changed:
    /// create another one and a rule under it.
    Create {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Its name, `[a-z0-9][a-z0-9._-]{0,62}`.
        name: String,
        /// IANA time zone, e.g. `Europe/Paris`.
        #[arg(long)]
        zone: String,
        /// The time zone of the resource of the target, when it has one
        /// (`ostena core resource time-zone`), replaces `--zone`.
        #[arg(long)]
        target_zone: bool,
        /// A range: days `/` start `-` end, e.g. `mon-fri/08:00-18:00`,
        /// `fri/22:00-06:00` (across midnight), `*/00:00-24:00`.
        /// Repeatable, at least one.
        #[arg(long = "slot", value_name = "SLOT", required = true)]
        slots: Vec<String>,
    },
    /// List the windows.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreNetworkCommand {
    /// Create a network; prints its identifier. A network is never changed:
    /// create another one and a rule that names it.
    Create {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Its name, `[a-z0-9][a-z0-9._-]{0,62}`.
        name: String,
        /// A prefix, e.g. `10.2.0.0/16`, `2001:db8::/32`, `192.0.2.7/32`.
        /// Repeatable, 1 to 32.
        #[arg(long = "prefix", value_name = "PREFIX", required = true)]
        prefixes: Vec<String>,
    },
    /// List the networks.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

/// What a requirement applies to: exactly one.
#[cfg(target_os = "linux")]
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
struct RequirementScopeArgs {
    /// Every account.
    #[arg(long)]
    everything: bool,
    /// The accounts of this resource.
    #[arg(long)]
    resource: Option<String>,
    /// The accounts of this group.
    #[arg(long)]
    account_group: Option<String>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreApprovalCommand {
    /// Set what the requests require, in place of what was set for the same
    /// scope. The pending requests are raised to it, never lowered.
    Require {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        #[command(flatten)]
        scope: RequirementScopeArgs,
        /// Approvals by different people, 1 or 2.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=2))]
        approvals: u8,
        /// Also a ticket number, under one of the formats of
        /// `core.approval.ticket_formats`.
        #[arg(long)]
        ticket: bool,
    },
    /// Remove what was set for a scope: back to one approval, without
    /// ticket, unless another setting applies.
    Remove {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        #[command(flatten)]
        scope: RequirementScopeArgs,
    },
    /// List what is required.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreSupervisionCommand {
    /// Require a supervisor for the next sessions of a scope.
    Require {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        #[command(flatten)]
        scope: RequirementScopeArgs,
    },
    /// Remove what was set for a scope: its next sessions need nobody,
    /// unless another setting applies.
    Remove {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        #[command(flatten)]
        scope: RequirementScopeArgs,
    },
    /// List where a supervisor is required.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAccessRequestCommand {
    /// List the access requests, most recent first (100 at most).
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Only the pending ones, not expired.
        #[arg(long)]
        pending: bool,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreRuleCommand {
    /// Create an access rule; prints its identifier.
    Create(Box<RuleCreate>),
    /// List the access rules.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Revoke an access rule: no new grant under it.
    Revoke {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Rule identifier (UUID).
        rule: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAccountGroupCommand {
    /// Create a group of accounts; prints its identifier.
    Create {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Group name.
        name: String,
    },
    /// Add an account (`account@resource`) to a group.
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Group name.
        group: String,
        /// `account@resource`.
        account: String,
    },
    /// Remove an account (`account@resource`) from a group.
    Remove {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Group name.
        group: String,
        /// `account@resource`.
        account: String,
    },
    /// List the groups of accounts and their members.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreLoginCommand {
    /// Revoke a login session: the agents cut its SSH sessions.
    Revoke {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login session (UUID, key identifier of the user certificate).
        session: String,
        /// Why (audit).
        #[arg(long)]
        reason: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreRetentionCommand {
    /// Litigation holds of access sessions.
    Hold {
        #[command(subcommand)]
        command: CoreHoldCommand,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreHoldCommand {
    /// Hold an access session: neither it nor its recording is purged
    /// until the hold is removed (`retention.hold_added`).
    Add {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Access session (UUID).
        session: String,
        /// Why (required, 10 to 256 characters; audit).
        #[arg(long)]
        reason: String,
    },
    /// Remove the hold of an access session (`retention.hold_removed`);
    /// the next purge takes what is past its period.
    Remove {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Access session (UUID).
        session: String,
        /// Why (required, 10 to 256 characters; audit).
        #[arg(long)]
        reason: String,
    },
    /// List the holds.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAccessCommand {
    /// Would this user get SSH access to this account? Nothing is written,
    /// not even to the audit chain; exit code 1 if refused.
    Check {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Login name.
        #[arg(long)]
        user: String,
        /// Resource name.
        #[arg(long)]
        resource: String,
        /// Account on the resource.
        #[arg(long)]
        account: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAgentCommand {
    /// Issue a single-use enrolment token for a gateway group; it opens the
    /// enrolment listener of the running core.
    Token {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Gateway group (UUID).
        #[arg(long)]
        group: String,
        /// Lifetime in minutes (1 to 60).
        #[arg(long, default_value_t = 15)]
        ttl_mins: u64,
        /// File to create (mode 0600, never overwritten), or `-` for
        /// standard output.
        #[arg(long)]
        out: PathBuf,
    },
    /// List the agents and their certificates.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Revoke an agent and all its certificates; its tunnels are closed.
    Revoke {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Agent identifier (UUID).
        agent: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreAuditCommand {
    /// Export the audit chain (records and signed heads) to a file, for
    /// `ostena audit verify` on another workstation.
    Export {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// File to create (mode 0600, never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Export only what follows this head (partial export anchored on it).
        #[arg(long, conflicts_with = "epoch")]
        from_head: Option<u64>,
        /// Export the closed epoch N alone (ADR-0034), anchored on the
        /// closing head of the previous epoch.
        #[arg(long)]
        epoch: Option<u64>,
        /// Also write the names of the people that the export refers to
        /// (ADR-0036) in this second file (mode 0600, never overwritten), to
        /// keep apart and destroy first; the export itself holds none.
        #[arg(long)]
        names: Option<PathBuf>,
    },
    /// The epochs of the chain (ADR-0034): list, retirement of a closed
    /// epoch by the owner of the database.
    Epoch {
        #[command(subcommand)]
        command: CoreEpochCommand,
    },
    /// Print the last signed head, in text form, to keep outside the bastion.
    Head {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Verify the chain in the database with the public keys of the head
    /// signer. Exit codes of `ostena audit verify`.
    Verify {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Public key file of the head signer, once per trusted key.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// PEM file of the trusted certificates of the time-stamping
        /// authority: the time-stamps of the heads are verified. Repeatable.
        #[arg(long = "tsa-ca")]
        tsa_ca: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Record that an administrator acknowledged a break of the chain from
    /// record `--seq`, so that the core signs heads again.
    AcknowledgeBreak {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// First record of the break.
        #[arg(long)]
        seq: u64,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
enum CoreEpochCommand {
    /// List the epochs: retired, closed, current.
    List {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
    },
    /// Retire a closed epoch from the database, as the owner of the schema
    /// (`migration_user`): its export (`ostena core audit export --epoch`)
    /// is compared with the database first; the oldest epoch only, once its
    /// last record is older than `core.retention.audit_days`.
    Retire {
        /// Configuration file.
        #[arg(long, default_value_os_t = core_config())]
        config: PathBuf,
        /// Number of the epoch.
        epoch: u64,
        /// Its export, kept outside the bastion.
        #[arg(long)]
        export: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Verify an audit export with the public keys of the head signer.
    /// Exit code 0 intact and covered by a signed head, 1 error, 2 warnings
    /// only, 3 usage or input/output error.
    Verify {
        /// Export file; several in chain order for consecutive epochs
        /// (ADR-0034): each is verified, then their link.
        #[arg(required = true, num_args = 1..)]
        exports: Vec<PathBuf>,
        /// Public key file of the head signer (`ostena-p256-public-key-v1`),
        /// once per trusted key.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Head kept outside the core, in text form
        /// (`ostena-audit-head-v1:…`) or the file holding it; the export
        /// must contain the record it covers.
        #[arg(long = "head")]
        heads: Vec<String>,
        /// Directory of the session transcripts: each transcript sealed in
        /// the export must be there and match its seal (ADR-0016).
        #[arg(long)]
        transcripts: Option<PathBuf>,
        /// PEM file of the trusted certificates of the time-stamping
        /// authority (RFC 3161): every time-stamp of a head in the export is
        /// then verified (ADR-0012). Repeatable.
        #[arg(long = "tsa-ca")]
        tsa_ca: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Accepted backward step of the clock between records, in ms.
        #[arg(long, default_value_t = 5_000)]
        clock_tolerance_ms: u64,
        /// Accepted delay of a head beyond its heartbeat, in seconds.
        #[arg(long, default_value_t = 60)]
        head_gap_tolerance_secs: u64,
    },
    /// Read an export: one line per record, with the names of the people
    /// when their directory is given. Offline, without any key: it proves
    /// nothing about the export, `verify` does. Exit code 0, or 3 for a file
    /// that cannot be read.
    Read {
        /// Export file.
        export: PathBuf,
        /// Directory of the names, written with the export (`--names`);
        /// without it, a person is a reference (`ref:…`).
        #[arg(long)]
        names: Option<PathBuf>,
        /// One OCSF event per line, as sent to a SIEM.
        #[arg(long)]
        json: bool,
    },
    /// Prove that what a SIEM collector received (`[[audit.outputs]]`) is
    /// complete and intact, against an export of the chain: every head
    /// received valid and held by the export, every record up to the last
    /// head received present, every event received identical to the
    /// event of its record. Exit code 0 complete and intact, 1 error, 2
    /// warnings only, 3 usage or input/output error.
    VerifySiem {
        /// What the collector received: the RFC 5425 stream (`--format
        /// frames`) or one message per line (`--format lines`).
        #[arg(long)]
        received: PathBuf,
        /// How the collector stored it.
        #[arg(long, value_enum, default_value_t = audit_siem::Format::Frames)]
        format: audit_siem::Format,
        /// Export of the chain (`ostena core audit export`), made after the
        /// messages were received.
        #[arg(long)]
        export: PathBuf,
        /// Public key file of the head signer, once per trusted key.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// The key of `core.audit.siem_pseudonym_key`, when the collector
        /// receives pseudonyms: they are computed again to compare.
        #[arg(long)]
        pseudonym_key: Option<PathBuf>,
        /// Directory of the names of the export (`--names` of `ostena core
        /// audit export`), when the collector receives names or pseudonyms:
        /// without it, they are counted but not compared.
        #[arg(long)]
        names: Option<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Accepted backward step of the clock between records, in ms.
        #[arg(long, default_value_t = 5_000)]
        clock_tolerance_ms: u64,
        /// Accepted delay of a head beyond its heartbeat, in seconds.
        #[arg(long, default_value_t = 60)]
        head_gap_tolerance_secs: u64,
    },
    /// Compare the journals of the core and of the vault (ADR-0038): every
    /// secret released must be the one of a session of the core, towards a
    /// destination of that secret, once. Exit code 0 they agree, 1 a
    /// discrepancy or a chain not intact, 2 sessions or releases to look
    /// at, 3 usage or input/output error.
    Reconcile {
        /// Export of the core (`ostena core audit export`).
        core: PathBuf,
        /// Export of the vault (`ostena vault audit export`).
        vault: PathBuf,
        /// Public key file of the head signer of the core, once per
        /// trusted key.
        #[arg(long = "core-key", required = true)]
        core_keys: Vec<PathBuf>,
        /// Public key file of the vault (`ostena vault audit public-key`).
        #[arg(long = "vault-key", required = true)]
        vault_keys: Vec<PathBuf>,
        /// Directory of the names of the export of the core (`--names` of
        /// the export): with both, the accounts are compared too.
        #[arg(long)]
        core_names: Option<PathBuf>,
        /// Directory of the names of the export of the vault.
        #[arg(long)]
        vault_names: Option<PathBuf>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// The keyed hash of a login name, computed by the core for a user of
    /// the audit role (session of `ostena login`), to compare with the
    /// `name_hmac` of a `login.refused`. The request is recorded
    /// (`audit.name_hmac_computed`). Exit code 0, or 1 if refused.
    Hmac {
        /// The name; without it, read from the terminal without echo (keeps
        /// it out of the shell history).
        name: Option<String>,
        /// Read the name from standard input (one line).
        #[arg(long, conflicts_with = "name")]
        stdin: bool,
        /// The directory of the session files, ~/.ostena by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// The data the core holds on a person (right of access): account,
    /// roles, rights, sessions, recordings with their seal and the events
    /// of the audit chain that concern them, as one JSON document. For a
    /// user of the audit role (session of `ostena login`); the export is
    /// recorded (`user.data_exported`). Exit code 0, or 1 if refused.
    UserExport {
        /// Login name of the person.
        name: String,
        /// File to create (mode 0600, never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Only the events recorded from this date (`YYYY-MM-DD`, UTC), for
        /// a long history.
        #[arg(long)]
        since: Option<String>,
        /// The directory of the session files, ~/.ostena by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Who had access to a resource, or what a person had access to, at a
    /// past instant: the rules, windows, memberships and approvals of then,
    /// decided by the same code as an access of today. For a user of the
    /// audit role (session of `ostena login`); the reading is recorded
    /// (`access_history.read`). Exit code 0, 1 if refused, 2 if the instant
    /// is before the history the core keeps (`core.retention.sessions_days`).
    AccessAt {
        /// The instant: `2027-03-03T14:00+01:00`, `2027-03-03T13:00:00Z`, or
        /// Unix seconds. The offset is required.
        #[arg(long)]
        at: String,
        /// Login name of the person.
        #[arg(long, required_unless_present = "resource")]
        user: Option<String>,
        /// Name of the resource.
        #[arg(long)]
        resource: Option<String>,
        /// Only this account of the resource.
        #[arg(long, requires = "resource")]
        account: Option<String>,
        /// Also the accesses a rule named but that were refused.
        #[arg(long)]
        refused: bool,
        /// Print the answer as JSON.
        #[arg(long)]
        json: bool,
        /// The directory of the session files, ~/.ostena by default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ReleaseCommand {
    /// The keys that sign the releases.
    Key {
        #[command(subcommand)]
        command: ReleaseKeyCommand,
    },
    /// Hash the files, write the manifest and its signature (`<OUT>.sig`)
    /// in double signature, ECDSA P-256 and ML-DSA-65; nothing is overwritten.
    Sign {
        /// Private key file, from `ostena release key new`.
        #[arg(long)]
        key: PathBuf,
        /// Manifest to create.
        #[arg(long)]
        out: PathBuf,
        /// Files to list, by their name.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Make the signed file that updates the agents, to drop in the portal
    /// (ADR-0063): it holds the packages, so nothing else is to be carried.
    Agents {
        /// Private key file, from `ostena release key new`.
        #[arg(long)]
        key: PathBuf,
        /// Version of the packages, as `ostena_<VERSION>_amd64.deb`.
        #[arg(long)]
        version: String,
        /// Their serial, in the file `release` they hold: the time of the
        /// commit (`git log -1 --format=%ct`).
        #[arg(long)]
        serial: u64,
        /// File to create.
        #[arg(long)]
        out: PathBuf,
        /// The MSI of the agent, and the packages `ostena` and
        /// `ostena-agent` of Debian; one of the systems may be left out.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Verify the signature of a manifest, then every file it lists. Exit
    /// code 0 verified, 1 error, 3 usage or input/output error.
    Verify {
        /// Manifest file.
        manifest: PathBuf,
        /// Public key file of the signer, from `ostena release key new`, once
        /// per trusted key.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Signature file; `<MANIFEST>.sig` if left out.
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Directory of the listed files; that of the manifest if left out.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ReleaseKeyCommand {
    /// Draw a key (offline workstation, docs/exploitation/cle-de-publication.md).
    New {
        /// What it signs; a test key is refused in production.
        #[arg(long = "use", value_parser = ["publication", "test"])]
        key_use: String,
        /// Private key file to create (mode 0600).
        #[arg(long)]
        key_out: PathBuf,
        /// Public key file to create, to pin with `ostena update key add`, or
        /// for `ostena release verify`.
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Approve the next key with the current one: machines that pinned the
    /// current one then accept it.
    Approve {
        /// Current private key.
        #[arg(long)]
        key: PathBuf,
        /// Next public key file.
        #[arg(long)]
        next: PathBuf,
        /// Approval to create.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum CaCommand {
    /// The offline root.
    Root {
        #[command(subcommand)]
        command: RootCommand,
    },
    /// A P-256 key, generated where it is used (on the core).
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// The online issuing CA (agent certificates only).
    Issuing {
        #[command(subcommand)]
        command: SignCommand,
    },
    /// The core server certificate.
    Server {
        #[command(subcommand)]
        command: ServerCommand,
    },
    /// The certificates of the two nodes of a pair (ADR-0041).
    Pair {
        #[command(subcommand)]
        command: PairCaCommand,
    },
    /// The online listener authority (server certificates of the native
    /// RDP listeners of the agents, ADR-0028).
    Listener {
        #[command(subcommand)]
        command: ListenerCommand,
    },
    /// The publisher of the signed `.rdp` files of the portal (ADR-0028).
    RdpPublisher {
        #[command(subcommand)]
        command: RdpPublisherCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PairCaCommand {
    /// Certify the pair key of one node with the root (shares on standard
    /// input): for the relay between the nodes only, never for the core.
    Sign {
        /// Directory holding the root copy.
        #[arg(long)]
        root: PathBuf,
        /// Public key file from `ostena ca key new`, run on that node.
        #[arg(long)]
        public_key: PathBuf,
        /// Name of that node (`pair.node` in its configuration).
        #[arg(long)]
        node: String,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Certificate to create (PEM).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RdpPublisherCommand {
    /// Certify the publisher key of the `.rdp` files with the root (shares
    /// on standard input): code signing, no name.
    Sign {
        /// Directory holding the root copy.
        #[arg(long)]
        root: PathBuf,
        /// Public key file from `ostena ca key new`.
        #[arg(long)]
        public_key: PathBuf,
        /// Common name of the publisher, shown by the clients.
        #[arg(long)]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Certificate to create (PEM).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ListenerCommand {
    /// Certify the listener authority key with the root (shares on
    /// standard input).
    Sign {
        /// Directory holding the root copy.
        #[arg(long)]
        root: PathBuf,
        /// Public key file from `ostena ca key new`.
        #[arg(long)]
        public_key: PathBuf,
        /// Common name of the listener authority.
        #[arg(long)]
        name: String,
        /// DNS domains under which the listener names must be (name
        /// constraints); none: any DNS name.
        #[arg(long = "permit-dns")]
        permitted: Vec<String>,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Certificate to create (PEM).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RootCommand {
    /// Generate the root and the secret that seals it (three shares, two
    /// rebuild it); write one copy per `--out`.
    Init {
        /// Common name of the root.
        #[arg(long)]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 3650)]
        days: u32,
        /// Output directory, one per removable medium (at least two).
        #[arg(long = "out", required = true)]
        outs: Vec<PathBuf>,
    },
    /// Reopen the root with two shares and seal it under a new secret, in
    /// three new shares, onto new media (lost envelope, custodian change).
    Reseal {
        /// Directory holding the current root copy.
        #[arg(long)]
        root: PathBuf,
        /// New output directory, one per removable medium (at least two).
        #[arg(long = "out", required = true)]
        outs: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Generate a key (PEM, mode 0600) and its public key file.
    New {
        /// Private key file to create.
        #[arg(long)]
        key_out: PathBuf,
        /// Public key file to carry to the ceremony.
        #[arg(long)]
        public_out: PathBuf,
        /// A key in double signature, ECDSA P-256 and ML-DSA-65, for the
        /// audit chain (`core.audit.signing_key`) and nothing else.
        #[arg(long, conflicts_with_all = ["certificate_out", "certificate_name"])]
        hybrid: bool,
        /// Also write a self-signed certificate of the key (PEM), for a
        /// SAML provider that takes the signing key of the core in a
        /// certificate (`core.identity.saml_signing_key`).
        #[arg(long, requires = "certificate_name")]
        certificate_out: Option<PathBuf>,
        /// Common name of that certificate.
        #[arg(long, requires = "certificate_out")]
        certificate_name: Option<String>,
        /// Validity of that certificate in days, 1 to 3 660.
        #[arg(long, default_value_t = 1095, value_parser = clap::value_parser!(u32).range(1..=3660))]
        certificate_days: u32,
    },
    /// Generate the 256-bit key of the keyed hash of the commands
    /// (`core.ssh.command_mac_key`): 32 random bytes, mode 0600.
    NewMac {
        /// Key file to create.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SignCommand {
    /// Certify the issuing CA key with the root (passphrase on standard input).
    Sign {
        /// Directory holding the root copy.
        #[arg(long)]
        root: PathBuf,
        /// Public key file from `ostena ca key new`.
        #[arg(long)]
        public_key: PathBuf,
        /// Common name of the issuing CA.
        #[arg(long)]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Certificate to create (PEM).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ServerCommand {
    /// Certify the core server key with the root (passphrase on standard input).
    Sign {
        /// Directory holding the root copy.
        #[arg(long)]
        root: PathBuf,
        /// Public key file from `ostena ca key new`.
        #[arg(long)]
        public_key: PathBuf,
        /// Name the agents use to reach the core (DNS name or IP address).
        #[arg(long = "name", required = true)]
        names: Vec<String>,
        /// Validity in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Certificate to create (PEM).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Register the agent as a service (systemd or Windows SCM) and start it.
    /// Non-interactive; can be run again.
    Install {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Executable to register (default: this one).
        #[arg(long)]
        executable: Option<PathBuf>,
        /// Do not start the service.
        #[arg(long)]
        no_start: bool,
        /// No output on success.
        #[arg(long)]
        quiet: bool,
    },
    /// What an installation package (MSI, .deb) runs: check and install the
    /// root certificate, write a configuration if none exists, enrol if a
    /// token is given, then `install`. Non-interactive; can be run again.
    /// Empty values count as absent.
    Setup(Box<setup::SetupArgs>),
    /// Stop and unregister the service (configuration, data and account kept).
    Uninstall {
        /// No output on success.
        #[arg(long)]
        quiet: bool,
    },
    /// Run the agent (in the foreground, or as started by the service manager).
    Run {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Started by the Windows SCM.
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Service state and what the agent reports (exit code 0 running, 3
    /// stopped, 4 not installed).
    Status {
        /// Configuration file (for the control endpoint).
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Query a foreground agent with this process id (development).
        #[arg(long)]
        pid: Option<u32>,
        /// Print one JSON object, for the window of the agent and for
        /// scripts.
        #[arg(long)]
        json: bool,
    },
    /// Show what an invitation file of the portal says, as JSON, without its
    /// secret token.
    Invitation {
        /// File saved from the portal.
        file: PathBuf,
    },
    /// Enrol the agent with the core: generate its key, prove a single-use
    /// token, write the certificate. Run once, before `install`.
    Enroll {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// File holding the enrolment token, or `-` for standard input.
        #[arg(long)]
        token_file: PathBuf,
        /// Deadline for the exchange with the core, in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
    },
    /// Enrol the agent with the vault of `[agent.vault]`, once enrolled with
    /// the core (service account on Linux, administrator on Windows). The
    /// token is typed without echo.
    VaultEnroll {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Read the token from the standard input instead of the terminal.
        #[arg(long)]
        stdin: bool,
        /// Replace the present identity of the agent at the vault.
        #[arg(long)]
        replace: bool,
        /// With `via = "core"`, the agent running in the foreground that
        /// carries the request, instead of the service.
        #[arg(long)]
        pid: Option<u32>,
    },
    /// Show the agent SSH key on the targets and the `authorized_keys` line
    /// to deposit (`restrict,from=…`). The agent creates its keys at its
    /// first start.
    SshKey {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Addresses of the agents of the group, as the targets see them
        /// (IP addresses or CIDR networks, comma separated).
        #[arg(long, value_delimiter = ',')]
        from: Vec<String>,
        /// Allow a terminal on the target (`restrict,pty`): only if
        /// interactive sessions are allowed there.
        #[arg(long)]
        pty: bool,
        /// Print the `authorized_keys` line only.
        #[arg(long)]
        line: bool,
    },
    /// Update the agent from a signed file (`ostena release agents`), as the
    /// portal does: signature checked against the release keys this machine
    /// trusts, previous version put back if the agent does not come back.
    Update {
        /// The signed file.
        file: PathBuf,
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
    },
    /// What installs the updates, started by systemd or the Windows SCM.
    #[command(hide = true)]
    UpdateRun(agent_update::RunArgs),
    /// Trust a release key for the updates of this agent, beside those of
    /// the program itself.
    TrustKey {
        /// Public key file, from `ostena release key new`.
        public: PathBuf,
        /// SHA-256 of the key, read from a trusted source; asked if absent.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
    },
    /// Anti-replay journal of the gateway.
    ReplayStore {
        #[command(subcommand)]
        command: ReplayStoreCommand,
    },
    /// State file of the grant key set version.
    KeysetState {
        #[command(subcommand)]
        command: KeysetStateCommand,
    },
    /// Highest term of a core this agent has seen (pair of nodes).
    CoreTerm {
        #[command(subcommand)]
        command: CoreTermCommand,
    },
    /// Secrets of the resource accounts of the RDP sessions (ADR-0019).
    RdpSecret {
        #[command(subcommand)]
        command: RdpSecretCommand,
    },
}

#[derive(Debug, Subcommand)]
enum RdpSecretCommand {
    /// Deposit or change the password of an account on the targets: typed
    /// twice without echo (never on the command line), written encrypted
    /// for the agent service only in `[agent.rdp] accounts_dir`.
    Set {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// The account, as in the inventory of the core: `user`,
        /// `DOMAIN\user` or `user@realm`.
        #[arg(long)]
        account: String,
        /// Read one line from the standard input instead of the terminal
        /// (deployment scripts).
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum KeysetStateCommand {
    /// Reset an unreadable state file, after confirmation. The original is
    /// kept as `<file>.corrupt-<time>`; the agent then accepts the version the
    /// core pushes at the next connection. The agent must be stopped.
    Repair {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CoreTermCommand {
    /// Forget the term, after confirmation: only when the core database was
    /// restored in a new cluster, or when the file is damaged. The original
    /// is kept as `<file>.reset-<time>`. The agent must be stopped.
    Reset {
        /// Configuration file.
        #[arg(long, default_value_os_t = agent::default_config())]
        config: PathBuf,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ReplayStoreCommand {
    /// Rebuild a damaged journal. The original is kept as
    /// `<path>.corrupt-<time>`, and grants issued before the repair are refused.
    /// The agent must be stopped.
    Repair {
        /// Journal path.
        #[arg(long)]
        path: PathBuf,
        /// Longest grant lifetime accepted by the agent, in seconds.
        #[arg(long, default_value_t = 300)]
        max_ttl_secs: u64,
        /// Clock tolerance of the agent, in seconds.
        #[arg(long, default_value_t = 5)]
        clock_skew_secs: u64,
    },
}

/// A path that may be empty: the MSI passes every property of
/// `agent setup`, set or not (clap's path parser refuses an empty value).
fn path_or_empty() -> impl clap::builder::TypedValueParser<Value = PathBuf> {
    use clap::builder::TypedValueParser as _;
    clap::builder::OsStringValueParser::new().map(PathBuf::from)
}

fn run_agent(command: AgentCommand) -> ExitCode {
    match command {
        AgentCommand::Install {
            config,
            executable,
            no_start,
            quiet,
        } => agent::install(&config, executable, !no_start, quiet),
        AgentCommand::Setup(args) => setup::setup(*args),
        AgentCommand::Uninstall { quiet } => agent::uninstall(quiet),
        AgentCommand::Run { config, service } => agent::run(&config, service),
        AgentCommand::Status { config, pid, json } => {
            if json {
                agent::status_json(&config, pid)
            } else {
                agent::status(&config, pid)
            }
        }
        AgentCommand::Invitation { file } => invitation::show(&file),
        AgentCommand::Enroll {
            config,
            token_file,
            timeout,
        } => enroll::enroll_agent(&config, &token_file, timeout),
        AgentCommand::VaultEnroll {
            config,
            stdin,
            replace,
            pid,
        } => agent_vault::enroll(&config, stdin, replace, pid),
        AgentCommand::SshKey {
            config,
            from,
            pty,
            line,
        } => agent::ssh_key(&config, &from, pty, line),
        AgentCommand::Update { file, config } => agent_update::update(&config, &file),
        AgentCommand::UpdateRun(args) => agent_update::run(&args),
        AgentCommand::TrustKey {
            public,
            fingerprint,
            config,
        } => agent_update::trust_key(&config, &public, fingerprint.as_deref()),
        AgentCommand::ReplayStore {
            command:
                ReplayStoreCommand::Repair {
                    path,
                    max_ttl_secs,
                    clock_skew_secs,
                },
        } => repair_replay_store(&path, max_ttl_secs, clock_skew_secs),
        AgentCommand::KeysetState {
            command: KeysetStateCommand::Repair { config, yes },
        } => keyset_state::repair(&config, yes),
        AgentCommand::CoreTerm {
            command: CoreTermCommand::Reset { config, yes },
        } => core_term::reset(&config, yes),
        AgentCommand::RdpSecret {
            command:
                RdpSecretCommand::Set {
                    config,
                    account,
                    stdin,
                },
        } => rdp_secret::set(&config, &account, stdin),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version also arrive here, with exit code 0.
            let _ = e.print();
            let args: Vec<String> = std::env::args_os()
                .skip(1)
                .take(2)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            return ExitCode::from(usage_exit_code(&e, &args));
        }
    };
    match cli.command {
        None => {
            let _ = Cli::command().print_help();
            ExitCode::SUCCESS
        }
        Some(Command::Agent { command }) => run_agent(command),
        Some(Command::Audit { command }) => run_audit(command),
        Some(Command::Login(args)) => login::login(&args.into()),
        Some(Command::Logout { dir }) => login::logout(dir.as_deref()),
        Some(Command::Config {
            command: ConfigCommand::Ssh { dir },
        }) => login::config_ssh(dir.as_deref()),
        Some(Command::Release { command }) => run_release(command),
        #[cfg(target_os = "linux")]
        Some(Command::Appliance { command }) => appliance::main(command),
        #[cfg(target_os = "linux")]
        Some(Command::Update { command }) => update::main(command),
        #[cfg(target_os = "linux")]
        Some(Command::Core { command }) => run_core(command),
        #[cfg(target_os = "linux")]
        Some(Command::Vault { command }) => vault::main(command),
        #[cfg(target_os = "linux")]
        Some(Command::Pair { command }) => pair::main(command),
        #[cfg(all(target_os = "linux", feature = "web"))]
        Some(Command::Webiso { command }) => webiso::main(command),
        #[cfg(target_os = "linux")]
        Some(Command::Witness { command }) => witness::main(command),
        Some(Command::Backup { command }) => backup::main(command),
        Some(Command::Ca { command }) => run_ca(command),
    }
}

/// Exit code of a command line that does not parse: clap's (2 for a usage
/// error, 0 for help and version), except under `ostena audit` and `ostena
/// core audit`, where 2 means "warnings only" and a usage error is 3.
/// `args` are the first two arguments.
fn usage_exit_code(error: &clap::Error, args: &[&str]) -> u8 {
    let code = u8::try_from(error.exit_code()).unwrap_or(2);
    let audit = matches!(args, ["audit", ..] | ["core", "audit", ..]);
    if code != 0 && audit {
        audit::USAGE_ERROR
    } else if code != 0 && matches!(args, ["release", ..]) {
        release::USAGE_ERROR
    } else {
        code
    }
}

fn run_ca(command: CaCommand) -> ExitCode {
    match command {
        CaCommand::Root {
            command: RootCommand::Init { name, days, outs },
        } => ca::root_init(&name, days, &outs),
        CaCommand::Root {
            command: RootCommand::Reseal { root, outs },
        } => ca::root_reseal(&root, &outs),
        CaCommand::Key {
            command:
                KeyCommand::New {
                    key_out,
                    public_out,
                    hybrid: true,
                    ..
                },
        } => ca::hybrid_key_new(&key_out, &public_out),
        CaCommand::Key {
            command:
                KeyCommand::New {
                    key_out,
                    public_out,
                    hybrid: false,
                    certificate_out,
                    certificate_name,
                    certificate_days,
                },
        } => ca::key_new(
            &key_out,
            &public_out,
            certificate_out
                .as_deref()
                .zip(certificate_name.as_deref())
                .map(|(out, name)| (out, name, certificate_days)),
        ),
        CaCommand::Key {
            command: KeyCommand::NewMac { out },
        } => ca::mac_key_new(&out),
        CaCommand::Issuing {
            command:
                SignCommand::Sign {
                    root,
                    public_key,
                    name,
                    days,
                    out,
                },
        } => ca::issuing_sign(&root, &public_key, &name, days, &out),
        CaCommand::Server {
            command:
                ServerCommand::Sign {
                    root,
                    public_key,
                    names,
                    days,
                    out,
                },
        } => ca::server_sign(&root, &public_key, &names, days, &out),
        CaCommand::Pair {
            command:
                PairCaCommand::Sign {
                    root,
                    public_key,
                    node,
                    days,
                    out,
                },
        } => ca::pair_sign(&root, &public_key, &node, days, &out),
        CaCommand::Listener {
            command:
                ListenerCommand::Sign {
                    root,
                    public_key,
                    name,
                    permitted,
                    days,
                    out,
                },
        } => ca::listener_sign(&root, &public_key, (&name, &permitted), days, &out),
        CaCommand::RdpPublisher {
            command:
                RdpPublisherCommand::Sign {
                    root,
                    public_key,
                    name,
                    days,
                    out,
                },
        } => ca::rdp_publisher_sign(&root, &public_key, &name, days, &out),
    }
}

fn run_release(command: ReleaseCommand) -> ExitCode {
    match command {
        ReleaseCommand::Key {
            command:
                ReleaseKeyCommand::New {
                    key_use,
                    key_out,
                    public_out,
                },
        } => release::key_new(
            if key_use == "test" {
                KeyUse::Test
            } else {
                KeyUse::Publication
            },
            &key_out,
            &public_out,
        ),
        ReleaseCommand::Key {
            command: ReleaseKeyCommand::Approve { key, next, out },
        } => release::key_approve(&key, &next, &out),
        ReleaseCommand::Sign { key, out, files } => release::sign(&key, &out, &files),
        ReleaseCommand::Agents {
            key,
            version,
            serial,
            out,
            files,
        } => release::agents(&key, &version, serial, &out, &files),
        ReleaseCommand::Verify {
            manifest,
            keys,
            signature,
            dir,
        } => release::verify(&release::VerifyArgs {
            manifest: &manifest,
            keys: &keys,
            signature: signature.as_deref(),
            dir: dir.as_deref(),
        }),
    }
}

fn run_audit(command: AuditCommand) -> ExitCode {
    match command {
        AuditCommand::Verify {
            exports,
            keys,
            heads,
            transcripts,
            tsa_ca,
            json,
            clock_tolerance_ms,
            head_gap_tolerance_secs,
        } => audit::verify(&audit::VerifyArgs {
            exports: &exports,
            keys: &keys,
            heads: &heads,
            transcripts: transcripts.as_deref(),
            tsa_ca: &tsa_ca,
            json,
            clock_tolerance_ms,
            head_gap_tolerance_secs,
        }),
        AuditCommand::Read {
            export,
            names,
            json,
        } => audit_read::run(&export, names.as_deref(), json),
        AuditCommand::VerifySiem {
            received,
            format,
            export,
            keys,
            pseudonym_key,
            names,
            json,
            clock_tolerance_ms,
            head_gap_tolerance_secs,
        } => audit_siem::verify_siem(&audit_siem::VerifySiemArgs {
            received: &received,
            format,
            export: &export,
            keys: &keys,
            pseudonym_key: pseudonym_key.as_deref(),
            names: names.as_deref(),
            json,
            clock_tolerance_ms,
            head_gap_tolerance_secs,
        }),
        AuditCommand::Reconcile {
            core,
            vault,
            core_keys,
            vault_keys,
            core_names,
            vault_names,
            json,
        } => audit_reconcile::run(&audit_reconcile::Args {
            core: &core,
            vault: &vault,
            core_keys: &core_keys,
            vault_keys: &vault_keys,
            core_names: core_names.as_deref(),
            vault_names: vault_names.as_deref(),
            json,
        }),
        AuditCommand::Hmac { name, stdin, dir } => {
            login::name_hmac(dir.as_deref(), name.as_deref(), stdin)
        }
        AuditCommand::UserExport {
            name,
            out,
            since,
            dir,
        } => login::user_export(dir.as_deref(), &name, &out, since.as_deref()),
        AuditCommand::AccessAt {
            at,
            user,
            resource,
            account,
            refused,
            json,
            dir,
        } => login::access_at(
            dir.as_deref(),
            &at,
            (user.as_deref(), resource.as_deref(), account.as_deref()),
            refused,
            json,
        ),
    }
}

#[cfg(target_os = "linux")]
fn run_core(command: CoreCommand) -> ExitCode {
    match command {
        CoreCommand::Run { config } => core::run(&config),
        CoreCommand::Migrate {
            config,
            check,
            revert_to,
        } => core::migrate(&config, check, revert_to),
        CoreCommand::Db {
            command: CoreDbCommand::Init { config, superuser },
        } => core::db_init(&config, &superuser),
        CoreCommand::Scim { command } => scim::run(command),
        CoreCommand::Federation { command } => federation::run(&command),
        CoreCommand::Review { command } => review::run(command),
        CoreCommand::SuspendedRight { command } => review::run_suspended(command),
        CoreCommand::Agent { command } => match command {
            CoreAgentCommand::Token {
                config,
                group,
                ttl_mins,
                out,
            } => core::agent_token(&config, &group, ttl_mins, &out),
            CoreAgentCommand::List { config } => core::agent_list(&config),
            CoreAgentCommand::Revoke { config, agent } => core::agent_revoke(&config, &agent),
        },
        CoreCommand::Audit { command } => match command {
            CoreAuditCommand::Export {
                config,
                out,
                from_head,
                epoch,
                names,
            } => core::audit_export(&config, &out, from_head, epoch, names.as_deref()),
            CoreAuditCommand::Epoch {
                command: CoreEpochCommand::List { config },
            } => core_epochs::list(&config),
            CoreAuditCommand::Epoch {
                command:
                    CoreEpochCommand::Retire {
                        config,
                        epoch,
                        export,
                    },
            } => core_epochs::retire(&config, epoch, &export),
            CoreAuditCommand::Head { config } => core::audit_head(&config),
            CoreAuditCommand::Verify {
                config,
                keys,
                tsa_ca,
                json,
            } => core::audit_verify(&config, &keys, &tsa_ca, json),
            CoreAuditCommand::AcknowledgeBreak { config, seq } => {
                core::audit_acknowledge_break(&config, seq)
            }
        },
        CoreCommand::Pair { command } => pair::core(command),
        CoreCommand::Vault { command } => core_vault::main(command),
        CoreCommand::PortalManifest => core::portal_manifest(),
        CoreCommand::Backup { command } => {
            backup_db::main(ostena_crypto::backup::Origin::Core, command)
        }
        command => run_core_inventory(command),
    }
}

/// `ostena core rule`.
#[cfg(target_os = "linux")]
fn run_rule(command: CoreRuleCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreRuleCommand::Create(rule) => inv::rule_create(&inv::RuleArgs {
            config: &rule.config,
            user: rule.user.as_deref(),
            user_group: rule.user_group.as_deref(),
            account: rule.account.as_deref(),
            account_group: rule.account_group.as_deref(),
            protocols: &rule.protocols,
            deny: rule.deny,
            deny_functions: &rule.deny_function,
            days: rule.days,
            max_session_mins: rule.max_session_mins,
            allow: &rule.allow,
            max_file_mib: rule.max_file_mib,
            schedule: rule.schedule.as_deref(),
            network: rule.network.as_deref(),
            emergency_mins: rule.emergency_mins,
            no_end: rule.no_end,
            on_request: rule.on_request,
        }),
        CoreRuleCommand::List { config } => inv::rule_list(&config),
        CoreRuleCommand::Revoke { config, rule } => inv::rule_revoke(&config, &rule),
    }
}

/// `ostena core resource`.
#[cfg(target_os = "linux")]
fn run_resource(command: CoreResourceCommand) -> ExitCode {
    use core_inventory as inv;
    use ostena_common::api::portal::{RdpMode, ResourceRdp, ResourceWeb, WebAuth, WebMode};
    match command {
        CoreResourceCommand::Add {
            config,
            name,
            host,
            port,
            group,
            host_key,
            rdp_port,
            rdp_name,
            rdp_certificate_sha256,
            rdp_mode,
            web,
            vnc,
        } => {
            let Some(mut auth) = WebAuth::stored(&web.auth, &web.auth_param) else {
                return core::fail(
                    "--web-auth : none, basic, header (nom, préfixe) ou form \
                     (chemin, champ utilisateur, champ mot de passe), \
                     paramètres par --web-auth-param",
                );
            };
            if web.form_hidden_fields {
                let WebAuth::Form { hidden_fields, .. } = &mut auth else {
                    return core::fail("--web-form-hidden-fields demande --web-auth form");
                };
                *hidden_fields = true;
            }
            inv::resource_add(
                &config,
                &inv::NewResourceArgs {
                    name,
                    host,
                    port,
                    group,
                    host_key,
                    rdp: rdp_port.map(|port| ResourceRdp {
                        port,
                        target_name: rdp_name,
                        certificate_sha256: rdp_certificate_sha256,
                        mode: RdpMode::parse(&rdp_mode).unwrap_or(RdpMode::RestrictedAdmin),
                    }),
                    rdp_mode,
                    web: (!web.origin.is_empty()).then(|| ResourceWeb {
                        origins: web.origin.clone(),
                        spki_sha256: web.spki_sha256.clone(),
                        mode: WebMode::parse(&web.mode).unwrap_or(WebMode::Proxy),
                        tls12: web.tls12,
                        paths: web.path.clone(),
                        auth,
                    }),
                    web_mode: web.mode,
                    vnc: vnc.port.map(|port| inv::VncArgs {
                        port,
                        security: vnc.security.clone(),
                        target_name: vnc.name.clone(),
                        certificate_sha256: vnc.certificate_sha256.clone(),
                        legacy: vnc.legacy.clone(),
                        credentials: vnc.credentials.clone(),
                    }),
                },
            )
        }
        CoreResourceCommand::List { config } => inv::resource_list(&config),
        CoreResourceCommand::TimeZone { config, name, zone } => {
            inv::resource_time_zone(&config, &name, zone.as_deref())
        }
        CoreResourceCommand::DisplayName {
            config,
            name,
            display_name,
        } => inv::resource_display_name(&config, &name, display_name.as_deref()),
        CoreResourceCommand::RemoteApp {
            config,
            resource,
            program,
            arguments,
        } => inv::resource_remote_app(&config, &resource, program, arguments),
        CoreResourceCommand::SessionEnd {
            config,
            resource,
            by,
        } => inv::resource_session_end(&config, &resource, matches!(by, SessionEnder::Windows)),
        CoreResourceCommand::Disable { config, name } => {
            inv::resource_enabled(&config, &name, false)
        }
        CoreResourceCommand::Enable { config, name } => inv::resource_enabled(&config, &name, true),
        CoreResourceCommand::Delete { config, name } => inv::resource_delete(&config, &name),
        CoreResourceCommand::Farm { command } => run_farm(command),
    }
}

/// `ostena core account`.
#[cfg(target_os = "linux")]
fn run_account(command: CoreAccountCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreAccountCommand::Add {
            config,
            resource,
            name,
        } => inv::account_add(&config, &resource, &name),
        CoreAccountCommand::Disable {
            config,
            resource,
            name,
        } => inv::account_enabled(&config, &resource, &name, false),
        CoreAccountCommand::Enable {
            config,
            resource,
            name,
        } => inv::account_enabled(&config, &resource, &name, true),
        CoreAccountCommand::Source {
            config,
            resource,
            name,
            source,
        } => inv::account_source(&config, &resource, &name, source.into()),
    }
}

/// `ostena core resource farm`.
#[cfg(target_os = "linux")]
fn run_farm(command: CoreFarmCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreFarmCommand::Add {
            config,
            resource,
            member,
            certificate_sha256,
            replace,
        } => inv::farm_add(
            &config,
            &resource,
            &member,
            certificate_sha256.as_deref(),
            replace,
        ),
        CoreFarmCommand::Remove {
            config,
            resource,
            member,
        } => inv::farm_remove(&config, &resource, &member),
        CoreFarmCommand::List { config, resource } => inv::farm_list(&config, resource.as_deref()),
        CoreFarmCommand::LoadBalanceInfo {
            config,
            resource,
            info,
        } => inv::farm_load_balance_info(&config, &resource, info.as_deref()),
    }
}

/// `ostena core schedule`.
#[cfg(target_os = "linux")]
fn run_schedule(command: CoreScheduleCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreScheduleCommand::Create {
            config,
            name,
            zone,
            target_zone,
            slots,
        } => inv::schedule_create(&config, &name, &zone, target_zone, &slots),
        CoreScheduleCommand::List { config } => inv::schedule_list(&config),
    }
}

/// `ostena core network`.
#[cfg(target_os = "linux")]
fn run_network(command: CoreNetworkCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreNetworkCommand::Create {
            config,
            name,
            prefixes,
        } => inv::network_create(&config, &name, &prefixes),
        CoreNetworkCommand::List { config } => inv::network_list(&config),
    }
}

/// `ostena core approval`.
#[cfg(target_os = "linux")]
fn run_approval(command: CoreApprovalCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreApprovalCommand::Require {
            config,
            scope,
            approvals,
            ticket,
        } => inv::approval_require(
            &config,
            scope.resource.as_deref(),
            scope.account_group.as_deref(),
            approvals,
            ticket,
        ),
        CoreApprovalCommand::Remove { config, scope } => inv::approval_remove(
            &config,
            scope.resource.as_deref(),
            scope.account_group.as_deref(),
        ),
        CoreApprovalCommand::List { config } => inv::approval_list(&config),
    }
}

/// `ostena core supervision`.
#[cfg(target_os = "linux")]
fn run_supervision(command: CoreSupervisionCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreSupervisionCommand::Require { config, scope } => inv::supervision_require(
            &config,
            scope.resource.as_deref(),
            scope.account_group.as_deref(),
        ),
        CoreSupervisionCommand::Remove { config, scope } => inv::supervision_remove(
            &config,
            scope.resource.as_deref(),
            scope.account_group.as_deref(),
        ),
        CoreSupervisionCommand::List { config } => inv::supervision_list(&config),
    }
}

/// `ostena core account-group`.
#[cfg(target_os = "linux")]
fn run_account_group(command: CoreAccountGroupCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreAccountGroupCommand::Create { config, name } => {
            inv::account_group_create(&config, &name)
        }
        CoreAccountGroupCommand::Add {
            config,
            group,
            account,
        } => inv::account_group_member(&config, &group, &account, true),
        CoreAccountGroupCommand::Remove {
            config,
            group,
            account,
        } => inv::account_group_member(&config, &group, &account, false),
        CoreAccountGroupCommand::List { config } => inv::account_group_list(&config),
    }
}

#[cfg(target_os = "linux")]
fn run_right(command: CoreRightCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreRightCommand::Grant(grant) => inv::right_grant(
            &grant.config,
            &grant.user,
            &grant.resource,
            &grant.account,
            grant.days,
            grant.max_session_mins,
            &grant.allow,
            grant.max_file_mib,
        ),
        CoreRightCommand::List { config } => inv::right_list(&config),
        CoreRightCommand::Revoke { config, right } => inv::right_revoke(&config, &right),
    }
}

#[cfg(target_os = "linux")]
fn run_core_inventory(command: CoreCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreCommand::Group { command } => match command {
            CoreGroupCommand::Add {
                config,
                name,
                id,
                host_names,
            } => inv::group_add(&config, &name, id.as_deref(), &host_names),
            CoreGroupCommand::HostNames {
                config,
                name,
                host_names,
            } => inv::group_host_names(&config, &name, &host_names),
            CoreGroupCommand::Policy { config, name, file } => {
                inv::group_policy(&config, &name, &file)
            }
            CoreGroupCommand::List { config } => inv::group_list(&config),
        },
        CoreCommand::User { command } => run_core_user(command),
        CoreCommand::Resource { command } => run_resource(command),
        CoreCommand::Account { command } => run_account(command),
        CoreCommand::Right { command } => run_right(command),
        CoreCommand::Rule { command } => run_rule(command),
        CoreCommand::AccountGroup { command } => run_account_group(command),
        CoreCommand::Schedule { command } => run_schedule(command),
        CoreCommand::Network { command } => run_network(command),
        CoreCommand::Approval { command } => run_approval(command),
        CoreCommand::Supervision { command } => run_supervision(command),
        CoreCommand::AccessRequest {
            command: CoreAccessRequestCommand::List { config, pending },
        } => core_inventory::access_request_list(&config, pending),
        CoreCommand::Emergency {
            command: CoreEmergencyCommand::List { config, unreviewed },
        } => core_inventory::emergency_list(&config, unreviewed),
        CoreCommand::Login {
            command:
                CoreLoginCommand::Revoke {
                    config,
                    session,
                    reason,
                },
        } => inv::login_revoke(&config, &session, &reason),
        CoreCommand::Retention {
            command: CoreRetentionCommand::Hold { command },
        } => match command {
            CoreHoldCommand::Add {
                config,
                session,
                reason,
            } => inv::hold_add(&config, &session, &reason),
            CoreHoldCommand::Remove {
                config,
                session,
                reason,
            } => inv::hold_remove(&config, &session, &reason),
            CoreHoldCommand::List { config } => inv::hold_list(&config),
        },
        CoreCommand::Access {
            command:
                CoreAccessCommand::Check {
                    config,
                    user,
                    resource,
                    account,
                },
        } => inv::access_check(&config, &user, &resource, &account),
        CoreCommand::Run { .. }
        | CoreCommand::Migrate { .. }
        | CoreCommand::Backup { .. }
        | CoreCommand::Db { .. }
        | CoreCommand::Pair { .. }
        | CoreCommand::Vault { .. }
        | CoreCommand::Agent { .. }
        | CoreCommand::Scim { .. }
        | CoreCommand::Federation { .. }
        | CoreCommand::Review { .. }
        | CoreCommand::SuspendedRight { .. }
        | CoreCommand::Audit { .. }
        | CoreCommand::PortalManifest => ExitCode::FAILURE,
    }
}

/// `ostena core user …`.
#[cfg(target_os = "linux")]
fn run_core_user(command: CoreUserCommand) -> ExitCode {
    use core_inventory as inv;
    match command {
        CoreUserCommand::Add {
            config,
            name,
            display_name,
        } => inv::user_add(&config, &name, &display_name),
        CoreUserCommand::List { config } => inv::user_list(&config),
        CoreUserCommand::Disable { config, name } => inv::user_disable(&config, &name),
        CoreUserCommand::Erase {
            config,
            name,
            reason,
        } => inv::user_erase(&config, &name, &reason),
        CoreUserCommand::SetPassword {
            config,
            name,
            stdin,
        } => core_credential::set_password(&config, &name, stdin),
        CoreUserCommand::TotpEnroll {
            config,
            name,
            confirm,
            stdin,
        } => core_credential::totp_enroll(&config, &name, confirm, stdin),
        CoreUserCommand::TotpReset { config, name } => core_credential::totp_reset(&config, &name),
        CoreUserCommand::Unlock { config, name } => core_credential::unlock(&config, &name),
        CoreUserCommand::RoleGrant {
            config,
            name,
            role,
            despite_advice,
            permissions,
            scope,
            days,
        } => inv::user_role(
            &config,
            &name,
            &role,
            Some(inv::RoleGrantArgs {
                despite_advice,
                permissions,
                scope,
                days,
            }),
        ),
        CoreUserCommand::RoleRevoke { config, name, role } => {
            inv::user_role(&config, &name, &role, None)
        }
    }
}

/// `ostena agent replay-store repair`: logs `replay_store.repaired` or
/// `replay_store.repair_failed` as JSON on standard output.
fn repair_replay_store(
    path: &std::path::Path,
    max_ttl_secs: u64,
    clock_skew_secs: u64,
) -> ExitCode {
    if ostena_common::logging::init(&LoggingConfig::default()).is_err() {
        return ExitCode::FAILURE;
    }
    let now = ostena_grant::unix_now();
    let fence = now
        .saturating_add(max_ttl_secs)
        .saturating_add(clock_skew_secs);
    match ostena_grant::replay::repair(path, now, fence) {
        Ok(report) => {
            tracing::info!(
                event = "replay_store.repaired",
                path = %path.display(),
                backup = %report.backup.display(),
                kept = report.kept,
                dropped = report.dropped,
                truncated_bytes = report.truncated_bytes,
                fence = report.fence,
                "journal anti-rejeu reconstruit ; l'original est conservé"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(
                event = "replay_store.repair_failed",
                path = %path.display(),
                "{e}"
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::{Cli, usage_exit_code};

    #[test]
    fn command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn audit_usage_errors_exit_with_3() {
        let error = Cli::command().error(clap::error::ErrorKind::UnknownArgument, "x");
        assert_eq!(usage_exit_code(&error, &["audit", "verify"]), 3);
        assert_eq!(usage_exit_code(&error, &["core", "audit"]), 3);
        assert_eq!(usage_exit_code(&error, &["core", "agent"]), 2);
        assert_eq!(usage_exit_code(&error, &[]), 2);
        let help = Cli::command().error(clap::error::ErrorKind::DisplayHelp, "x");
        assert_eq!(usage_exit_code(&help, &["core", "audit"]), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_core_config_of_the_package_comes_first() {
        let dir = std::env::temp_dir().join(format!("ostena-core-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let packaged = dir.join("core.toml");
        let legacy = dir.join("ostena.toml");
        assert_eq!(super::core_config_in(&packaged, &legacy), legacy);
        std::fs::write(&packaged, "").unwrap();
        assert_eq!(super::core_config_in(&packaged, &legacy), packaged);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_vnc_resource_needs_no_host_key_and_vnc_options_need_the_port() {
        use clap::Parser;
        let add = |extra: &[&str]| {
            let mut args = vec![
                "ostena", "core", "resource", "add", "kvm", "--host", "10.0.0.4", "--group", "lab",
            ];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };
        assert!(add(&["--vnc-port", "5900"]).is_ok());
        assert!(
            add(&[
                "--vnc-port",
                "5900",
                "--vnc-security",
                "legacy",
                "--vnc-legacy",
                "ard",
                "--vnc-legacy",
                "plain",
                "--vnc-credentials",
                "account",
            ])
            .is_ok()
        );
        assert!(add(&[]).is_err());
        assert!(add(&["--host-key", "k.pub", "--vnc-name", "kvm.example"]).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_emergency_access_is_bounded_and_never_of_a_refusal() {
        use clap::Parser;
        let rule = |extra: &[&str]| {
            let mut args = vec![
                "ostena",
                "core",
                "rule",
                "create",
                "--user",
                "alice",
                "--account",
                "root@srv",
            ];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };
        for (extra, admitted) in [
            (&["--days", "30", "--emergency-mins", "5"][..], true),
            (&["--days", "30", "--emergency-mins", "240"], true),
            (&["--days", "30", "--emergency-mins", "4"], false),
            (&["--days", "30", "--emergency-mins", "241"], false),
            (&["--deny", "--emergency-mins", "30"], false),
        ] {
            assert_eq!(rule(extra).is_ok(), admitted, "{extra:?}");
        }
        assert!(
            Cli::try_parse_from(["ostena", "core", "emergency", "list", "--unreviewed"]).is_ok()
        );
    }
}
