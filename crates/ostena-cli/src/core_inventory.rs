//! `ostena core group|user|resource|account|right|login|access`: the
//! minimal inventory and the SSH authorisation (ADR-0014), administered in
//! the database while the core runs; it is notified of what concerns the
//! agents (policy, SSH host names, login revocations) and applies it at
//! once. Every change is written to the audit chain.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_common::api::administration::{AdminGrant, Permission};
use ostena_common::api::portal::{
    RdpMode, ResourceRdp, ResourceVnc, ResourceWeb, VncCredentials, VncLegacy, VncSecurity, WebMode,
};
use ostena_common::api::web::Role;
use ostena_common::config::scope::PolicySpec;
use ostena_core::CoreError;
use ostena_core::destinations::DestinationError;
use ostena_core::functions::Functions;
use ostena_core::inventory::Custody;
use ostena_core::{access, credential, destinations, erasure, inventory, login, retention, server};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::RdpRemoteAppParams;

use crate::core::{admin, admin_core, fail, init_admin_logging};

const DAY: u64 = 86_400;

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn done(outcome: Result<String, String>) -> ExitCode {
    match outcome {
        Ok(line) => {
            if !line.is_empty() {
                let _ = writeln!(io::stdout(), "{line}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `ostena core group add`: prints the group identifier.
pub(crate) fn group_add(
    path: &Path,
    name: &str,
    id: Option<&str>,
    host_names: &[String],
) -> ExitCode {
    init_admin_logging(path);
    let id = match id.map(Uuid::parse) {
        None => None,
        Some(Some(id)) => Some(id),
        Some(None) => return fail("--id : UUID attendu (minuscules, forme canonique)"),
    };
    done(admin(path, async move |pool| {
        inventory::create_group(&pool, id, name, host_names)
            .await
            .map(|id| id.to_string())
    }))
}

/// `ostena core group host-names`.
pub(crate) fn group_host_names(path: &Path, name: &str, host_names: &[String]) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        inventory::set_group_host_names(&pool, name, host_names)
            .await
            .map(|()| String::new())
    }))
}

/// `ostena core group policy`: the scope policy of the group, from a TOML
/// file with the fields of a `[[scope.policies]]` entry of the agent
/// configuration; prints its version.
pub(crate) fn group_policy(path: &Path, name: &str, file: &Path) -> ExitCode {
    init_admin_logging(path);
    let spec: PolicySpec = match std::fs::read_to_string(file)
        .map_err(|e| e.to_string())
        .and_then(|text| toml::from_str(&text).map_err(|e| e.to_string()))
    {
        Ok(spec) => spec,
        Err(e) => return fail(&format!("{} : {e}", file.display())),
    };
    done(admin(path, async move |pool| {
        inventory::set_group_policy(&pool, name, &spec)
            .await
            .map(|v| format!("politique du groupe {name} : version {v}"))
    }))
}

/// `ostena core group list`.
pub(crate) fn group_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_groups(&pool).await).map(|groups| {
            let mut out = String::from("groupe\tnom\tnoms d'hôte SSH\tpolitique");
            for g in groups {
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}\t{}",
                    g.id,
                    g.name,
                    if g.ssh_host_names.is_empty() {
                        "-".to_owned()
                    } else {
                        g.ssh_host_names.join(",")
                    },
                    g.policy_version
                        .map_or_else(|| "-".to_owned(), |v| format!("v{v}"))
                );
            }
            out
        }),
    )
}

/// `ostena core user add`: prints the user identifier.
pub(crate) fn user_add(path: &Path, name: &str, display_name: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        inventory::add_user(&pool, name, display_name)
            .await
            .map(|id| id.to_string())
    }))
}

/// `ostena core user list`.
pub(crate) fn user_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| {
            let users = inventory::list_users(&pool).await?;
            let mut rows = Vec::with_capacity(users.len());
            for u in users {
                let state = credential::state(&pool, u.id).await?;
                rows.push((u, state));
            }
            Ok(rows)
        })
        .map(|rows| {
            let mut out =
                String::from("utilisateur\tnom\tnom affiché\tétat\tmot de passe\ttotp\tverrouillé");
            for (u, c) in rows {
                let yes = |b: bool| if b { "oui" } else { "non" };
                let totp = if c.totp_pending {
                    "en attente"
                } else {
                    yes(c.totp)
                };
                let locked = c
                    .locked_until
                    .map_or_else(|| "-".to_owned(), ostena_common::logging::utc_text);
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}\t{}\t{}\t{totp}\t{locked}",
                    u.id,
                    u.name,
                    u.display_name,
                    u.state,
                    yes(c.password)
                );
            }
            out
        }),
    )
}

/// `ostena core user disable`: also revokes their login sessions.
pub(crate) fn user_disable(path: &Path, name: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        inventory::disable_user(&pool, name).await.map(|n| {
            format!("{name} désactivé, facteurs supprimés, {n} session(s) de connexion révoquée(s)")
        })
    }))
}

/// `ostena core user erase` (ADR-0033, section 7).
pub(crate) fn user_erase(path: &Path, name: &str, reason: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin_core(path, async move |pool, core| {
        let mac = server::load_reason_mac(&core, server::credentials_directory().as_deref())?;
        erasure::erase_user(
            &pool,
            name,
            reason,
            mac.as_ref(),
            core.retention().accounts_days,
            &erasure::directories(&core),
            now(),
        )
        .await
        .map(|id| {
            format!(
                "{name} effacé (compte {id}) ; notez le motif dans votre registre, le bastion \
                 n'en garde que l'empreinte"
            )
        })
    }))
}

/// The options of `ostena core user role-grant`.
pub(crate) struct RoleGrantArgs {
    /// Give an incompatible role despite the advice (ADR-0052).
    pub despite_advice: bool,
    /// These permissions of the role alone (ADR-0057); empty: all.
    pub permissions: Vec<String>,
    /// The name of the group it is limited to.
    pub scope: Option<String>,
    /// Days until its end.
    pub days: Option<u32>,
}

impl RoleGrantArgs {
    /// What is given of `role`, but for its scope.
    fn of(&self, role: Role) -> Result<AdminGrant, String> {
        let permissions = self
            .permissions
            .iter()
            .map(|p| {
                Permission::parse(p).ok_or_else(|| {
                    let all: Vec<_> = Permission::ALL
                        .into_iter()
                        .filter(|p| p.role() == role)
                        .map(Permission::as_str)
                        .collect();
                    format!(
                        "permission « {} » inconnue ; pour ce rôle : {}",
                        p.escape_debug(),
                        all.join(", ")
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AdminGrant {
            permissions: (!permissions.is_empty()).then_some(permissions),
            valid_until: self.days.map(|d| now() + u64::from(d) * 86_400),
            ..AdminGrant::whole(role)
        })
    }
}

/// `ostena core user role-grant|role-revoke`: a role of the portal
/// (ADR-0020). `grant` says how it is given; `None` takes the role back.
pub(crate) fn user_role(
    path: &Path,
    name: &str,
    role: &str,
    grant: Option<RoleGrantArgs>,
) -> ExitCode {
    init_admin_logging(path);
    let Some(role) = Role::parse(role) else {
        return fail(&format!(
            "rôle « {} » inconnu : admin, policy, audit ou supervisor attendu",
            role.escape_debug()
        ));
    };
    let part = match grant.as_ref().map(|g| g.of(role)).transpose() {
        Ok(part) => part,
        Err(e) => return fail(&e),
    };
    done(admin_core(path, async move |pool, core| {
        let changed = if let (Some(mut part), Some(args)) = (part, &grant) {
            if let Some(group) = &args.scope {
                part.scope = Some(inventory::scope_id(&pool, role, group).await?);
            }
            let part = part
                .checked()
                .map_err(|e| CoreError::Invalid(e.to_string()))?;
            let separation = ostena_core::policy::separation(&core.admin);
            let admin = inventory::Admin::Database;
            inventory::grant_role_by(&pool, admin, name, &part, separation, args.despite_advice)
                .await?
        } else {
            inventory::revoke_role(&pool, name, role).await?
        };
        let given = grant.is_some();
        let roles = inventory::user_roles(&pool, name).await?;
        let list: Vec<_> = roles.iter().map(|r| r.as_str()).collect();
        let what = match (given, changed) {
            (true, true) => "rôle accordé",
            (true, false) => "rôle déjà accordé",
            (false, true) => "rôle retiré",
            (false, false) => "rôle déjà absent",
        };
        Ok(format!("{name} : {what} ; rôles : {}", list.join(", ")))
    }))
}

/// The arguments of `ostena core resource add`.
pub(crate) struct NewResourceArgs {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub group: String,
    /// The `ssh_host_ecdsa_key.pub` file of the target.
    pub host_key: Option<PathBuf>,
    /// The RDP settings (ADR-0019).
    pub rdp: Option<ResourceRdp>,
    /// `--rdp-mode` as typed, checked here.
    pub rdp_mode: String,
    /// The settings of a web application (ADR-0030).
    pub web: Option<ResourceWeb>,
    /// `--web-mode` as typed, checked here.
    pub web_mode: String,
    /// The VNC settings as typed (ADR-0029), checked here.
    pub vnc: Option<VncArgs>,
}

/// The VNC flags of `ostena core resource add`, as typed.
pub(crate) struct VncArgs {
    pub port: u16,
    pub security: String,
    pub target_name: Option<String>,
    pub certificate_sha256: Option<String>,
    pub legacy: Vec<String>,
    pub credentials: String,
}

/// The VNC settings of `args`, each name checked.
fn vnc_settings(args: &VncArgs) -> Result<inventory::VncSettings, String> {
    let security =
        VncSecurity::parse(&args.security).ok_or("--vnc-security : vencrypt ou legacy")?;
    let credentials = VncCredentials::parse(&args.credentials)
        .ok_or("--vnc-credentials : none, password ou account")?;
    let legacy = args
        .legacy
        .iter()
        .map(|l| {
            VncLegacy::parse(l)
                .ok_or_else(|| format!("--vnc-legacy « {l} » : ard, vnc_auth, none ou plain"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    inventory::VncSettings::of(&ResourceVnc {
        port: args.port,
        security,
        target_name: args.target_name.clone(),
        certificate_sha256: args.certificate_sha256.clone(),
        legacy,
        credentials,
    })
    .map_err(|e| e.to_string())
}

/// `ostena core resource add`: the pinned host key comes from the
/// `ssh_host_ecdsa_key.pub` file of the target, the RDP settings from the
/// options; prints the identifier.
pub(crate) fn resource_add(path: &Path, args: &NewResourceArgs) -> ExitCode {
    init_admin_logging(path);
    let key = match &args.host_key {
        None => None,
        Some(file) => match std::fs::read_to_string(file)
            .map_err(|e| e.to_string())
            .and_then(|line| inventory::parse_host_key(&line).map_err(|e| e.to_string()))
        {
            Ok(key) => Some(key),
            Err(e) => return fail(&format!("{} : {e}", file.display())),
        },
    };
    if RdpMode::parse(&args.rdp_mode).is_none() {
        return fail("--rdp-mode : restricted_admin, delegation ou entra");
    }
    let rdp = match args
        .rdp
        .as_ref()
        .map(inventory::RdpSettings::of)
        .transpose()
    {
        Ok(rdp) => rdp,
        Err(e) => return fail(&e.to_string()),
    };
    if WebMode::parse(&args.web_mode).is_none() {
        return fail("--web-mode : proxy ou isolated");
    }
    let web = match args
        .web
        .as_ref()
        .map(inventory::WebSettings::of)
        .transpose()
    {
        Ok(web) => web,
        Err(e) => return fail(&e.to_string()),
    };
    let vnc = match args.vnc.as_ref().map(vnc_settings).transpose() {
        Ok(vnc) => vnc,
        Err(e) => return fail(&e),
    };
    done(admin(path, async move |pool| {
        inventory::add_resource_by(
            &pool,
            inventory::Admin::Database,
            &inventory::NewTarget {
                name: &args.name,
                host: &args.host,
                port: args.port,
                group: &args.group,
                ssh_host_key: key.as_ref(),
                rdp: rdp.as_ref(),
                web: web.as_ref(),
                vnc: vnc.as_ref(),
            },
        )
        .await
        .map(|id| id.to_string())
    }))
}

/// The VNC column of `ostena core resource list`: port, security, legacy
/// types or trust, credentials.
fn vnc_label(vnc: &ResourceVnc) -> String {
    let trust = match vnc.security {
        VncSecurity::Vencrypt if vnc.certificate_sha256.is_some() => "épinglé".to_owned(),
        VncSecurity::Vencrypt => "pki".to_owned(),
        VncSecurity::Legacy => vnc
            .legacy
            .iter()
            .map(|l| l.as_str())
            .collect::<Vec<_>>()
            .join(","),
    };
    format!(
        "{}:{} {} {trust} {}",
        vnc.target_name.as_deref().unwrap_or("-"),
        vnc.port,
        vnc.security.as_str(),
        vnc.credentials.as_str()
    )
}

/// `ostena core resource list`.
pub(crate) fn resource_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_resources(&pool).await).map(|resources| {
            let mut out = String::from(
                "ressource\tnom\tcible\tgroupe\tclé épinglée\trdp\tvnc\tweb\tcomptes\tnom affiché",
            );
            for r in resources {
                let rdp = r.rdp.as_ref().map_or_else(
                    || "-".to_owned(),
                    |rdp| {
                        format!(
                            "{}:{} {}{}{}{}",
                            rdp.target_name.as_deref().unwrap_or(&r.host),
                            rdp.port,
                            rdp.mode.as_str(),
                            if rdp.certificate_sha256.is_some() {
                                " épinglé"
                            } else {
                                ""
                            },
                            r.remote_app
                                .as_ref()
                                .map_or_else(String::new, |app| format!(" application={app}")),
                            if r.target_ends_sessions {
                                " fermeture=windows"
                            } else {
                                ""
                            }
                        )
                    },
                );
                let web = r.web.as_ref().map_or_else(
                    || "-".to_owned(),
                    |web| {
                        format!(
                            "{} {}{}{}",
                            web.origins.join(","),
                            web.mode.as_str(),
                            if web.spki_sha256.is_empty() {
                                " pki"
                            } else {
                                " épinglé"
                            },
                            if web.tls12 { " tls1.2" } else { "" }
                        )
                    },
                );
                let vnc = r.vnc.as_ref().map_or_else(|| "-".to_owned(), vnc_label);
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}:{}\t{}\t{}\t{rdp}\t{vnc}\t{web}\t{}\t{}",
                    r.id,
                    r.name,
                    r.host,
                    r.port,
                    r.group,
                    if r.host_key_pinned { "oui" } else { "non" },
                    if r.accounts.is_empty() {
                        "-".to_owned()
                    } else {
                        let label = |account: &String| {
                            let kept = if r.at_vault.contains(account) {
                                " (coffre)"
                            } else if r.in_laps.contains(account) {
                                " (LAPS)"
                            } else {
                                ""
                            };
                            format!("{account}{kept}")
                        };
                        r.accounts.iter().map(label).collect::<Vec<_>>().join(",")
                    },
                    r.display_name.as_deref().unwrap_or("-")
                );
            }
            out
        }),
    )
}

/// `ostena core account add`.
pub(crate) fn account_add(path: &Path, resource: &str, account: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        inventory::add_account(&pool, resource, account)
            .await
            .map(|id| id.to_string())
    }))
}

/// `ostena core account source`.
pub(crate) fn account_source(
    path: &Path,
    resource: &str,
    account: &str,
    custody: Custody,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let by = inventory::Admin::Database;
        let changed = inventory::set_account_custody(&pool, by, resource, account, custody).await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core right grant`: SSH, for `days` (1 to 366), sessions of at
/// most `max_session_mins`, with the functions of `allow` (none by
/// default); prints the right identifier.
#[expect(clippy::too_many_arguments, reason = "the options of the command")]
pub(crate) fn right_grant(
    path: &Path,
    user: &str,
    resource: &str,
    account: &str,
    days: u64,
    max_session_mins: u32,
    allow: &[String],
    max_file_mib: Option<NonZeroU16>,
) -> ExitCode {
    init_admin_logging(path);
    if !(1..=366).contains(&days) {
        return fail("--days : 1 à 366 jours (la fin d'un droit est obligatoire)");
    }
    let functions = match Functions::parse(allow) {
        Ok(functions) => functions,
        Err(e) => return fail(&format!("--allow : {e}")),
    };
    let until = now() + days * DAY;
    let max = max_session_mins.saturating_mul(60);
    done(admin(path, async move |pool| {
        inventory::grant_right(
            &pool,
            user,
            resource,
            account,
            until,
            max,
            functions,
            max_file_mib,
        )
        .await
        .map(|id| id.to_string())
    }))
}

/// `ostena core right list`.
pub(crate) fn right_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_rights(&pool).await).map(|rights| {
            let mut out = String::from(
                "droit\tutilisateur\tcompte\tprotocole\tfin\tsession max (s)\tfonctions\trévoqué\tfichier max (Mio)",
            );
            for r in rights {
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}@{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    r.id,
                    r.user,
                    r.account,
                    r.resource,
                    r.protocol,
                    r.valid_until,
                    r.max_session_secs,
                    r.functions.label(),
                    if r.revoked { "oui" } else { "non" },
                    file_limit(r.max_file_mib)
                );
            }
            out
        }),
    )
}

/// `ostena core right revoke`.
pub(crate) fn right_revoke(path: &Path, right: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(right) = Uuid::parse(right) else {
        return fail("identifiant de droit : UUID attendu (minuscules, forme canonique)");
    };
    done(admin(path, async move |pool| {
        inventory::revoke_right(&pool, right)
            .await
            .map(|()| String::new())
    }))
}

/// A limit on the files transferred, in MiB, as listed.
fn file_limit(limit: Option<NonZeroU16>) -> String {
    limit.map_or_else(|| "-".to_owned(), |m| m.to_string())
}

/// `account@resource`, split at its last `@`.
fn account_at(value: &str) -> Result<(&str, &str), String> {
    value
        .rsplit_once('@')
        .filter(|(a, r)| !a.is_empty() && !r.is_empty())
        .map(|(account, resource)| (resource, account))
        .ok_or_else(|| format!("compte « {value} » : account@resource attendu"))
}

/// The arguments of `ostena core rule create`.
pub(crate) struct RuleArgs<'a> {
    pub(crate) config: &'a Path,
    pub(crate) user: Option<&'a str>,
    pub(crate) user_group: Option<&'a str>,
    pub(crate) account: Option<&'a str>,
    pub(crate) account_group: Option<&'a str>,
    pub(crate) protocols: &'a [String],
    pub(crate) deny: bool,
    pub(crate) deny_functions: &'a [String],
    pub(crate) days: Option<u64>,
    pub(crate) max_session_mins: u32,
    pub(crate) allow: &'a [String],
    pub(crate) max_file_mib: Option<NonZeroU16>,
    pub(crate) schedule: Option<&'a str>,
    pub(crate) network: Option<&'a str>,
    pub(crate) emergency_mins: Option<u32>,
    pub(crate) no_end: bool,
    pub(crate) on_request: bool,
}

/// The rule asked by `args`, checked as far as the command line can.
fn new_rule<'a>(args: &RuleArgs<'a>, now: u64) -> Result<inventory::NewRule<'a>, String> {
    let subject = match (args.user, args.user_group) {
        (Some(user), None) => inventory::RuleSubject::User(user),
        (None, Some(group)) => inventory::RuleSubject::Group(group),
        _ => return Err("--user ou --user-group, l'un des deux".into()),
    };
    let target = match (args.account, args.account_group) {
        (Some(account), None) => {
            let (resource, account) = account_at(account)?;
            inventory::RuleTarget::Account { resource, account }
        }
        (None, Some(group)) => inventory::RuleTarget::Group(group),
        _ => return Err("--account ou --account-group, l'un des deux".into()),
    };
    let protocols = if args.protocols.is_empty() {
        vec![ostena_policy::Protocol::Ssh]
    } else {
        args.protocols
            .iter()
            .map(|p| {
                ostena_policy::Protocol::parse(p)
                    .ok_or_else(|| format!("--protocol « {p} » : ssh, rdp, vnc ou web"))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let effect = if args.deny {
        inventory::RuleEffect::Deny
    } else if !args.deny_functions.is_empty() {
        inventory::RuleEffect::DenyFunctions(
            Functions::parse(args.deny_functions).map_err(|e| format!("--deny-function : {e}"))?,
        )
    } else {
        inventory::RuleEffect::Allow {
            functions: Functions::parse(args.allow).map_err(|e| format!("--allow : {e}"))?,
            max_session_secs: args.max_session_mins.saturating_mul(60),
            max_file_mib: args.max_file_mib,
            emergency_secs: args.emergency_mins.map(|m| m.saturating_mul(60)),
        }
    };
    let valid_until = match args.days {
        // The reserved end of what has none (ADR-0052, section 5).
        None if args.no_end => Some(ostena_policy::NO_END),
        Some(days) if (1..=366).contains(&days) => Some(now + days * DAY),
        Some(_) => return Err("--days : 1 à 366 jours".into()),
        None => None,
    };
    Ok(inventory::NewRule {
        subject,
        target,
        protocols,
        effect,
        valid_until,
        schedule: args.schedule,
        network: args.network,
        on_request: args.on_request,
    })
}

/// `ostena core rule create`: prints the rule identifier.
pub(crate) fn rule_create(args: &RuleArgs<'_>) -> ExitCode {
    init_admin_logging(args.config);
    let rule = match new_rule(args, now()) {
        Ok(rule) => rule,
        Err(e) => return fail(&e),
    };
    let emergency = args.emergency_mins.is_some();
    done(admin_core(args.config, async move |pool, config| {
        // Nothing would open: said now rather than on the day it is needed.
        if emergency && config.approval.emergency.is_none() {
            return Err(CoreError::Invalid(
                "--emergency-mins : aucun accès d'urgence sans [core.approval.emergency]".into(),
            ));
        }
        inventory::create_rule(&pool, &rule)
            .await
            .map(|id| id.to_string())
    }))
}

/// `ostena core rule list`.
pub(crate) fn rule_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_rules(&pool).await).map(|rules| {
            let mut out = String::from(
                "règle	sujet	cible	protocoles	effet	fonctions	session max (s)	fin	fenêtre	révoquée	fichier max (Mio)	urgence (s)	sur demande	réseau d'origine",
            );
            for r in rules {
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    r.id,
                    r.subject,
                    r.target,
                    r.protocols.join(","),
                    r.effect,
                    r.functions.label(),
                    r.max_session_secs
                        .map_or_else(|| "-".into(), |s| s.to_string()),
                    match r.valid_until {
                        None => "-".to_owned(),
                        Some(ostena_policy::NO_END) => "sans fin".to_owned(),
                        Some(until) => until.to_string(),
                    },
                    r.schedule.as_deref().unwrap_or("-"),
                    if r.revoked { "oui" } else { "non" },
                    file_limit(r.max_file_mib),
                    match (r.emergency_secs, r.of_emergency) {
                        (Some(secs), _) => secs.to_string(),
                        (None, true) => "ouverte en urgence".to_owned(),
                        (None, false) => "-".to_owned(),
                    },
                    if r.on_request { "oui" } else { "non" },
                    r.network.as_deref().unwrap_or("-"),
                );
            }
            out
        }),
    )
}

/// `ostena core rule revoke`.
pub(crate) fn rule_revoke(path: &Path, rule: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(rule) = Uuid::parse(rule) else {
        return fail("identifiant de règle : UUID attendu (minuscules, forme canonique)");
    };
    done(admin(path, async move |pool| {
        inventory::revoke_rule(&pool, rule)
            .await
            .map(|()| String::new())
    }))
}

/// `ostena core schedule create`: prints the window identifier.
pub(crate) fn schedule_create(
    path: &Path,
    name: &str,
    zone: &str,
    target_zone: bool,
    slots: &[String],
) -> ExitCode {
    init_admin_logging(path);
    let slots = match slots
        .iter()
        .map(|s| ostena_policy::schedule::parse_slot(s))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(slots) => slots,
        Err(e) => return fail(&format!("--slot : {e}")),
    };
    done(admin(path, async move |pool| {
        inventory::create_schedule(
            &pool,
            &inventory::NewSchedule {
                name,
                time_zone: zone,
                target_zone,
                slots,
            },
        )
        .await
        .map(|id| id.to_string())
    }))
}

/// `ostena core schedule list`.
pub(crate) fn schedule_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_schedules(&pool).await).map(|schedules| {
            let mut out = String::from("fenêtre	fuseau	fuseau de la cible	plages");
            for s in schedules {
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}\t{}",
                    s.name,
                    s.time_zone,
                    if s.target_zone { "oui" } else { "non" },
                    s.slots.join(" ")
                );
            }
            out
        }),
    )
}

/// `ostena core network create`: prints the network identifier.
pub(crate) fn network_create(path: &Path, name: &str, prefixes: &[String]) -> ExitCode {
    init_admin_logging(path);
    let mut parsed = Vec::with_capacity(prefixes.len());
    for text in prefixes {
        let Some(prefix) = ostena_policy::Prefix::parse(text) else {
            return fail(&format!(
                "--prefix « {text} » : comme 10.2.0.0/16 ou 2001:db8::/32, sans bit après la longueur"
            ));
        };
        parsed.push(prefix);
    }
    done(admin(path, async move |pool| {
        inventory::create_network(
            &pool,
            &inventory::NewNetwork {
                name,
                prefixes: parsed,
            },
        )
        .await
        .map(|id| id.to_string())
    }))
}

/// `ostena core network list`.
pub(crate) fn network_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_networks(&pool).await).map(|networks| {
            let mut out = String::from("réseau	préfixes");
            for n in networks {
                let _ = write!(out, "\n{}\t{}", n.name, n.prefixes.join(" "));
            }
            out
        }),
    )
}

/// `ostena core access-request list`.
pub(crate) fn access_request_list(path: &Path, pending: bool) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let requests = if pending {
            ostena_core::approval::list(&pool, None, None, now).await?
        } else {
            ostena_core::approval::list_all(&pool).await?
        };
        let mut out = String::from(
            "demande\tétat\tdemandeur\tcompte\tprotocole\tdurée (s)\tcréée\tdécidée par\tmotif\t\
             fonctions\tapprobations\tapprouvée par\tticket",
        );
        for r in requests {
            let or_dash = |list: Vec<&str>| {
                if list.is_empty() {
                    "-".to_owned()
                } else {
                    list.join(",")
                }
            };
            let _ = write!(
                out,
                "\n{}\t{}\t{}\t{}@{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}/{}\t{}\t{}",
                r.id,
                r.state.as_str(),
                r.requester,
                r.account,
                r.resource,
                r.protocol.as_str(),
                r.duration_secs,
                r.created_at,
                r.decided_by.as_deref().unwrap_or("-"),
                r.reason.replace(['\n', '\t'], " "),
                or_dash(r.functions.iter().map(String::as_str).collect()),
                r.approvals.len(),
                r.approvals_required,
                or_dash(r.approvals.iter().map(|a| a.approver.as_str()).collect()),
                r.ticket.as_deref().unwrap_or("-"),
            );
        }
        Ok(out)
    }))
}

/// `ostena core emergency list`.
pub(crate) fn emergency_list(path: &Path, unreviewed: bool) -> ExitCode {
    use ostena_common::api::emergency::{EmergencyState, Verdict};
    use ostena_common::logging::utc_text;
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let accesses =
            ostena_core::emergency::list(&pool, ostena_core::emergency::Whose::Everybody, now())
                .await?;
        let mut out = String::from(
            "accès d'urgence\tétat\tutilisateur\tcompte\tprotocole\touvert\tfin\tsessions\t\
             motif\tticket\tréponse du système de tickets\trevue avant\trevu par\tconclusion\t\
             note de revue",
        );
        for a in accesses {
            if unreviewed && a.state == EmergencyState::Reviewed {
                continue;
            }
            let state = match a.state {
                EmergencyState::Active => "ouvert",
                EmergencyState::ToReview if a.overdue => "revue en retard",
                EmergencyState::ToReview => "à revoir",
                EmergencyState::Reviewed => "revu",
            };
            let review = a.review.as_ref();
            let _ = write!(
                out,
                "\n{}\t{state}\t{}\t{}@{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                a.id,
                a.user,
                a.account,
                a.resource,
                a.protocol.as_str(),
                utc_text(a.opened_at),
                utc_text(a.until),
                a.sessions,
                a.reason.replace(['\n', '\t'], " "),
                a.ticket.as_deref().unwrap_or("-"),
                a.ticket_check.as_str(),
                utc_text(a.review_due_at),
                review.map_or("-", |r| r.by.as_str()),
                review.map_or("-", |r| match r.verdict {
                    Verdict::Justified => "justifié",
                    Verdict::NotJustified => "non justifié",
                }),
                review.map_or_else(|| "-".to_owned(), |r| r.note.replace(['\n', '\t'], " ")),
            );
        }
        Ok(out)
    }))
}

/// What a requirement applies to; the options are exclusive (clap).
fn requirement_scope<'a>(
    resource: Option<&'a str>,
    group: Option<&'a str>,
) -> inventory::RequirementScope<'a> {
    match (resource, group) {
        (Some(resource), _) => inventory::RequirementScope::Resource(resource),
        (None, Some(group)) => inventory::RequirementScope::AccountGroup(group),
        (None, None) => inventory::RequirementScope::Everything,
    }
}

/// `ostena core approval require`.
pub(crate) fn approval_require(
    path: &Path,
    resource: Option<&str>,
    group: Option<&str>,
    approvals: u8,
    ticket: bool,
) -> ExitCode {
    init_admin_logging(path);
    done(admin_core(path, async move |pool, core| {
        if ticket && core.approval.ticket_formats.is_empty() {
            return Err(CoreError::Invalid(
                "--ticket : aucun format dans core.approval.ticket_formats ; toute demande \
                 serait refusée (APR-E016)"
                    .into(),
            ));
        }
        inventory::set_requirement(
            &pool,
            inventory::Admin::Database,
            requirement_scope(resource, group),
            inventory::Requirement { approvals, ticket },
        )
        .await
        .map(|()| String::new())
    }))
}

/// `ostena core approval remove`.
pub(crate) fn approval_remove(
    path: &Path,
    resource: Option<&str>,
    group: Option<&str>,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let removed = inventory::remove_requirement(
            &pool,
            inventory::Admin::Database,
            requirement_scope(resource, group),
        )
        .await?;
        Ok(if removed {
            String::new()
        } else {
            "rien à retirer".into()
        })
    }))
}

/// `ostena core approval list`.
pub(crate) fn approval_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_requirements(&pool).await).map(|rows| {
            let mut out = String::from("portée\tapprobations\tticket\tposée par");
            for r in rows {
                let scope = scope_label(r.resource.as_deref(), r.account_group.as_deref());
                let _ = write!(
                    out,
                    "\n{scope}\t{}\t{}\t{}",
                    r.requirement.approvals,
                    if r.requirement.ticket { "oui" } else { "non" },
                    r.set_by
                );
            }
            out
        }),
    )
}

/// `ostena core supervision require`.
pub(crate) fn supervision_require(
    path: &Path,
    resource: Option<&str>,
    group: Option<&str>,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let added = inventory::require_supervision(
            &pool,
            inventory::Admin::Database,
            requirement_scope(resource, group),
        )
        .await?;
        Ok(if added {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core supervision remove`.
pub(crate) fn supervision_remove(
    path: &Path,
    resource: Option<&str>,
    group: Option<&str>,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let removed = inventory::remove_supervision(
            &pool,
            inventory::Admin::Database,
            requirement_scope(resource, group),
        )
        .await?;
        Ok(if removed {
            String::new()
        } else {
            "rien à retirer".into()
        })
    }))
}

/// `ostena core supervision list`.
pub(crate) fn supervision_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| inventory::list_supervision(&pool).await).map(|rows| {
            let mut out = String::from("portée\tposée par");
            for r in rows {
                let scope = scope_label(r.resource.as_deref(), r.account_group.as_deref());
                let _ = write!(out, "\n{scope}\t{}", r.set_by);
            }
            out
        }),
    )
}

/// A scope, as listed.
fn scope_label(resource: Option<&str>, group: Option<&str>) -> String {
    match (resource, group) {
        (Some(resource), _) => format!("ressource {resource}"),
        (None, Some(group)) => format!("groupe de comptes {group}"),
        (None, None) => "tout".to_owned(),
    }
}

/// A refusal of the destinations, as the commands print it.
fn plainly(e: DestinationError) -> CoreError {
    match e {
        DestinationError::Field(_, message) => CoreError::Invalid(message),
        DestinationError::Core(e) => e,
    }
}

fn unless_changed(changed: bool) -> String {
    if changed {
        String::new()
    } else {
        "inchangé".into()
    }
}

/// `ostena core resource disable` and `enable`.
pub(crate) fn resource_enabled(path: &Path, name: &str, enabled: bool) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let id = destinations::id_of(&pool, name).await?;
        destinations::set_enabled(&pool, inventory::Admin::Database, id, enabled)
            .await
            .map(unless_changed)
            .map_err(plainly)
    }))
}

/// `ostena core resource delete`.
pub(crate) fn resource_delete(path: &Path, name: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let id = destinations::id_of(&pool, name).await?;
        destinations::delete(&pool, inventory::Admin::Database, id)
            .await
            .map_err(plainly)?;
        Ok(String::new())
    }))
}

/// `ostena core account disable` and `enable`.
pub(crate) fn account_enabled(
    path: &Path,
    resource: &str,
    account: &str,
    enabled: bool,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let id = destinations::id_of(&pool, resource).await?;
        destinations::set_account_enabled(&pool, inventory::Admin::Database, id, account, enabled)
            .await
            .map(unless_changed)
            .map_err(plainly)
    }))
}

/// `ostena core resource time-zone`.
pub(crate) fn resource_time_zone(path: &Path, name: &str, zone: Option<&str>) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let changed = inventory::set_resource_time_zone(&pool, name, zone).await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core resource display-name`.
pub(crate) fn resource_display_name(
    path: &Path,
    name: &str,
    display_name: Option<&str>,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let changed = inventory::set_resource_display_name_by(
            &pool,
            inventory::Admin::Database,
            name,
            display_name,
        )
        .await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core resource farm add`.
pub(crate) fn farm_add(
    path: &Path,
    resource: &str,
    member: &str,
    certificate_sha256: Option<&str>,
    replace: bool,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let changed = inventory::set_farm_member(
            &pool,
            inventory::Admin::Database,
            resource,
            member,
            certificate_sha256,
            replace,
        )
        .await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core resource farm remove`.
pub(crate) fn farm_remove(path: &Path, resource: &str, member: &str) -> ExitCode {
    use inventory::FarmRemoval;
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        Ok(
            match inventory::remove_farm_member(&pool, inventory::Admin::Database, resource, member)
                .await?
            {
                FarmRemoval::Absent => "déjà absent".into(),
                FarmRemoval::Removed => String::new(),
                FarmRemoval::Last => format!(
                    "dernier membre retiré : « {resource} » n'a plus de ferme, ses redirections \
                     sont refusées"
                ),
            },
        )
    }))
}

/// `ostena core resource farm load-balance-info`.
pub(crate) fn farm_load_balance_info(path: &Path, resource: &str, info: Option<&str>) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let changed =
            inventory::set_load_balance_info(&pool, inventory::Admin::Database, resource, info)
                .await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core resource remote-app`.
pub(crate) fn resource_remote_app(
    path: &Path,
    resource: &str,
    program: Option<String>,
    arguments: Option<String>,
) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let app = program.map(|program| RdpRemoteAppParams { program, arguments });
        let changed = inventory::set_remote_app(&pool, resource, app.as_ref()).await?;
        Ok(if changed {
            String::new()
        } else {
            "inchangé".into()
        })
    }))
}

/// `ostena core resource session-end`.
pub(crate) fn resource_session_end(path: &Path, resource: &str, by_target: bool) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        let changed = inventory::set_target_ends_sessions(&pool, resource, by_target).await?;
        Ok(match (changed, by_target) {
            (false, _) => "inchangé".into(),
            (true, false) => String::new(),
            (true, true) => "la stratégie de la cible doit fermer les sessions déconnectées \
                             après 1 minute : docs/exploitation/agent-installation.md"
                .into(),
        })
    }))
}

/// `ostena core resource farm list`: one line per host.
pub(crate) fn farm_list(path: &Path, resource: Option<&str>) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async move |pool| {
            inventory::list_farms(&pool, resource).await
        })
        .map(|farms| {
            let mut out =
                String::from("ressource\tmembre\tport\tempreinte\tinformation de répartition");
            for farm in farms {
                for member in &farm.members {
                    let _ = write!(
                        out,
                        "\n{}\t{}\t{}\t{}\t{}",
                        farm.resource,
                        member.name,
                        farm.port,
                        member.certificate_sha256.as_deref().unwrap_or("pki"),
                        farm.load_balance_info.as_deref().unwrap_or("-"),
                    );
                }
            }
            out
        }),
    )
}

/// `ostena core account-group create`: prints the group identifier.
pub(crate) fn account_group_create(path: &Path, name: &str) -> ExitCode {
    init_admin_logging(path);
    done(admin(path, async move |pool| {
        inventory::create_account_group(&pool, name)
            .await
            .map(|id| id.to_string())
    }))
}

/// `ostena core account-group add|remove`.
pub(crate) fn account_group_member(path: &Path, group: &str, account: &str, add: bool) -> ExitCode {
    init_admin_logging(path);
    let (resource, account) = match account_at(account) {
        Ok(parts) => parts,
        Err(e) => return fail(&e),
    };
    done(admin(path, async move |pool| {
        let changed = if add {
            inventory::add_account_group_member(&pool, group, resource, account).await?
        } else {
            inventory::remove_account_group_member(&pool, group, resource, account).await?
        };
        Ok(if changed {
            String::new()
        } else if add {
            "déjà membre".into()
        } else {
            "pas membre".into()
        })
    }))
}

/// `ostena core account-group list`.
pub(crate) fn account_group_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| {
            inventory::list_account_groups(&pool).await
        })
        .map(|groups| {
            let mut out = String::from("groupe	comptes");
            for (name, members) in groups {
                let _ = write!(out, "\n{name}\t{}", members.join(","));
            }
            out
        }),
    )
}

/// `ostena core login revoke`: the agents concerned cut its SSH sessions.
pub(crate) fn login_revoke(path: &Path, session: &str, reason: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(session) = Uuid::parse(session) else {
        return fail("session de connexion : UUID attendu (minuscules, forme canonique)");
    };
    done(admin(path, async move |pool| {
        login::revoke_session(&pool, session, reason)
            .await
            .map(|()| String::new())
    }))
}

/// `ostena core retention hold add`: the recording already purged is said.
pub(crate) fn hold_add(path: &Path, session: &str, reason: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(session) = Uuid::parse(session) else {
        return fail("session d'accès : UUID attendu (minuscules, forme canonique)");
    };
    done(admin(path, async move |pool| {
        retention::add_hold(&pool, session, reason, now())
            .await
            .map(|purged| {
                if purged {
                    format!(
                        "session {session} gelée ; son enregistrement était déjà purgé (seules \
                         ses lignes sont conservées)"
                    )
                } else {
                    format!("session {session} gelée")
                }
            })
    }))
}

/// `ostena core retention hold remove`.
pub(crate) fn hold_remove(path: &Path, session: &str, reason: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(session) = Uuid::parse(session) else {
        return fail("session d'accès : UUID attendu (minuscules, forme canonique)");
    };
    done(admin(path, async move |pool| {
        retention::remove_hold(&pool, session, reason)
            .await
            .map(|()| format!("gel de la session {session} retiré"))
    }))
}

/// `ostena core retention hold list`.
pub(crate) fn hold_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    done(
        admin(path, async |pool| retention::holds(&pool).await).map(|holds| {
            let mut out = String::from("session\tdepuis\tpar\tmotif");
            for h in holds {
                let _ = write!(
                    out,
                    "\n{}\t{}\t{}\t{}",
                    h.session,
                    crate::audit::utc(h.held_at.saturating_mul(1000)),
                    h.held_by,
                    h.reason
                );
            }
            out
        }),
    )
}

/// `ostena core access check`: a dry run of the decision, without login
/// session; nothing is written, not even to the audit chain. Exit code 1
/// if the access would be refused.
pub(crate) fn access_check(path: &Path, user: &str, resource: &str, account: &str) -> ExitCode {
    init_admin_logging(path);
    let outcome = admin(path, async move |pool| {
        Ok(access::check(&pool, user, resource, account, now()).await)
    });
    match outcome {
        Ok(Ok(allowed)) => {
            let _ = writeln!(
                io::stdout(),
                "autorisé\trègle {}\tgroupe {}\tcible {}:{}\tsession max {} s\tfonctions {}\tfichier max (Mio) {}{}",
                allowed.rule,
                allowed.group,
                allowed.host,
                allowed.port,
                allowed.max_session_secs,
                allowed.functions.label(),
                file_limit(allowed.max_file_mib),
                if allowed.supervised {
                    "\tsuperviseur exigé, portail seulement"
                } else {
                    ""
                }
            );
            ExitCode::SUCCESS
        }
        Ok(Err(refusal)) => fail(&format!("refusé\t{}\t{}", refusal.code, refusal.reason)),
        Err(e) => fail(&e),
    }
}
