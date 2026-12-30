//! `ostena core review open|list|show|extend|cancel` and `ostena core
//! suspended-right list|restore`: the review of the rights (ADR-0040,
//! section 10). Nobody confirms nor withdraws a right from here: a decision
//! needs the identity of a reviewer, which only the portal has.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use ostena_common::api::review::{
    ReviewItem, ReviewState, ReviewedRight, SuspendedRights, SuspensionOrigin,
};
use ostena_common::logging::utc_text;
use ostena_core::inventory::Admin;
use ostena_core::review::{self, Choices, Held, Line, ReviewError, Scope};
use ostena_tunnel::Uuid;

use crate::core::{admin, admin_core, fail, init_admin_logging};

/// What every command takes.
#[derive(Debug, Args)]
pub(crate) struct Common {
    /// Configuration file.
    #[arg(long, default_value_os_t = crate::core_config())]
    config: PathBuf,
}

/// `ostena core review`.
#[derive(Debug, Subcommand)]
pub(crate) enum ReviewCommand {
    /// Open a campaign on the rights in force now; prints its identifier.
    /// What is not confirmed at the deadline is suspended, unless
    /// `--keep-unanswered`.
    Open {
        #[command(flatten)]
        common: Common,
        /// Days to answer (7 to 90).
        #[arg(long)]
        days: u32,
        /// Only the rights on this group of accounts.
        #[arg(long, conflicts_with = "user_group")]
        account_group: Option<String>,
        /// Only the rights of the members of this group of users.
        #[arg(long)]
        user_group: Option<String>,
        /// A user who decides, repeated; none: every holder of the role
        /// `policy`.
        #[arg(long = "reviewer")]
        reviewers: Vec<String>,
        /// At the deadline, keep the rights nobody answered about, and only
        /// count them.
        #[arg(long)]
        keep_unanswered: bool,
    },
    /// List the campaigns, the latest first.
    List {
        #[command(flatten)]
        common: Common,
    },
    /// Every right of a campaign, with what was decided and by whom.
    Show {
        #[command(flatten)]
        common: Common,
        /// The campaign (UUID).
        campaign: String,
    },
    /// Put the deadline of a campaign off.
    Extend {
        #[command(flatten)]
        common: Common,
        /// The campaign (UUID).
        campaign: String,
        /// By how many days (at most 90 from now).
        #[arg(long)]
        days: u32,
    },
    /// Stop a campaign: what nobody decided on stays in force, what was
    /// withdrawn stays withdrawn.
    Cancel {
        #[command(flatten)]
        common: Common,
        /// The campaign (UUID).
        campaign: String,
    },
}

/// `ostena core suspended-right`.
#[derive(Debug, Subcommand)]
pub(crate) enum SuspendedCommand {
    /// List the rights suspended, then those flagged for want of use.
    List {
        #[command(flatten)]
        common: Common,
    },
    /// Give back one right, or every right the deadline of a campaign
    /// suspended (what a reviewer withdrew stays withdrawn).
    #[command(group = clap::ArgGroup::new("what").required(true).args(["right", "campaign"]))]
    Restore {
        #[command(flatten)]
        common: Common,
        /// The right or rule (UUID), with --user.
        #[arg(long, requires = "user")]
        right: Option<String>,
        /// The person it was suspended for (UUID, first column of the
        /// list).
        #[arg(long, requires = "right", conflicts_with = "campaign")]
        user: Option<String>,
        /// The campaign (UUID).
        #[arg(long)]
        campaign: Option<String>,
    },
}

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn id(text: &str) -> Result<Uuid, String> {
    Uuid::parse(text).ok_or_else(|| format!("{text} : UUID attendu (minuscules, forme canonique)"))
}

fn print(text: &str) -> Result<(), String> {
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())
}

const fn state(state: ReviewState) -> &'static str {
    match state {
        ReviewState::Open => "ouverte",
        ReviewState::Expiring => "échéance en cours",
        ReviewState::Closed => "terminée",
        ReviewState::Cancelled => "annulée",
    }
}

fn campaigns(items: &[ReviewItem]) -> String {
    let mut out = String::new();
    for c in items {
        let scope = match (&c.account_group, &c.user_group) {
            (Some(g), _) => format!("groupe de comptes {g}"),
            (None, Some(g)) => format!("groupe d'utilisateurs {g}"),
            (None, None) => "tous les droits".to_owned(),
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{scope}\t{}\touverte le {}\téchéance {}{}\t{} droits : {} confirmés, {} \
             retirés, {} échus, {} gardés sans réponse, {} en attente",
            c.id,
            state(c.state),
            c.schedule.as_deref().unwrap_or("-"),
            utc_text(c.opened_at),
            utc_text(c.deadline_at),
            if c.postponed { " (repoussée)" } else { "" },
            c.rights,
            c.confirmed,
            c.withdrawn,
            c.expired,
            c.kept,
            c.undecided,
        );
    }
    out
}

/// `right`, in the columns every list shares: the two identifiers `restore`
/// takes, then what they name.
fn describe(right: &ReviewedRight) -> String {
    format!(
        "{}\t{}\t{}\t{}{}\t{}\tpar {}\tdernier usage {}",
        right.user_id,
        right.right,
        right.user,
        if right.target_group { "groupe " } else { "" },
        right.target,
        right.protocols.join(","),
        right.user_group.as_deref().unwrap_or("attribution directe"),
        right.last_used_at.map_or_else(|| "inconnu".to_owned(), day),
    )
}

/// The date of a day known without its hour.
fn day(at: u64) -> String {
    utc_text(at).chars().take(10).collect()
}

fn report(lines: &[Line]) -> String {
    let mut out = String::new();
    for l in lines {
        let decision = match l.decision.as_deref() {
            Some("confirmed") => "confirmé",
            Some("withdrawn") => "retiré",
            Some("expired") => "échu, suspendu",
            Some("gone") => "droit perdu avant l'échéance",
            Some("covered") => "confirmé par une autre campagne",
            Some("kept") => "sans réponse, gardé",
            Some("spared") => "gardé : dernier administrateur",
            Some(other) => other,
            None => "sans réponse",
        };
        let _ = write!(out, "{}\t{decision}", describe(&l.right));
        if let Some(at) = l.decided_at {
            let _ = write!(out, "\tle {}", utc_text(at));
        }
        if let Some(name) = &l.decided_by {
            let _ = write!(out, "\tpar {name}");
        }
        out.push('\n');
    }
    out
}

fn suspended(rights: &SuspendedRights) -> String {
    let mut out = String::new();
    for s in &rights.suspended {
        let why = match s.origin {
            SuspensionOrigin::Review => "retiré par un relecteur",
            SuspensionOrigin::Expiry => "non confirmé à l'échéance",
            SuspensionOrigin::Dormant => "inutilisé",
        };
        let _ = writeln!(
            out,
            "{}\tsuspendu le {}\t{why}\tcampagne {}",
            describe(&s.right),
            utc_text(s.suspended_at),
            s.review.as_deref().unwrap_or("-"),
        );
    }
    for d in &rights.dormant {
        let _ = writeln!(
            out,
            "{}\tsignalé le {}\tsuspension {}",
            describe(&d.right),
            utc_text(d.flagged_at),
            d.suspended_from.map_or_else(
                || "désactivée".to_owned(),
                |at| format!("après le {}", day(at))
            ),
        );
    }
    let shown = rights.suspended.len() + rights.dormant.len();
    let total = rights.suspended_total + rights.dormant_total;
    if total > shown as u64 {
        let _ = writeln!(out, "… {shown} lignes affichées sur {total}");
    }
    out
}

fn refusal(e: &ReviewError) -> String {
    e.to_string()
}

fn execute(command: ReviewCommand) -> Result<(), String> {
    match command {
        ReviewCommand::Open {
            common,
            days,
            account_group,
            user_group,
            reviewers,
            keep_unanswered,
        } => {
            let opened = admin(&common.config, async |pool| {
                let scope = match (&account_group, &user_group) {
                    (Some(g), _) => Scope::AccountGroup(g),
                    (None, Some(g)) => Scope::UserGroup(g),
                    (None, None) => Scope::Everything,
                };
                let choices = Choices {
                    keep_unanswered,
                    ..Choices::default()
                };
                let choices = (reviewers.as_slice(), choices);
                Ok(review::open_chosen(&pool, Admin::Database, scope, days, choices, now()).await)
            })?
            .map_err(|e| refusal(&e))?;
            print(&format!(
                "{}\t{} droits à confirmer avant le {}\n",
                opened.id,
                opened.rights,
                utc_text(opened.deadline_at)
            ))
        }
        ReviewCommand::List { common } => {
            let all = admin(&common.config, async |pool| review::all(&pool).await)?;
            print(&campaigns(&all))
        }
        ReviewCommand::Show { common, campaign } => {
            let campaign = id(&campaign)?;
            admin(&common.config, async |pool| {
                let mut after = None;
                loop {
                    let page = review::lines(&pool, campaign, after).await?;
                    let Some(last) = page.last() else {
                        return Ok(match after {
                            None => Err(format!("{campaign} : campagne inconnue")),
                            Some(_) => Ok(()),
                        });
                    };
                    after = match (id(&last.right.user_id), id(&last.right.right)) {
                        (Ok(user), Ok(source)) => Some(Held { user, source }),
                        (Err(e), _) | (_, Err(e)) => return Ok(Err(e)),
                    };
                    if let Err(e) = print(&report(&page)) {
                        return Ok(Err(e));
                    }
                }
            })?
        }
        ReviewCommand::Extend {
            common,
            campaign,
            days,
        } => {
            let campaign = id(&campaign)?;
            let deadline = admin(&common.config, async |pool| {
                Ok(review::extend(&pool, Admin::Database, campaign, days, now()).await)
            })?
            .map_err(|e| refusal(&e))?;
            print(&format!("échéance {}\n", utc_text(deadline)))
        }
        ReviewCommand::Cancel { common, campaign } => {
            let campaign = id(&campaign)?;
            admin(&common.config, async |pool| {
                Ok(review::cancel(&pool, Admin::Database, campaign, now()).await)
            })?
            .map_err(|e| refusal(&e))
        }
    }
}

fn execute_suspended(command: SuspendedCommand) -> Result<(), String> {
    match command {
        SuspendedCommand::List { common } => {
            let rights = admin_core(&common.config, async |pool, core| {
                let after = core.rights_review.suspend_after_days;
                review::suspended_rights(&pool, after).await
            })?;
            print(&suspended(&rights))
        }
        SuspendedCommand::Restore {
            common,
            right,
            user,
            campaign,
        } => match (right, user, campaign) {
            (Some(right), Some(user), None) => {
                let right = Held {
                    user: id(&user)?,
                    source: id(&right)?,
                };
                admin(&common.config, async |pool| {
                    Ok(review::restore(&pool, Admin::Database, right, now()).await)
                })?
                .map_err(|e| refusal(&e))
            }
            (None, None, Some(campaign)) => {
                let campaign = id(&campaign)?;
                let restored = admin(&common.config, async |pool| {
                    Ok(review::restore_campaign(&pool, Admin::Database, campaign, now()).await)
                })?
                .map_err(|e| refusal(&e))?;
                print(&format!("{} droits rétablis\n", restored.rights))
            }
            // Refused by the parser of the command line.
            _ => Err("--right et --user, ou --campaign".to_owned()),
        },
    }
}

fn exit(outcome: Result<(), String>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

/// Runs `ostena core review`.
pub(crate) fn run(command: ReviewCommand) -> ExitCode {
    let (ReviewCommand::Open { common, .. }
    | ReviewCommand::List { common }
    | ReviewCommand::Show { common, .. }
    | ReviewCommand::Extend { common, .. }
    | ReviewCommand::Cancel { common, .. }) = &command;
    init_admin_logging(&common.config);
    exit(execute(command))
}

/// Runs `ostena core suspended-right`.
pub(crate) fn run_suspended(command: SuspendedCommand) -> ExitCode {
    let (SuspendedCommand::List { common } | SuspendedCommand::Restore { common, .. }) = &command;
    init_admin_logging(&common.config);
    exit(execute_suspended(command))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use ostena_common::api::review::{DormantRight, SuspendedRight};

    use super::*;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(subcommand)]
        command: SuspendedCommand,
    }

    fn right() -> ReviewedRight {
        ReviewedRight {
            user_id: "u".into(),
            user: "alice".into(),
            display_name: "Alice".into(),
            right: "r".into(),
            user_group: Some("ops".into()),
            target: "servers".into(),
            target_group: true,
            protocols: vec!["ssh".into(), "rdp".into()],
            functions: Vec::new(),
            schedule: None,
            network: None,
            valid_until: 1_800_000_000,
            last_used_at: Some(1_799_971_200),
            dormant: false,
        }
    }

    /// One right with its holder, or a campaign: never half of it.
    #[test]
    fn what_restore_takes() {
        let parsed = |args: &[&str]| Cli::try_parse_from([&["x", "restore"], args].concat());
        for args in [&["--right", "r", "--user", "u"][..], &["--campaign", "c"]] {
            assert!(parsed(args).is_ok(), "{args:?}");
        }
        for args in [
            &[][..],
            &["--right", "r"],
            &["--user", "u"],
            &["--campaign", "c", "--user", "u"],
            &["--campaign", "c", "--right", "r", "--user", "u"],
        ] {
            assert!(parsed(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn a_cut_list_says_so() {
        let list = SuspendedRights {
            suspended: vec![SuspendedRight {
                right: right(),
                origin: SuspensionOrigin::Expiry,
                review: Some("c".into()),
                suspended_at: 1_800_000_000,
            }],
            suspended_total: 7,
            dormant: vec![DormantRight {
                right: right(),
                flagged_at: 1_800_000_000,
                suspended_from: None,
            }],
            dormant_total: 1,
        };
        let out = suspended(&list);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].starts_with("u\tr\talice\tgroupe servers\tssh,rdp\tpar ops\t"));
        assert!(lines[0].contains("dernier usage 2027-01-15\t"), "{out}");
        assert!(lines[0].contains("non confirmé à l'échéance\tcampagne c"));
        assert!(lines[1].contains("suspension désactivée"));
        assert!(lines[2].contains("2 lignes affichées sur 8"));
    }

    #[test]
    fn a_report_names_who_decided() {
        let out = report(&[
            Line {
                right: right(),
                decision: Some("confirmed".into()),
                decided_by: Some("polly".into()),
                decided_at: Some(1_800_000_000),
            },
            Line {
                right: right(),
                decision: None,
                decided_by: None,
                decided_at: None,
            },
        ]);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("\tconfirmé\tle 2027-01-15"), "{out}");
        assert!(lines[0].ends_with("\tpar polly"));
        assert!(lines[1].ends_with("\tsans réponse"));
    }
}
