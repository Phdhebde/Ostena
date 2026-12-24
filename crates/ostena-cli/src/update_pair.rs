//! `ostena update pair`: the service of a pair without a witness goes to
//! the other node on purpose, both machines standing (ADR-0041, section 10).
//!
//! `ostena core pair promote` is for a machine that is off: it cannot know
//! what the lost primary acknowledged last. Here the primary says it:
//!
//! 1. `cede`, on the active node, its core stopped in order: makes its
//!    PostgreSQL a standby for its next start, stops it, and prints a
//!    voucher: the cluster and the position of its last record. PostgreSQL
//!    stops in order only once a connected standby has that record.
//! 2. `take`, on the other one: promotes it only if it replayed that very
//!    record. Whoever holds the voucher knows that the former primary
//!    stopped, and that it cannot start as a primary again by itself.
//! 3. `follow`, on the former primary, started again: it follows, without
//!    any copy of the database.
//!
//! With a witness, `ostena witness switch` does all of it.

use std::fmt;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use clap::Subcommand;
use ostena_common::config::pair::{PAIR_ACCOUNT, REPLICATION_ROLE, REPLICATION_SLOT};
use ostena_core::pair::{self as database, Cluster, Database};
use ostena_pair::status::{self, LinkState};

use crate::core::{fail, init_admin_logging};
use crate::pair::{Loaded, Superuser, as_superuser, confirm, load, say};

/// Makes PostgreSQL start as a standby.
const SIGNAL: &str = "standby.signal";
/// Longest wait for the last records to be replayed, or for a standby to
/// follow.
const WAIT: Duration = Duration::from_secs(30);
const LOOK: Duration = Duration::from_millis(200);

/// `ostena update pair`.
#[derive(Debug, Subcommand)]
pub(crate) enum PairUpdateCommand {
    /// On the active node: stop its PostgreSQL for good as a primary, and
    /// print the voucher that `take` asks for.
    Cede {
        /// Tell whether it is possible, core still running; change nothing.
        #[arg(long, conflicts_with = "undo")]
        check: bool,
        /// The other node did not take over: be the primary again.
        #[arg(long)]
        undo: bool,
        /// Data directory of PostgreSQL, for `--undo`: it is stopped, and
        /// cannot tell.
        #[arg(long, default_value = "/var/lib/postgresql/16/main")]
        data_dir: PathBuf,
        /// Account of the relay, the only one PostgreSQL talks to.
        #[arg(long, default_value = PAIR_ACCOUNT)]
        relay_account: String,
        #[command(flatten)]
        superuser: Superuser,
    },
    /// On the other node: become the primary, alone, if it has everything
    /// that the voucher names.
    Take {
        /// What `cede` printed.
        #[arg(long)]
        voucher: Voucher,
        #[command(flatten)]
        superuser: Superuser,
    },
    /// On the node that ceded, its PostgreSQL started again: check that it
    /// follows, and prepare it for its own promotion.
    Follow(Superuser),
}

/// Where a primary stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Voucher {
    system: u64,
    timeline: i32,
    /// Position of the checkpoint of its stop, its last record.
    position: u64,
}

impl fmt::Display for Voucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{:X}/{:X}",
            self.system,
            self.timeline,
            self.position >> 32,
            self.position & 0xffff_ffff
        )
    }
}

impl FromStr for Voucher {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let read = || {
            let mut fields = text.trim().split(':');
            let system = fields.next()?.parse().ok()?;
            let timeline = fields.next()?.parse().ok().filter(|t| *t > 0)?;
            let (high, low) = fields.next()?.split_once('/')?;
            let half = |t: &str| u32::from_str_radix(t, 16).ok().map(u64::from);
            fields.next().is_none().then_some(())?;
            Some(Self {
                system,
                timeline,
                position: (half(high)? << 32) | half(low)?,
            })
        };
        read()
            .filter(|v| v.to_string() == text.trim())
            .ok_or_else(|| "bon de passage attendu, tel que `cede` l'a affiché".into())
    }
}

/// `ostena update pair …`.
pub(crate) fn main(command: PairUpdateCommand) -> ExitCode {
    let done = match command {
        PairUpdateCommand::Cede {
            undo: true,
            data_dir,
            superuser,
            ..
        } => undo(&superuser, &data_dir),
        PairUpdateCommand::Cede {
            check,
            relay_account,
            superuser,
            ..
        } => cede(&superuser, &relay_account, check),
        PairUpdateCommand::Take { voucher, superuser } => take(&superuser, &voucher),
        PairUpdateCommand::Follow(superuser) => follow(&superuser),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::warn!(event = "update.pair_refused", "{e}");
            fail(&format!("ostena update pair : {e}"))
        }
    }
}

fn refused(reason: impl fmt::Display) -> String {
    format!("[UPD-E012] passage du service refusé : {reason}")
}

fn start(args: &Superuser, command: &str) -> Result<Loaded, String> {
    init_admin_logging(args.config());
    let loaded = load(args.config())?;
    crate::witness::refuse_manual(&loaded, command)?;
    Ok(loaded)
}

fn state(args: &Superuser, loaded: &Loaded) -> Result<(Database, Cluster), String> {
    as_superuser(args, loaded, async |pool| {
        Ok((
            database::database(pool).await?,
            database::cluster(pool).await?,
        ))
    })
}

/// Runs a script of `psql` as the superuser, and returns what it prints.
fn psql(
    args: &Superuser,
    loaded: &Loaded,
    cluster: &Cluster,
    script: &str,
    variables: &[(&str, &str)],
) -> Result<String, String> {
    let target = args.target(loaded);
    let mut command = Command::new(cluster.programs.join("psql"));
    command
        .args(["-XAtq", "-v", "ON_ERROR_STOP=1", "-h"])
        .arg(&target.socket_dir)
        .args(["-p", &target.port.to_string()])
        .args(["-U", &target.user, "-d", &target.name]);
    for (name, value) in variables {
        command.arg("-v").arg(format!("{name}={value}"));
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("psql : {e}"))?;
    if let Some(mut input) = child.stdin.take() {
        input
            .write_all(script.as_bytes())
            .map_err(|e| format!("psql : {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("psql : {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "psql : {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Whether the active node may cede its service now.
fn may_cede(state: &Database, peer: &str, link: LinkState, stopped: bool) -> Result<(), String> {
    if state.standby {
        return Err(refused("ce nœud est la réplique ; à lancer sur l'actif"));
    }
    if link != LinkState::Ready || !state.is_covered(peer) {
        return Err(refused(format!(
            "{peer} ne suit pas de façon synchrone (ostena core pair status)"
        )));
    }
    if let Some(behind) = state.recordings_behind.filter(|n| *n > 0) {
        return Err(refused(format!(
            "{behind} enregistrement(s) pas encore copié(s) sur {peer} : laissez les deux cores \
             tourner jusqu'à la fin du rattrapage"
        )));
    }
    if stopped && !state.activation.as_ref().is_some_and(|a| a.stopped) {
        return Err(refused(
            "le core tourne encore, ou ne s'est pas arrêté en ordre : `systemctl stop \
             ostena-core` ici d'abord",
        ));
    }
    Ok(())
}

fn cede(args: &Superuser, relay_account: &str, check: bool) -> Result<(), String> {
    let loaded = start(args, "update pair cede")?;
    let (node, peer) = (&loaded.pair.node, &loaded.pair.peer_node);
    let link = status::query(&loaded.pair.socket_dir)
        .map_err(|e| format!("{e} ; démarrez ostena-pair.service"))?
        .link;
    let (state, cluster) = state(args, &loaded)?;
    may_cede(&state, peer, link, !check)?;
    if check {
        say(&format!(
            "{peer} peut prendre le service dès que le core sera arrêté ici."
        ));
        return Ok(());
    }
    // How to follow the other node, once a standby. Without effect on a
    // primary, so before anything stops.
    let quote = |text: &str| text.replace('\\', "\\\\").replace('\'', "\\'");
    let conninfo = format!(
        "host='{}' port={} user={REPLICATION_ROLE} requirepeer='{}' application_name={node}",
        quote(&loaded.pair.socket_dir.display().to_string()),
        loaded.core.database.port,
        quote(relay_account),
    );
    psql(
        args,
        &loaded,
        &cluster,
        "ALTER SYSTEM SET primary_conninfo = :'conninfo';\n\
         ALTER SYSTEM SET primary_slot_name = :'slot';\n",
        &[("conninfo", &conninfo), ("slot", REPLICATION_SLOT)],
    )?;
    // Before the stop: from then on, whatever happens, this instance never
    // starts as a primary by itself.
    let signal = cluster.data.join(SIGNAL);
    File::create(&signal)
        .and_then(|file| file.sync_all())
        .and_then(|()| File::open(&cluster.data)?.sync_all())
        .map_err(|e| {
            refused(format!(
                "{} : {e} ; à lancer sous le compte de PostgreSQL",
                signal.display()
            ))
        })?;
    let stopped = Command::new(cluster.programs.join("pg_ctl"))
        .arg("-D")
        .arg(&cluster.data)
        .args(["-m", "fast", "-w", "-t", "120", "-s", "stop"])
        .stdin(Stdio::null())
        .status();
    if !stopped
        .as_ref()
        .is_ok_and(std::process::ExitStatus::success)
    {
        return Err(refused(format!(
            "PostgreSQL ne s'est pas arrêté en 120 s ; voyez son journal. Pour rester l'actif : \
             `ostena update pair cede --undo` une fois qu'il l'est ({})",
            stopped.map_or_else(|e| e.to_string(), |s| s.to_string())
        )));
    }
    let voucher = voucher(&cluster)?;
    tracing::warn!(event = "update.pair_ceded", peer_node = %peer, voucher = %voucher);
    say(&format!(
        "PostgreSQL est arrêté ici et n'y redeviendra plus primaire de lui-même.\n\
         Sur {peer} : ostena update pair take --voucher {voucher}"
    ));
    Ok(())
}

/// What the control file of a stopped instance says.
fn voucher(cluster: &Cluster) -> Result<Voucher, String> {
    let out = Command::new(cluster.programs.join("pg_controldata"))
        .arg("-D")
        .arg(&cluster.data)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("pg_controldata : {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
            .ok_or_else(|| format!("pg_controldata : « {name} » absent"))
    };
    let state = field("Database cluster state")?;
    if state != "shut down" {
        return Err(refused(format!("PostgreSQL mal arrêté ici ({state})")));
    }
    format!(
        "{}:{}:{}",
        field("Database system identifier")?,
        field("Latest checkpoint's TimeLineID")?,
        field("Latest checkpoint location")?
    )
    .parse()
}

fn take(args: &Superuser, voucher: &Voucher) -> Result<(), String> {
    let loaded = start(args, "update pair take")?;
    let peer = &loaded.pair.peer_node;
    let relay = status::query(&loaded.pair.socket_dir)
        .map_err(|e| format!("{e} ; démarrez ostena-pair.service"))?;
    if relay.link == LinkState::Ready {
        return Err(refused(format!(
            "PostgreSQL répond encore sur {peer} : le bon n'est plus valable"
        )));
    }
    let (state, cluster) = state(args, &loaded)?;
    if cluster.system != voucher.system.to_string() {
        return Err(refused("ce bon vient d'une autre base"));
    }
    if voucher.timeline < state.timeline {
        return Err(refused(format!(
            "ce bon est d'une ligne de temps passée ({} ; ici {})",
            voucher.timeline, state.timeline
        )));
    }
    database::check_promote(&state, peer, relay.left_behind).map_err(refused)?;
    if !state.activation.as_ref().is_some_and(|a| a.stopped) {
        return Err(refused(format!(
            "la copie reçue ne dit pas que le core de {peer} s'est arrêté en ordre"
        )));
    }
    // Its last record starts there: replayed, the position is beyond.
    let last = voucher.to_string();
    let last = last.rsplit(':').next().unwrap_or_default();
    let begun = Instant::now();
    while psql(
        args,
        &loaded,
        &cluster,
        "SELECT pg_last_wal_replay_lsn() > :'last'::pg_lsn;\n",
        &[("last", last)],
    )? != "t"
    {
        if begun.elapsed() > WAIT {
            return Err(refused(format!(
                "ce nœud n'a pas reçu les derniers enregistrements de {peer} : ne le promouvez \
                 pas ; sur {peer}, `ostena update pair cede --undo`"
            )));
        }
        std::thread::sleep(LOOK);
    }
    as_superuser(args, &loaded, async |pool| {
        database::promote(pool, peer, relay.left_behind, "handover").await
    })?;
    tracing::warn!(event = "update.pair_taken", peer_node = %peer, voucher = %voucher);
    say(&format!(
        "Ce nœud est primaire et écrit seul jusqu'au retour de {peer}. Ensuite : `ostena core \
         migrate` si la version change, puis le core."
    ));
    Ok(())
}

fn follow(args: &Superuser) -> Result<(), String> {
    let loaded = start(args, "update pair follow")?;
    let (node, peer) = (&loaded.pair.node, &loaded.pair.peer_node);
    let begun = Instant::now();
    loop {
        let (state, _) = state(args, &loaded)?;
        if !state.standby {
            return Err(refused("ce nœud est primaire : il n'a rien cédé"));
        }
        if state.is_covered(peer) {
            break;
        }
        if begun.elapsed() > WAIT {
            return Err(refused(format!(
                "ce nœud ne suit pas {peer} ; voyez le journal de PostgreSQL. S'il demande un \
                 journal déjà retiré : `ostena core pair rejoin`"
            )));
        }
        std::thread::sleep(LOOK);
    }
    // The slot of its time as a primary would keep the WAL: made anew.
    let done = as_superuser(args, &loaded, async |pool| {
        database::drop_slot(pool).await?;
        database::prepare(pool, node, peer).await
    })?;
    if !done.missing.is_empty() {
        // As `pair init`: for its own promotion, not for what it is now.
        say(&format!(
            "À corriger dans les fichiers de PostgreSQL, puis `ostena core pair init` ici :\n  {}",
            done.missing.join("\n  ")
        ));
    }
    tracing::info!(event = "update.pair_followed", peer_node = %peer);
    say(&format!(
        "Ce nœud suit {peer}. Sur {peer} : `ostena core pair solo --end`."
    ));
    Ok(())
}

fn undo(args: &Superuser, data: &Path) -> Result<(), String> {
    let loaded = start(args, "update pair cede --undo")?;
    let peer = &loaded.pair.peer_node;
    if state(args, &loaded).is_ok() {
        return Err(refused(
            "PostgreSQL tourne ici : arrêtez-le d'abord (`systemctl stop postgresql@16-main`)",
        ));
    }
    let signal = data.join(SIGNAL);
    if !signal.exists() {
        return Err(refused("ce nœud n'a rien cédé"));
    }
    confirm(
        &format!(
            "Ce nœud va redevenir primaire. Si {peer} a déjà pris le service, il y aurait deux \
             primaires : vérifiez là-bas que `ostena core pair status` le dit RÉPLIQUE, ou que \
             sa machine est éteinte.\nPour confirmer, tapez le nom de l'autre nœud : "
        ),
        peer,
    )?;
    fs::remove_file(&signal)
        .and_then(|()| File::open(data)?.sync_all())
        .map_err(|e| refused(format!("{} : {e}", signal.display())))?;
    tracing::warn!(event = "update.pair_cede_undone", peer_node = %peer);
    say("Démarrez PostgreSQL ici, puis le core : ce nœud est de nouveau l'actif.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_voucher_is_read_strictly() {
        let voucher: Voucher = "7412345678901234567:3:1A/2000028".parse().unwrap();
        assert_eq!(
            (voucher.timeline, voucher.position),
            (3, 0x1a_0200_0028),
            "{voucher}"
        );
        for text in [
            "",
            "1:1",
            "1:0:0/28",
            "1:-1:0/28",
            "1:1:0/28:1",
            "+1:1:0/28",
            "1:01:0/28",
            "1:1:0/1a",
            "1:1:0/100000000",
            "1:1:28",
        ] {
            assert!(text.parse::<Voucher>().is_err(), "{text}");
        }
    }

    proptest! {
        #[test]
        fn a_voucher_reads_back(system: u64, timeline in 1..i32::MAX, position: u64) {
            let voucher = Voucher { system, timeline, position };
            prop_assert_eq!(voucher.to_string().parse(), Ok(voucher));
        }

        #[test]
        fn no_text_panics(text in ".{0,60}") {
            let _ = text.parse::<Voucher>();
        }
    }
}
