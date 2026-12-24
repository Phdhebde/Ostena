//! `ostena witness`: automatic failover of a pair, decided by a third
//! machine (ADR-0041, section 3, docs/exploitation/paire-de-noeuds.md).
//!
//! **Everything that knows `pg_auto_failover` is in this file**: how it is
//! installed on the three machines, the settings the product imposes, how
//! its state is read, how a pair goes back to the manual mode. It is a
//! separate program, never linked. The core, the relay and the barriers
//! against two active cores do not depend on it: to use another tool, or
//! none, this file and its two units go.
//!
//! # Who decides, who declares
//!
//! The tool stops, promotes and copies PostgreSQL. It knows nothing of the
//! audit chain. When it lets a primary write alone, [`follow`] checks that
//! this is its decision, then records it as `ostena core pair solo` would:
//! the core serves alone only once that is declared (`ostena_core::node`).
//! A synchronous replication lifted by hand is declared by nobody.
//!
//! # What is corrected
//!
//! By default, the tool gives its replication role `SUPERUSER`, listens on
//! every address, takes a quarter of the memory, and leaves
//! `wal_sender_timeout` at 30 s, which lets two primaries coexist
//! ([`Timing`]). None of that is kept.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use ostena_common::config::pair::{
    Machine, PAIR_ACCOUNT, REPLICATION_ROLE, REPLICATION_SLOT, loopback,
};
use ostena_common::config::{self, DatabaseConfig, WitnessConfig};
use ostena_core::CoreError;
use ostena_core::db::{self, Pool, Role};
use ostena_core::pair::{self as database, Database};
use ostena_pair::{mark, status};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::core::{fail, init_admin_logging, runtime};
use crate::pair::{Loaded, Superuser, beside, confirm, load, now, say};

/// Versions replayed against the trials of ADR-0041. The server side of
/// 2.2 is the one of 2.1, but for PostgreSQL 17.
const VERSIONS: [&str; 2] = ["2.1", "2.2"];
/// The only major version delivered for a pair.
const POSTGRESQL: &str = "16";

const TOOL: &str = "pg_autoctl";
/// What the tool names its own things.
const REPLICATOR: &str = "pgautofailover_replicator";
const HEALTH_ROLE: &str = "pgautofailover_monitor";
const NODE_ROLE: &str = "autoctl_node";
const DATABASE: &str = "pg_auto_failover";
const SLOT_PREFIX: &str = "pgautofailover_standby_";
const INCLUDED: &str = "postgresql-auto-failover";

/// The delays, in seconds. Their order is what keeps two primaries from
/// living together when the network is cut:
///
/// 1. the isolated primary sees that its standby is gone (`wal`), and that
///    the witness does not answer (`answer`, in the relay);
/// 2. it stops (`partition`, counted from the last contact with either);
/// 3. only then may the witness let the other node write: once the node is
///    `lost`, and has been given time to `stop`.
struct Timing {
    wal: u32,
    partition: u32,
    check: u32,
    check_timeout: u32,
    check_retries: u32,
    lost: u32,
    stop: u32,
}

const TIMING: Timing = Timing {
    wal: 4,
    partition: 6,
    check: 1,
    check_timeout: 2,
    check_retries: 2,
    lost: 6,
    stop: 12,
};

/// Longest time between two looks of an isolated node at its network: a
/// pause of 1 s, then two connections to the witness, 2 s each.
const ROUND: u32 = 5;
/// Kept for PostgreSQL to end its sessions.
const MARGIN: u32 = 2;

const _: () = {
    assert!(TIMING.wal < TIMING.partition);
    assert!(ostena_pair::relay::ANSWER_SECS < TIMING.partition as u64);
    // At worst, the standby is seen for the last time `wal` after the cut.
    assert!(TIMING.wal + TIMING.partition + ROUND + MARGIN < TIMING.lost + TIMING.stop);
};

/// What the witness must never decide, whatever its tool thinks: a node
/// that may write alone while another one is promoted, or a promotion while
/// another node wrote alone.
///
/// The tool reads the state of a node, then waits for its lock, and decides
/// on what it had read. When a primary comes back at the very moment its
/// standby is chosen, both are told to write (2.1 and 2.2). Refused here,
/// the report of the node fails and comes again a second later, on what is
/// then true. A semicolon and an empty line end each statement of a server alone.
const ONE_WRITER: &str = "\
CREATE SCHEMA IF NOT EXISTS ostena;

CREATE OR REPLACE FUNCTION ostena.one_writer() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
DECLARE
    other record;
BEGIN
    FOR other IN
        SELECT nodename, goalstate::text AS goal, reportedstate::text AS reported
        FROM pgautofailover.node
        WHERE formationid = NEW.formationid AND groupid = NEW.groupid AND nodeid <> NEW.nodeid
    LOOP
        IF NEW.goalstate::text IN ('single', 'wait_primary', 'primary', 'join_primary')
           AND other.goal IN ('prepare_promotion', 'stop_replication', 'single', 'wait_primary',
                              'primary', 'join_primary', 'apply_settings') THEN
            RAISE EXCEPTION 'ostena: % cannot become %, % is %',
                NEW.nodename, NEW.goalstate, other.nodename, other.goal
                USING ERRCODE = 'serialization_failure';
        END IF;
        IF NEW.goalstate::text = 'prepare_promotion'
           AND (OLD.goalstate::text <> 'secondary'
                OR 'wait_primary' IN (other.goal, other.reported)) THEN
            RAISE EXCEPTION 'ostena: % cannot be promoted from %, % is %',
                NEW.nodename, OLD.goalstate, other.nodename, other.reported
                USING ERRCODE = 'serialization_failure';
        END IF;
    END LOOP;
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER ostena_one_writer BEFORE UPDATE OF goalstate ON pgautofailover.node
FOR EACH ROW WHEN (OLD.goalstate IS DISTINCT FROM NEW.goalstate)
EXECUTE FUNCTION ostena.one_writer();

";

/// Settings of a node that the product imposes.
fn node_settings() -> Vec<(&'static str, String)> {
    let wal = format!("{}s", TIMING.wal);
    vec![
        ("wal_sender_timeout", wal.clone()),
        ("wal_receiver_timeout", wal),
        // The slot keeps the WAL, within max_slot_wal_keep_size.
        ("wal_keep_size", "0".into()),
        ("wal_retrieve_retry_interval", "1s".into()),
        ("password_encryption", "scram-sha-256".into()),
    ]
}

/// Settings of a node that the tool replaces, and that stay those of the
/// operator.
const KEPT: [&str; 14] = [
    "shared_preload_libraries",
    "shared_buffers",
    "work_mem",
    "maintenance_work_mem",
    "effective_cache_size",
    "autovacuum_max_workers",
    "autovacuum_vacuum_scale_factor",
    "autovacuum_analyze_scale_factor",
    "track_functions",
    "hot_standby_feedback",
    "logging_collector",
    "log_destination",
    "log_min_messages",
    "log_lock_waits",
];

/// Settings of the PostgreSQL of the witness.
fn witness_settings(socket_dir: &Path) -> Vec<(&'static str, String)> {
    let ms = |seconds: u32| (seconds * 1000).to_string();
    vec![
        ("pgautofailover.health_check_period", ms(TIMING.check)),
        (
            "pgautofailover.health_check_timeout",
            ms(TIMING.check_timeout),
        ),
        (
            "pgautofailover.health_check_max_retries",
            TIMING.check_retries.to_string(),
        ),
        ("pgautofailover.health_check_retry_delay", ms(TIMING.check)),
        (
            "pgautofailover.node_considered_unhealthy_timeout",
            ms(TIMING.lost),
        ),
        ("pgautofailover.primary_demote_timeout", ms(TIMING.stop)),
        ("unix_socket_directories", socket_dir.display().to_string()),
        // A few rows, on a small machine: 16, 1, 16 and 64 MiB, in the units
        // that PostgreSQL prints.
        ("shared_buffers", "2048".into()),
        ("work_mem", "1024".into()),
        ("maintenance_work_mem", "16384".into()),
        ("effective_cache_size", "8192".into()),
        ("max_connections", "40".into()),
        ("password_encryption", "scram-sha-256".into()),
    ]
}

/// `ostena witness`.
#[derive(Debug, Subcommand)]
pub(crate) enum WitnessCommand {
    /// On the third machine, under the account of PostgreSQL: create the
    /// small database of the witness.
    Init(ConfigArg),
    /// On the primary, its PostgreSQL running: create the roles of the
    /// witness and check the files of PostgreSQL.
    Prepare(Superuser),
    /// On each node, its PostgreSQL stopped, the primary first: hand it
    /// over to the witness.
    Join(ConfigArg),
    /// Service of the three machines: impose and check the settings, then
    /// become the failover tool, which runs PostgreSQL.
    Run(ConfigArg),
    /// Service of the two nodes: declare in the audit chain what the
    /// witness decided, without which the core does not serve.
    Follow(Superuser),
    /// State of the three machines, seen from this one. Exit code 1 if no
    /// failover would follow a failure.
    Status {
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// On the active node, its core stopped: hand the role over to the other
    /// one, in order.
    Switch {
        /// Name of the other node, which becomes active.
        #[arg(long)]
        to: String,
        #[command(flatten)]
        superuser: Superuser,
    },
    /// On the third machine: forget a node lost for good, before another
    /// one joins under its name.
    Forget {
        /// Its name.
        #[arg(long)]
        node: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// On each node, its services stopped: go back to the manual mode,
    /// without copying the database again.
    Leave(ConfigArg),
}

/// The configuration of this machine.
#[derive(Debug, Args)]
pub(crate) struct ConfigArg {
    /// Configuration file.
    #[arg(long, default_value_os_t = default_config())]
    config: PathBuf,
}

/// The one of the package `ostena-witness` on the third machine, otherwise
/// the one of the core.
fn default_config() -> PathBuf {
    let witness = PathBuf::from("/etc/ostena/witness.toml");
    if witness.exists() {
        witness
    } else {
        crate::core_config()
    }
}

/// The `[witness]` section, if this machine is the witness.
pub(crate) fn section(path: &Path) -> Result<Option<WitnessConfig>, String> {
    let loaded = config::load_for_pair(path, ostena_platform::permission_checker())
        .map_err(|e| e.to_string())?;
    let witness = loaded.config.witness.clone();
    if witness.is_some() {
        loaded.log_weakenings();
    }
    Ok(witness)
}

/// `ostena witness …`.
pub(crate) fn main(command: WitnessCommand) -> ExitCode {
    let outcome = match command {
        WitnessCommand::Init(ConfigArg { config }) => init(&config),
        WitnessCommand::Prepare(superuser) => prepare(&superuser),
        WitnessCommand::Join(ConfigArg { config }) => join(&config),
        WitnessCommand::Run(ConfigArg { config }) => run(&config),
        WitnessCommand::Follow(superuser) => follow(&superuser),
        WitnessCommand::Status { json, config } => witness_status(&config.config, json),
        WitnessCommand::Switch { to, superuser } => switch(&superuser, &to),
        WitnessCommand::Forget { node, config } => forget(&config.config, &node),
        WitnessCommand::Leave(ConfigArg { config }) => leave(&config),
    };
    outcome.unwrap_or_else(|e| fail(&format!("ostena witness : {e}")))
}

// ------------------------------------------------------------------ tool

/// The PostgreSQL of this machine, and the tool that drives it.
struct Instance {
    data: PathBuf,
    programs: PathBuf,
    port: u16,
    socket_dir: PathBuf,
    /// Its loopback address: the only one it listens on.
    address: String,
    /// Where the nodes find the witness.
    witness: String,
    /// `None` on the witness.
    node: Option<Node>,
}

struct Node {
    name: String,
    peer: String,
    relay_dir: PathBuf,
}

impl Instance {
    fn of_witness(witness: &WitnessConfig) -> Self {
        let address = loopback(["", ""], Machine::Witness).to_string();
        Self {
            data: witness.data_dir.clone(),
            programs: witness.programs.clone(),
            port: witness.port,
            socket_dir: witness.postgresql_socket_dir.clone(),
            witness: address.clone(),
            address,
            node: None,
        }
    }

    fn of_node(loaded: &Loaded) -> Result<Self, String> {
        let pair = &loaded.pair;
        let witness = pair
            .witness
            .as_ref()
            .ok_or("section [pair.witness] absente : ce nœud n'a pas de témoin")?;
        let at = |machine| loopback([&pair.node, &pair.peer_node], machine).to_string();
        Ok(Self {
            data: witness.data_dir.clone(),
            programs: witness.programs.clone(),
            port: loaded.core.database.port,
            socket_dir: loaded.core.database.socket_dir.clone(),
            address: at(Machine::Node(&pair.node)),
            witness: at(Machine::Witness),
            node: Some(Node {
                name: pair.node.clone(),
                peer: pair.peer_node.clone(),
                relay_dir: pair.socket_dir.clone(),
            }),
        })
    }

    fn load(path: &Path) -> Result<Self, String> {
        match section(path)? {
            Some(witness) => Ok(Self::of_witness(&witness)),
            None => Self::of_node(&load(path)?),
        }
    }

    /// The files of the tool, beside the data: not in the home directory of
    /// an account.
    fn state(&self) -> PathBuf {
        beside(&self.data, ".witness")
    }

    fn tool_path(&self) -> PathBuf {
        let packaged = self.programs.join(TOOL);
        if packaged.exists() {
            packaged
        } else {
            Path::new("/usr/bin").join(TOOL)
        }
    }

    /// The tool, with its three directories and nothing of the caller.
    fn tool(&self, args: &[&str]) -> Command {
        let state = self.state();
        let mut command = Command::new(self.tool_path());
        command
            .args(args)
            .arg("--pgdata")
            .arg(&self.data)
            .current_dir("/")
            .stdin(Stdio::null())
            .env_clear()
            .env("LC_ALL", "C.UTF-8")
            .env("HOME", &state)
            .env("PATH", format!("{}:/usr/bin:/bin", self.programs.display()))
            .env("XDG_CONFIG_HOME", state.join("config"))
            .env("XDG_DATA_HOME", state.join("data"))
            .env("XDG_RUNTIME_DIR", state.join("run"));
        if self.node.is_none() && self.tool_config().is_file() {
            // Its own address of the witness names no host. Not before it is
            // created: that instance uses the default directory.
            command.env("PGHOST", &self.socket_dir);
        }
        command
    }

    fn output(&self, args: &[&str]) -> Result<String, String> {
        captured(&args.join(" "), &mut self.tool(args))
    }

    /// The configuration of the tool: its presence says that this
    /// PostgreSQL was handed over.
    fn tool_config(&self) -> PathBuf {
        let data = self.data.strip_prefix("/").unwrap_or(&self.data);
        self.state()
            .join("config")
            .join(TOOL)
            .join(data)
            .join("pg_autoctl.cfg")
    }

    /// Where the tool keeps what it knows, between two runs.
    fn state_file(&self) -> PathBuf {
        let data = self.data.strip_prefix("/").unwrap_or(&self.data);
        self.state()
            .join("data")
            .join(TOOL)
            .join(data)
            .join("pg_autoctl.state")
    }

    /// Makes an isolated primary stop from its very first isolation on
    /// ([`with_contact`]), the tool being stopped.
    fn arm(&self) -> Result<(), String> {
        let path = self.state_file();
        let failed = |e: io::Error| format!("{} : {e}", path.display());
        let bytes = fs::read(&path).map_err(failed)?;
        let Some(new) = with_contact(&bytes)? else {
            return Ok(());
        };
        replace(&path, &new).map_err(failed)?;
        // The tool reads it as intended: the layout is the expected one.
        let text = self.output(&["show", "file", "--state", "--contents", "--json"])?;
        let known: ToolState = parsed(&text)?;
        if known.last_secondary_contact.contains("1970") && known.version == 1 {
            Ok(())
        } else {
            fs::write(&path, &bytes).map_err(failed)?;
            Err(format!(
                "{} : contenu inattendu, l'arrêt d'un primaire isolé n'est pas garanti",
                path.display()
            ))
        }
    }

    /// Fails for an account that may not know: not joined and unreadable
    /// are not the same.
    fn is_joined(&self) -> Result<bool, String> {
        let path = self.tool_config();
        path.try_exists()
            .map_err(|e| format!("{} : {e}", path.display()))
    }

    fn require_joined(&self) -> Result<(), String> {
        if self.is_joined()? {
            Ok(())
        } else {
            Err(format!(
                "ce PostgreSQL n'est pas confié au témoin ({} absent)",
                self.tool_config().display()
            ))
        }
    }

    /// The postmaster that its file names, alive or not.
    fn postmaster(&self) -> Option<u32> {
        let text = fs::read_to_string(self.data.join("postmaster.pid")).ok()?;
        text.lines().next()?.trim().parse().ok()
    }

    /// Whether PostgreSQL was asked to stop, and has not yet: the last line
    /// of the file of its main process.
    fn is_stopping(&self) -> bool {
        fs::read_to_string(self.data.join("postmaster.pid"))
            .is_ok_and(|text| text.lines().nth(7).is_some_and(|l| l.trim() == "stopping"))
    }

    /// Whether the postmaster of the data directory is alive.
    fn is_running(&self) -> bool {
        self.postmaster()
            .is_some_and(|pid| Path::new("/proc").join(pid.to_string()).exists())
    }

    fn require_stopped(&self) -> Result<(), String> {
        if self.is_running() {
            Err(format!(
                "PostgreSQL tourne encore dans {} : arrêtez d'abord ses services",
                self.data.display()
            ))
        } else {
            Ok(())
        }
    }

    /// The commands touch files that belong to PostgreSQL alone.
    fn require_owner(&self) -> Result<(), String> {
        let near = if self.data.exists() {
            self.data.as_path()
        } else {
            self.data.parent().unwrap_or(&self.data)
        };
        let owner = |path: &Path| {
            fs::metadata(path)
                .map(|m| m.uid())
                .map_err(|e| format!("{} : {e}", path.display()))
        };
        if owner(near)? == owner(Path::new("/proc/self"))? {
            Ok(())
        } else {
            Err(format!(
                "à lancer sous le compte de PostgreSQL, propriétaire de {}",
                near.display()
            ))
        }
    }

    /// A setting as PostgreSQL reads it from its files, stopped or not.
    fn setting(&self, config: &Path, name: &str) -> Result<String, String> {
        captured(
            name,
            Command::new(self.programs.join("postgres"))
                .arg("-D")
                .arg(config)
                .args(["-C", name])
                .current_dir("/")
                .stdin(Stdio::null())
                .env_clear()
                .env("LC_ALL", "C.UTF-8"),
        )
        .map(|text| text.trim().to_owned())
    }

    fn check_versions(&self) -> Result<(), String> {
        let version = self.output(&["version"])?;
        let found = version
            .lines()
            .find_map(|l| l.split("extension version ").nth(1))
            .map_or("inconnue", str::trim);
        if !VERSIONS.contains(&found) {
            return Err(format!(
                "pg_auto_failover {found} : seules les versions {} ont été essayées",
                VERSIONS.join(" et ")
            ));
        }
        let server = captured(
            "postgres --version",
            Command::new(self.programs.join("postgres")).arg("--version"),
        )?;
        let major = server
            .split_whitespace()
            .nth(2)
            .and_then(|v| v.split('.').next());
        if major == Some(POSTGRESQL) {
            Ok(())
        } else {
            Err(format!(
                "{} : PostgreSQL {POSTGRESQL} est exigé avec un témoin",
                server.trim()
            ))
        }
    }

    fn imposed(&self) -> Vec<(&'static str, String)> {
        match &self.node {
            Some(_) => node_settings(),
            None => witness_settings(&self.socket_dir),
        }
    }

    /// The settings of the tool itself, imposed too.
    fn tool_settings(&self) -> Vec<(&'static str, String)> {
        let mut settings = vec![("postgresql.listen_addresses", self.address.clone())];
        if self.node.is_some() {
            settings.push((
                "timeout.network_partition_timeout",
                TIMING.partition.to_string(),
            ));
        }
        settings
    }

    /// Writes the settings, PostgreSQL stopped.
    fn impose(&self) -> Result<(), String> {
        auto_conf(&self.data, &[], &self.imposed())?;
        for (name, value) in self.tool_settings() {
            self.output(&["config", "set", name, &value])?;
        }
        Ok(())
    }

    /// Reads the settings back, through every file that could change them.
    fn check(&self) -> Result<(), String> {
        let mut wrong = String::new();
        for (name, value) in self.imposed() {
            let found = self.setting(&self.data, name)?;
            if canonical(&found) != canonical(&value) {
                let _ = write!(wrong, "\n  {name} = {found}, {value} attendu");
            }
        }
        for (name, value) in self.tool_settings() {
            let found = self.output(&["config", "get", name])?;
            if found.trim() != value {
                let _ = write!(wrong, "\n  {name} = {}, {value} attendu", found.trim());
            }
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "réglages différents de ceux du produit ; avec eux, deux primaires pourraient \
                 coexister :{wrong}"
            ))
        }
    }

    /// Writes [`ONE_WRITER`] in the database of the witness, before the
    /// tool decides anything: by a server alone, that nobody can reach, or
    /// by the one that a killed tool left running.
    fn guard_decisions(&self) -> Result<(), String> {
        let mut command = if self.is_running() {
            let mut psql = Command::new(self.programs.join("psql"));
            psql.args(["-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-h"])
                .arg(&self.socket_dir)
                .args(["-p", &self.port.to_string(), "-d", DATABASE]);
            psql
        } else {
            let mut alone = Command::new(self.programs.join("postgres"));
            alone
                .args(["--single", "-j", "-c", "exit_on_error=on", "-D"])
                .arg(&self.data)
                .arg(DATABASE);
            alone
        };
        let failed = |e: io::Error| format!("garde du témoin : {e}");
        let mut child = command
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .env_clear()
            .env("LC_ALL", "C.UTF-8")
            .spawn()
            .map_err(failed)?;
        // Shorter than a pipe holds: nothing waits for the other side.
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(ONE_WRITER.as_bytes()).map_err(failed)?;
        }
        let output = child.wait_with_output().map_err(failed)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "garde du témoin refusée, deux nœuds pourraient écrire : {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    /// What the tool knows on this machine, without asking the witness.
    fn local_state(&self) -> Result<ToolNode, String> {
        let text = self.output(&["show", "state", "--local", "--json"])?;
        parsed(&text)
    }

    /// The nodes, as the witness sees them.
    fn state_of_all(&self) -> Result<Vec<ToolNode>, String> {
        let text = self.output(&["show", "state", "--json"])?;
        parsed(&text)
    }
}

/// A node in the words of the tool.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ToolNode {
    nodename: String,
    current_group_state: String,
    assigned_group_state: String,
    #[serde(default)]
    health: i32,
}

impl ToolNode {
    /// Whether the witness let this primary write without a standby. After
    /// a promotion, only once the former primary had its time to stop:
    /// `stop_replication` comes before, PostgreSQL already promoted.
    fn is_alone(&self) -> bool {
        let alone = |s: &str| matches!(s, "single" | "wait_primary");
        alone(&self.assigned_group_state)
            && (alone(&self.current_group_state) || self.current_group_state == "primary")
    }
}

/// The state file of the tool, as it prints it.
#[derive(Debug, Deserialize)]
struct ToolState {
    version: u32,
    last_secondary_contact: String,
}

/// Size of the state file of the tool, a C structure padded with zeros.
const STATE_LEN: usize = 1024;
/// Its version, the only one there is.
const STATE_VERSION: u32 = 1;
/// Where it keeps when it last saw its standby while the witness was
/// silent.
const CONTACT: std::ops::Range<usize> = 64..72;
/// 2 January 1970: in 1970 whatever the time zone.
const LONG_AGO: u64 = 86_400;

/// The state file with a contact, if it has none.
///
/// The tool stops an isolated primary once its last contacts with the
/// witness **and** with its standby are old enough, but never while it has
/// had no such contact with the standby. It only notes one when the witness
/// does not answer and the standby is still seen: on the first isolation,
/// both are lost at about the same time, and the primary may run on for
/// ever. [`LONG_AGO`] is as good as an old contact: the standby is looked
/// for first, each time.
fn with_contact(state: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let version = state.first_chunk().map(|b| u32::from_ne_bytes(*b));
    if state.len() != STATE_LEN || version != Some(STATE_VERSION) {
        return Err(format!("fichier d'état de {TOOL} : format inattendu"));
    }
    if state[CONTACT].iter().any(|b| *b != 0) {
        return Ok(None);
    }
    let mut new = state.to_vec();
    new[CONTACT].copy_from_slice(&LONG_AGO.to_ne_bytes());
    Ok(Some(new))
}

fn parsed<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|e| format!("réponse de {TOOL} : {e}"))
}

/// Runs `command`; its standard output, or why it failed.
fn captured(what: &str, command: &mut Command) -> Result<String, String> {
    let out = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{} : {e}", command.get_program().display()))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    // The last lines say why.
    let text = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = text.lines().filter(|l| !l.contains(" INFO ")).collect();
    Err(format!(
        "{what} : {} ; {}",
        out.status,
        lines[lines.len().saturating_sub(6)..].join(" / ")
    ))
}

/// A value of a setting, times in milliseconds, to compare what was written
/// with what PostgreSQL prints.
fn canonical(value: &str) -> String {
    let digits = value.len() - value.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (number, unit) = value.split_at(digits);
    let factor = match unit {
        "s" => 1000,
        "ms" => 1,
        _ => return value.to_owned(),
    };
    number
        .parse::<u64>()
        .map_or_else(|_| value.to_owned(), |n| (n * factor).to_string())
}

// ----------------------------------------------------------------- files

/// Replaces settings in `postgresql.auto.conf`, read last by PostgreSQL,
/// which must be stopped: `removed` go, `set` are written.
fn auto_conf(data: &Path, removed: &[&str], set: &[(&str, String)]) -> Result<(), String> {
    let path = data.join("postgresql.auto.conf");
    let failed = |e: io::Error| format!("{} : {e}", path.display());
    let text = fs::read_to_string(&path).map_err(failed)?;
    let new = replaced(&text, removed, set);
    if new == text {
        return Ok(());
    }
    replace(&path, new.as_bytes()).map_err(failed)
}

/// Replaces a file as a whole, on the disk when this returns, with the same
/// permissions.
fn replace(path: &Path, content: &[u8]) -> io::Result<()> {
    let temporary = beside(path, ".ostena");
    fs::copy(path, &temporary)?;
    let mut file = fs::File::create(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    match path.parent() {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

fn replaced(text: &str, removed: &[&str], set: &[(&str, String)]) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let name = line.split('=').next().unwrap_or_default().trim();
        if !removed.contains(&name) && !set.iter().any(|(n, _)| *n == name) {
            let _ = writeln!(out, "{line}");
        }
    }
    for (name, value) in set {
        let _ = writeln!(out, "{name} = '{}'", value.replace('\'', "''"));
    }
    out
}

/// The files of PostgreSQL that the tool moves into the data directory.
const FILES: [&str; 3] = ["postgresql.conf", "pg_hba.conf", "pg_ident.conf"];

/// Where Debian keeps them: `/etc/postgresql/16/main` for
/// `/var/lib/postgresql/16/main`.
fn configuration_dir(data: &Path) -> PathBuf {
    if data.join(FILES[0]).is_file() {
        return data.to_path_buf();
    }
    data.strip_prefix("/var/lib/postgresql").map_or_else(
        |_| data.to_path_buf(),
        |p| Path::new("/etc/postgresql").join(p),
    )
}

/// The lines a node needs in the two authentication files.
fn authentication() -> [(&'static str, String); 5] {
    [
        (
            "pg_hba.conf",
            format!("local replication {REPLICATOR} peer map={PAIR_ACCOUNT}"),
        ),
        (
            "pg_hba.conf",
            // Before a copy, the tool looks for its slot, and tries
            // `pg_rewind`: neither is a replication connection.
            format!("local postgres {REPLICATOR} peer map={PAIR_ACCOUNT}"),
        ),
        (
            "pg_hba.conf",
            // This role has no right; the relay lets the witness in here
            // only.
            format!("host postgres {HEALTH_ROLE} 127.0.0.0/8 trust"),
        ),
        (
            "pg_hba.conf",
            // The witness, or an account of this machine, tries no other
            // role over TCP.
            "host all all 127.0.0.0/8 reject".to_owned(),
        ),
        (
            "pg_ident.conf",
            format!("{PAIR_ACCOUNT} {PAIR_ACCOUNT} {REPLICATOR}"),
        ),
    ]
}

fn missing_lines(dir: &Path) -> Result<Vec<String>, String> {
    let mut missing = Vec::new();
    for file in ["pg_hba.conf", "pg_ident.conf"] {
        let path = dir.join(file);
        let text = fs::read_to_string(&path).map_err(|e| format!("{} : {e}", path.display()))?;
        let expected = authentication();
        let expected = expected.iter().filter(|(f, _)| *f == file);
        missing.extend(
            not_in_order(&text, expected.map(|(_, line)| line.as_str()))
                .into_iter()
                .map(|line| format!("{} : {line}", path.display())),
        );
    }
    Ok(missing)
}

/// The `expected` lines that `text` lacks, or has before the previous one:
/// PostgreSQL applies the first line that matches.
fn not_in_order<'a>(text: &str, expected: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut lines = text.lines();
    expected
        .filter(|line| {
            let mut rest = lines.clone();
            let found = rest.any(|l| l.split_whitespace().eq(line.split_whitespace()));
            if found {
                lines = rest;
            }
            !found
        })
        .collect()
}

fn require_lines(dir: &Path) -> Result<(), String> {
    let missing = missing_lines(dir)?;
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "à ajouter dans les fichiers de PostgreSQL, dans cet ordre et avant les règles plus \
             larges, puis relancer :\n  {}",
            missing.join("\n  ")
        ))
    }
}

fn create_state(state: &Path) -> Result<(), String> {
    for dir in [
        state.to_path_buf(),
        state.join("config"),
        state.join("data"),
        state.join("run"),
    ] {
        if !dir.is_dir() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| format!("{} : {e}", dir.display()))?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------ installation

fn init(config: &Path) -> Result<ExitCode, String> {
    let witness = section(config)?
        .ok_or("section [witness] absente : cette commande se lance sur la troisième machine")?;
    let instance = Instance::of_witness(&witness);
    instance.require_owner()?;
    instance.check_versions()?;
    if instance.data.exists() {
        return Err(format!("{} existe déjà", instance.data.display()));
    }
    create_state(&instance.state())?;
    let port = instance.port.to_string();
    let pgctl = instance.programs.join("pg_ctl").display().to_string();
    instance.output(&[
        "create",
        "monitor",
        "--pgctl",
        &pgctl,
        "--pgport",
        &port,
        "--hostname",
        &instance.address,
        // Accepted, though its help does not say so. Without it, every
        // address, before the setting below can apply.
        "--listen",
        &instance.address,
        "--skip-pg-hba",
        "--no-ssl",
    ])?;
    // Its own cluster, that nothing else uses: these files are ours.
    let account = &witness.postgresql_account;
    let files = [
        (
            "pg_hba.conf",
            format!(
                "# ostena witness init (ADR-0041): no password, no network.\n\
                 local {DATABASE} {NODE_ROLE} peer map=ostena_witness\n\
                 local all {account} peer\n"
            ),
        ),
        (
            "pg_ident.conf",
            format!(
                "ostena_witness {PAIR_ACCOUNT} {NODE_ROLE}\n\
                 ostena_witness {account} {NODE_ROLE}\n"
            ),
        ),
    ];
    for (name, text) in files {
        let path = instance.data.join(name);
        fs::write(&path, text).map_err(|e| format!("{} : {e}", path.display()))?;
    }
    instance.impose()?;
    instance.check()?;
    say(&format!(
        "Témoin créé dans {}. Démarrez ostena-pair puis ostena-witness.",
        instance.data.display()
    ));
    Ok(ExitCode::SUCCESS)
}

/// The two roles, before the tool creates them with more rights.
async fn roles(pool: &Pool) -> Result<(), CoreError> {
    for (role, replication) in [(REPLICATOR, true), (HEALTH_ROLE, false)] {
        if database::restrict_role(pool, role, replication).await? {
            tracing::info!(event = "witness.role_restricted", role);
        }
    }
    Ok(())
}

fn prepare(args: &Superuser) -> Result<ExitCode, String> {
    init_admin_logging(args.config());
    let loaded = load(args.config())?;
    let instance = Instance::of_node(&loaded)?;
    instance.check_versions()?;
    require_lines(&configuration_dir(&instance.data))?;
    crate::pair::as_superuser(args, &loaded, async |pool| {
        let state = database::database(pool).await?;
        if state.standby {
            return Err(CoreError::Invalid(
                "à lancer sur le primaire : la réplique reçoit ces rôles de lui".into(),
            ));
        }
        if state.solo.is_none() {
            return Err(CoreError::Invalid(
                "paire jamais préparée : `ostena core pair init` d'abord".into(),
            ));
        }
        roles(pool).await
    })?;
    // The tool connects there for `pg_rewind`.
    let target = DatabaseConfig {
        name: "postgres".into(),
        ..args.target(&loaded)
    };
    runtime(1)?
        .block_on(async {
            let pool = db::connect(&target, loaded.mode, Role::Login).await?;
            let outcome = database::allow_rewind(&pool, REPLICATOR).await;
            pool.close().await;
            outcome
        })
        .map_err(|e| e.to_string())?;
    say(
        "Primaire prêt. Arrêtez PostgreSQL sur les deux nœuds, ce nœud d'abord, puis `ostena \
         witness join` ici, et enfin là-bas.",
    );
    Ok(ExitCode::SUCCESS)
}

fn join(config: &Path) -> Result<ExitCode, String> {
    let loaded = load(config)?;
    let instance = Instance::of_node(&loaded)?;
    let Some(node) = &instance.node else {
        return Err("ce n'est pas un nœud core".into());
    };
    instance.require_owner()?;
    instance.check_versions()?;
    if instance.is_joined()? {
        return Err("ce PostgreSQL est déjà confié au témoin".into());
    }
    instance.require_stopped()?;
    let data = &instance.data;
    let exists = data.join("PG_VERSION").is_file();
    let state = instance.state();
    create_state(&state)?;
    let former = state.join("former");
    if exists {
        let dir = configuration_dir(data);
        require_lines(&dir)?;
        // What the tool replaces, read while it is still the operator's.
        let mut set = Vec::new();
        for name in KEPT {
            set.push((name, instance.setting(&dir, name)?));
        }
        keep_files(&dir, &former)?;
        // The connection of the manual mode would win over the one of the
        // tool, and no standby would ever be synchronous.
        auto_conf(
            data,
            &[
                "primary_conninfo",
                "primary_slot_name",
                "synchronous_standby_names",
            ],
            &[set, node_settings()].concat(),
        )?;
        remove_slots(data, REPLICATION_SLOT)?;
    }
    let port = instance.port.to_string();
    let pgctl = instance.programs.join("pg_ctl").display().to_string();
    let monitor = format!(
        "postgres://{NODE_ROLE}@{}:{port}/{DATABASE}?sslmode=disable",
        instance.witness
    );
    let socket_dir = instance.socket_dir.display().to_string();
    // The relay is between any two machines: PostgreSQL encrypts nothing,
    // as in the manual mode.
    instance.output(&[
        "create",
        "postgres",
        "--pgctl",
        &pgctl,
        "--pghost",
        &socket_dir,
        "--pgport",
        &port,
        "--listen",
        &instance.address,
        "--username",
        "postgres",
        "--dbname",
        "postgres",
        "--name",
        &node.name,
        "--hostname",
        &instance.address,
        "--monitor",
        &monitor,
        "--skip-pg-hba",
        "--no-ssl",
    ])?;
    instance.impose()?;
    instance.check()?;
    say("PostgreSQL confié au témoin. Démarrez ostena-witness et ostena-witness-follow.");
    Ok(ExitCode::SUCCESS)
}

/// Copies the files of PostgreSQL aside, with where they were.
fn keep_files(dir: &Path, former: &Path) -> Result<(), String> {
    let copy = || {
        if !former.is_dir() {
            fs::DirBuilder::new().mode(0o700).create(former)?;
        }
        for name in FILES.into_iter().chain(["start.conf"]) {
            if dir.join(name).is_file() {
                fs::copy(dir.join(name), former.join(name))?;
            }
        }
        fs::write(former.join("directory"), dir.display().to_string())
    };
    copy().map_err(|e: io::Error| format!("{} : {e}", former.display()))
}

/// Removes the replication slots whose name starts with `prefix`,
/// PostgreSQL stopped: one that nobody uses any more keeps the WAL.
fn remove_slots(data: &Path, prefix: &str) -> Result<(), String> {
    let dir = data.join("pg_replslot");
    let remove = || {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(prefix) {
                fs::remove_dir_all(entry.path())?;
            }
        }
        fs::File::open(&dir)?.sync_all()
    };
    remove().map_err(|e: io::Error| format!("{} : {e}", dir.display()))
}

// ---------------------------------------------------------------- service

fn run(config: &Path) -> Result<ExitCode, String> {
    let instance = Instance::load(config)?;
    instance.require_owner()?;
    instance.require_joined()?;
    instance.check_versions()?;
    // Left running by a tool that was killed: it is taken over as it is.
    if !instance.is_running() {
        instance.impose()?;
    }
    if instance.node.is_some() {
        instance.arm()?;
    } else {
        instance.guard_decisions()?;
    }
    instance.check()?;
    // This process becomes the tool: systemd watches it directly.
    let error = instance.tool(&["run"]).exec();
    Err(format!("{} : {error}", instance.tool_path().display()))
}

/// Interval between two looks at the local PostgreSQL. Below the time a
/// core tolerates an undeclared change (5 s), and short: a promoted node
/// serves only once declared.
const LOOK: Duration = Duration::from_millis(500);
/// A PostgreSQL that does not answer is asked again later.
const READ: Duration = Duration::from_secs(5);
/// Looks between two checks of the roles and of the former slot.
const UPKEEP: u32 = 120;

/// Without a word from PostgreSQL for this long, it is taken for frozen.
const FROZEN: Duration = Duration::from_secs(10);
/// Longest wait for one answer.
const WORD: Duration = Duration::from_secs(2);

/// Left to the sessions when PostgreSQL is asked to stop.
const LEAVE: Duration = Duration::from_secs(2);

/// Helps the tool with two PostgreSQL it would wait for without end.
///
/// **Frozen.** Ends one that is there but answers nothing. The tool only looks
/// whether the process exists: it would report it as running for ever, and
/// neither fail over nor let the other node write alone.
///
/// Killing it loses nothing that was acknowledged: it is a crash, from which
/// PostgreSQL recovers.
///
/// **Stopping.** When a former primary comes back, the tool may start it for
/// its recovery, then stop it before `pg_rewind`, in the mode that waits for
/// every session to end. One of ours, or of an operator, is enough for the
/// node never to come back. It is then stopped in the mode that the tool uses
/// everywhere else, which ends the sessions.
fn guard(instance: &Instance) {
    let socket = instance
        .socket_dir
        .join(format!(".s.PGSQL.{}", instance.port));
    let mut answered = Instant::now();
    let mut stopping: Option<Instant> = None;
    loop {
        std::thread::sleep(LOOK);
        if !instance.is_stopping() {
            stopping = None;
        } else if stopping.get_or_insert_with(Instant::now).elapsed() >= LEAVE {
            stopping = None;
            match own_postmaster(instance).and_then(|pid| signal(instance, "INT", pid)) {
                Ok(()) => tracing::warn!(
                    event = "witness.sessions_ended",
                    "l'arrêt de PostgreSQL attendait la fin des sessions : elles sont coupées"
                ),
                // Ended meanwhile, in general.
                Err(e) => tracing::debug!("{e}"),
            }
        }
        if !is_frozen(&socket) {
            answered = Instant::now();
        } else if answered.elapsed() >= FROZEN {
            match kill(instance) {
                Ok(pid) => tracing::error!(
                    event = "witness.postgresql_killed",
                    pid,
                    "PostgreSQL ne répondait plus : il est tué, le témoin peut décider"
                ),
                Err(e) => tracing::error!(event = "witness.postgresql_frozen", "{e}"),
            }
            // As long again for the next one, before it is judged.
            answered = Instant::now();
        }
    }
}

/// Whether PostgreSQL holds its socket and says nothing. The question is the
/// one that comes before any authentication ("is TLS possible?"): one byte
/// answers it, also when every connection is taken, during a recovery or a
/// shutdown. A PostgreSQL that is stopped is not frozen.
fn is_frozen(socket: &Path) -> bool {
    const QUESTION: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    let ask = || -> io::Result<()> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(WORD))?;
        stream.set_write_timeout(Some(WORD))?;
        stream.write_all(&QUESTION)?;
        stream.read_exact(&mut [0])
    };
    // A read or a write that times out.
    ask().is_err_and(|e| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    })
}

/// Kills the PostgreSQL of this node: the main process first, so that no
/// other starts, then its children. One that is frozen too would keep the
/// shared memory, without which PostgreSQL refuses to start again.
fn kill(instance: &Instance) -> Result<u32, String> {
    let pid = own_postmaster(instance)?;
    let children = children(pid);
    signal(instance, "KILL", pid)?;
    for child in children {
        // Most are gone already, with their parent.
        let _ = signal(instance, "KILL", child);
    }
    Ok(pid)
}

/// The main process of the PostgreSQL of this node. The number in its file
/// may have been given to another program since.
fn own_postmaster(instance: &Instance) -> Result<u32, String> {
    let pid = instance
        .postmaster()
        .ok_or("le processus de PostgreSQL est inconnu : aucun signal envoyé")?;
    let data = fs::canonicalize(&instance.data).map_err(|e| e.to_string())?;
    let is_it = fs::read_to_string(format!("/proc/{pid}/comm"))
        .is_ok_and(|c| c.trim() == "postgres")
        && fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|cwd| cwd == data);
    if is_it {
        Ok(pid)
    } else {
        Err(format!(
            "le processus {pid} n'est pas le PostgreSQL de ce nœud : aucun signal envoyé"
        ))
    }
}

fn signal(instance: &Instance, name: &str, pid: u32) -> Result<(), String> {
    captured(
        "signal à PostgreSQL",
        Command::new(instance.programs.join("pg_ctl")).args(["kill", name, &pid.to_string()]),
    )
    .map(drop)
}

/// The processes started by `parent`.
fn children(parent: u32) -> Vec<u32> {
    let Ok(processes) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    processes
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|pid| {
            // "pid (name) state parent …", where the name holds anything.
            fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .and_then(|(_, rest)| rest.split(' ').nth(1))
                    == Some(parent.to_string().as_str())
            })
        })
        .collect()
}

fn follow(args: &Superuser) -> Result<ExitCode, String> {
    let logging = crate::agent::read(args.config()).map(|c| c.logging);
    let _ = ostena_common::logging::init(&logging.unwrap_or_default());
    let loaded = load(args.config())?;
    let instance = Instance::of_node(&loaded)?;
    instance.require_joined()?;
    let target = args.target(&loaded);
    // Ends with the process.
    let guarded = Instance::of_node(&loaded)?;
    std::thread::spawn(move || guard(&guarded));
    runtime(1)?.block_on(async {
        let mut stopped = std::pin::pin!(crate::agent::wait_for_signals());
        ostena_platform::service::notify("READY=1");
        tracing::info!(event = "witness.follow_started");
        let mut said = String::new();
        loop {
            let turn = async {
                // PostgreSQL is stopped and started by the tool.
                match db::connect(&target, loaded.mode, Role::Login).await {
                    Ok(pool) => {
                        let reason = watch(&pool, &instance).await;
                        pool.close().await;
                        reason
                    }
                    Err(e) => e.to_string(),
                }
            };
            tokio::select! {
                reason = turn => {
                    if reason != said {
                        tracing::warn!(event = "witness.follow_waiting", "{reason}");
                        said = reason;
                    }
                }
                () = &mut stopped => return,
            }
            tokio::time::sleep(LOOK).await;
        }
    });
    Ok(ExitCode::SUCCESS)
}

/// Declares each change until PostgreSQL is lost; returns why.
async fn watch(pool: &Pool, instance: &Instance) -> String {
    let Some(node) = &instance.node else {
        return "ce n'est pas un nœud core".into();
    };
    let mut looks = 0u32;
    // Said once each.
    let (mut refused, mut wrong) = (false, false);
    // Asked during the time left to the former primary: the relay also looks
    // for the other machines, for some seconds if they are lost.
    let mut lacks: Option<JoinHandle<bool>> = None;
    loop {
        let state = match tokio::time::timeout(READ, database::database(pool)).await {
            Ok(Ok(state)) => state,
            Ok(Err(e)) => return e.to_string(),
            Err(_) => return "PostgreSQL ne répond pas".into(),
        };
        if !state.standby
            && looks.is_multiple_of(UPKEEP)
            && let Err(e) = upkeep(pool).await
        {
            return e.to_string();
        }
        looks = looks.wrapping_add(1);
        if state.undeclared() == Some(true) {
            lacks.get_or_insert_with(|| lacks_records(node, &state));
        } else {
            (lacks, refused, wrong) = (None, false, false);
        }
        let declared = match state.undeclared() {
            Some(true) if wrong => None,
            Some(true) => match decided_alone(instance).await {
                Ok(true) => {
                    let asked = match lacks.take() {
                        Some(asked) => asked.await.unwrap_or(false),
                        None => false,
                    };
                    if asked {
                        wrong = true;
                        tracing::error!(
                            event = "witness.wrong_promotion",
                            peer_node = %node.peer,
                            "le témoin a promu ce nœud, mais l'autre l'avait prévenu qu'il \
                             continuait seul : des enregistrements acquittés manquent ici, le \
                             core ne sert pas"
                        );
                        None
                    } else {
                        leave_mark(node, database::next_generation(&state));
                        Some(database::declare_decided(pool, &node.peer, true, "witness").await)
                    }
                }
                Ok(false) => {
                    // Lifted by hand, or a promotion not over yet.
                    if !refused {
                        tracing::warn!(
                            event = "witness.not_decided",
                            "aucune réplique n'est exigée, mais ce n'est pas (encore) une \
                             décision du témoin : le core ne sert pas"
                        );
                    }
                    refused = true;
                    None
                }
                Err(e) => return e,
            },
            // Its record is the first one that both nodes acknowledge.
            Some(false) if state.is_covered_with_witness() => {
                Some(database::declare_decided(pool, &node.peer, false, "witness").await)
            }
            _ => None,
        };
        match declared {
            Some(Ok(())) => tracing::warn!(
                event = if state.solo == Some(true) { "pair.restored" } else { "pair.solo" },
                peer_node = %node.peer,
                "décision du témoin, inscrite dans la chaîne"
            ),
            Some(Err(e)) => return e.to_string(),
            None => {}
        }
        tokio::time::sleep(LOOK).await;
    }
}

/// Asks the tool, which may hang with the disk: never on this thread.
async fn decided_alone(instance: &Instance) -> Result<bool, String> {
    let mut command = instance.tool(&["show", "state", "--local", "--json"]);
    let output = tokio::task::spawn_blocking(move || captured("état local", &mut command));
    let text = tokio::time::timeout(READ, output)
        .await
        .map_err(|_| format!("{TOOL} ne répond pas"))?
        .map_err(|e| e.to_string())??;
    parsed(&text).map(|node: ToolNode| node.is_alone())
}

/// Whether this node was promoted although the other one went on alone
/// since the last copy: a witness that is right never does that. The mark
/// comes from the other node, so it does not depend on the witness.
///
/// The passage alone that this copy knows does not count: it was then
/// catching up, and the witness knows whether it had finished.
fn lacks_records(node: &Node, state: &Database) -> JoinHandle<bool> {
    let (dir, promoted) = (node.relay_dir.clone(), state.is_promoted_since());
    let generation = state.generation;
    tokio::task::spawn_blocking(move || {
        if !promoted {
            return false;
        }
        match status::query(&dir) {
            Ok(relay) => relay
                .left_behind
                .is_some_and(|mark| i64::try_from(mark).unwrap_or(i64::MAX) > generation),
            Err(e) => {
                tracing::warn!(event = "pair.left_behind_unknown", "{e}");
                false
            }
        }
    })
}

/// Tells the other node that it is left behind, if it answers: the witness
/// knows, but would no longer be there after a return to the manual mode.
fn leave_mark(node: &Node, number: u64) {
    let dir = node.relay_dir.clone();
    // Up to some seconds if the other node is off: the core waits for the
    // declaration, not for this.
    std::thread::spawn(move || {
        if let Err(e) = mark::send(&dir, number) {
            tracing::warn!(event = "pair.left_behind_unknown", "{e}");
        }
    });
}

/// What a copy, or a former version, could bring back.
async fn upkeep(pool: &Pool) -> Result<(), CoreError> {
    roles(pool).await?;
    database::drop_slot(pool).await
}

// ------------------------------------------------------------------ state

/// The witness, as a machine of the pair sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Seen {
    /// Whether the witness answered.
    pub(crate) answers: bool,
    /// Whether a failure of the primary would be followed by a failover.
    pub(crate) ready: bool,
    /// The nodes, in its words.
    pub(crate) nodes: Vec<SeenNode>,
    /// Why not.
    pub(crate) problems: Vec<String>,
}

/// A node, in the words of the witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SeenNode {
    pub(crate) name: String,
    pub(crate) state: String,
    pub(crate) assigned: String,
    pub(crate) healthy: bool,
}

impl Seen {
    fn new(answer: Result<Vec<ToolNode>, String>) -> Self {
        let mut problems = Vec::new();
        let (answers, nodes) = match answer {
            Ok(nodes) => (true, nodes),
            Err(e) => {
                problems.push(format!(
                    "le témoin ne répond pas, aucune bascule automatique : {e}"
                ));
                (false, Vec::new())
            }
        };
        let is = |state: &str| {
            nodes.iter().any(|n| {
                n.current_group_state == state && n.assigned_group_state == state && n.health == 1
            })
        };
        let ready = is("primary") && is("secondary");
        if answers && !ready {
            problems.push("le témoin n'a pas de réplique prête à prendre le relais".into());
        }
        Self {
            answers,
            ready,
            nodes: nodes
                .into_iter()
                .map(|n| SeenNode {
                    name: n.nodename,
                    state: n.current_group_state,
                    assigned: n.assigned_group_state,
                    healthy: n.health == 1,
                })
                .collect(),
            problems,
        }
    }

    pub(crate) fn print(&self) {
        say(if self.answers {
            "Témoin : répond"
        } else {
            "Témoin : ne répond pas"
        });
        for n in &self.nodes {
            say(&format!(
                "  {} : {}{}{}",
                n.name,
                n.state,
                if n.state == n.assigned {
                    String::new()
                } else {
                    format!(" → {}", n.assigned)
                },
                if n.healthy { "" } else { ", ne répond pas" }
            ));
        }
    }
}

/// The witness of the pair, for `ostena core pair status`: `None` as long
/// as this PostgreSQL is not handed over to it.
pub(crate) fn seen(loaded: &Loaded) -> Result<Option<Seen>, String> {
    if loaded.pair.witness.is_none() {
        return Ok(None);
    }
    let instance = Instance::of_node(loaded)?;
    Ok(instance
        .is_joined()?
        .then(|| Seen::new(instance.state_of_all())))
}

/// Refuses a command of the manual mode, whose decision belongs to the
/// witness.
pub(crate) fn refuse_manual(loaded: &Loaded, command: &str) -> Result<(), String> {
    if loaded.pair.witness.is_some() && Instance::of_node(loaded)?.is_joined()? {
        return Err(format!(
            "« {command} » appartient au mode manuel : ici, le témoin décide. Pour reprendre la \
             main, `ostena witness leave` (docs/exploitation/paire-de-noeuds.md)"
        ));
    }
    Ok(())
}

fn witness_status(config: &Path, json: bool) -> Result<ExitCode, String> {
    let instance = Instance::load(config)?;
    instance.require_owner()?;
    instance.require_joined()?;
    let mut seen = Seen::new(instance.state_of_all());
    if let Err(e) = instance.check() {
        seen.problems.push(e);
    }
    if json {
        say(&serde_json::to_string_pretty(&seen).map_err(|e| e.to_string())?);
    } else {
        seen.print();
        for problem in &seen.problems {
            say(&format!("  - {problem}"));
        }
    }
    Ok(if seen.problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Longest wait for the other node to write, after [`switch`].
const SWITCH: Duration = Duration::from_secs(60);

/// The core is stopped first: it emptied its queues and closed its sessions
/// in order, and nothing is acknowledged while the role moves.
fn switch(args: &Superuser, to: &str) -> Result<ExitCode, String> {
    init_admin_logging(args.config());
    let loaded = load(args.config())?;
    let instance = Instance::of_node(&loaded)?;
    let Some(node) = &instance.node else {
        return Err("ce n'est pas un nœud core".into());
    };
    instance.require_owner()?;
    instance.require_joined()?;
    if to != node.peer {
        return Err(format!("--to {to} : l'autre nœud est {}", node.peer));
    }
    let state =
        crate::pair::as_superuser(args, &loaded, async |pool| database::database(pool).await)?;
    if state.standby {
        return Err("à lancer sur le nœud actif".into());
    }
    if !state.activation.as_ref().is_some_and(|a| a.stopped) {
        return Err(
            "le core tourne encore, ou ne s'est pas arrêté en ordre : `systemctl stop \
             ostena-core` ici d'abord"
                .into(),
        );
    }
    let seen = Seen::new(instance.state_of_all());
    if !seen.ready {
        return Err(seen.problems.join(" ; "));
    }
    // It also waits for the pair to be whole again, which may be long.
    let asked = instance.output(&["perform", "promotion", "--name", to, "--wait", "1"]);
    let start = Instant::now();
    loop {
        let writes = instance.state_of_all().is_ok_and(|nodes| {
            nodes.iter().any(|n| {
                n.nodename == to
                    && matches!(n.current_group_state.as_str(), "wait_primary" | "primary")
            })
        });
        if writes {
            break;
        }
        if start.elapsed() > SWITCH {
            return Err(format!(
                "{to} n'écrit pas encore ; suivez `ostena witness status`{}",
                asked.err().map_or_else(String::new, |e| format!(" : {e}"))
            ));
        }
        std::thread::sleep(LOOK);
    }
    say(&format!(
        "{to} est primaire, son core devient actif. Relancez ostena-core ici : il restera passif \
         (ostena core pair status)."
    ));
    Ok(ExitCode::SUCCESS)
}

/// How long a node must stay silent before it can be forgotten: several
/// rounds of checks of the witness, retries included.
const SILENT: Duration = Duration::from_secs(15);

const _: () = assert!(
    SILENT.as_secs()
        > 2 * (TIMING.check + (TIMING.check_timeout + TIMING.check) * TIMING.check_retries) as u64
);

fn forget(config: &Path, node: &str) -> Result<ExitCode, String> {
    let witness = section(config)?.ok_or("cette commande se lance sur la machine témoin")?;
    let instance = Instance::of_witness(&witness);
    instance.require_owner()?;
    instance.require_joined()?;
    let names: Vec<&str> = witness.nodes.iter().map(|n| n.node.as_str()).collect();
    let [a, b] = names[..] else {
        return Err("witness.nodes : deux nœuds attendus".into());
    };
    if ![a, b].contains(&node) {
        return Err(format!("{node} n'est pas dans witness.nodes"));
    }
    // One look is not enough: PostgreSQL just restarted there is still
    // unhealthy for the witness until its next checks.
    let start = Instant::now();
    loop {
        let known = instance.state_of_all()?;
        if known
            .iter()
            .any(|n| n.nodename == node && (n.health == 1 || n.is_alone()))
        {
            return Err(format!(
                "{node} répond, ou porte seul la base : il n'est pas perdu"
            ));
        }
        if start.elapsed() >= SILENT {
            break;
        }
        std::thread::sleep(LOOK);
    }
    confirm(
        &format!(
            "{node} ne pourra revenir que par `ostena witness join`, sur un dossier de données \
             vide.\nPour confirmer qu'il est perdu, tapez son nom : "
        ),
        node,
    )?;
    let address = loopback([a, b], Machine::Node(node)).to_string();
    instance.output(&[
        "drop",
        "node",
        "--hostname",
        &address,
        "--pgport",
        &instance.port.to_string(),
        "--force",
    ])?;
    say(&format!("{node} oublié par le témoin."));
    Ok(ExitCode::SUCCESS)
}

// ------------------------------------------------------------ manual mode

/// Edits the files of a stopped PostgreSQL only, so it needs neither the
/// witness nor the other node: this is the way out when the tool fails.
///
/// Whatever this node was, it then requires the other one. A former primary
/// that should not be one any more therefore acknowledges nothing, and
/// `ostena core pair rejoin` applies.
fn leave(config: &Path) -> Result<ExitCode, String> {
    let loaded = load(config)?;
    let instance = Instance::of_node(&loaded)?;
    let Some(node) = &instance.node else {
        return Err("ce n'est pas un nœud core".into());
    };
    instance.require_owner()?;
    instance.require_joined()?;
    instance.require_stopped()?;
    let data = &instance.data;
    let standby = data.join("standby.signal").is_file();
    let last = instance
        .local_state()
        .map_or_else(|_| "inconnu".to_owned(), |n| n.current_group_state);
    confirm(
        &format!(
            "Ce nœud ({}) est {} ; dernier état donné par le témoin : {last}.\nIl revient au mode \
             manuel : plus aucune bascule automatique. Faites de même sur {}.\nPour confirmer, \
             tapez le nom de ce nœud : ",
            node.name,
            if standby { "réplique" } else { "primaire" },
            node.peer
        ),
        &node.name,
    )?;
    let mut set = vec![("synchronous_standby_names", format!("\"{}\"", node.peer))];
    if standby {
        set.push((
            "primary_conninfo",
            format!(
                "host={} port={} user={REPLICATION_ROLE} requirepeer={PAIR_ACCOUNT} \
                 application_name={}",
                node.relay_dir.display(),
                instance.port,
                node.name
            ),
        ));
        set.push(("primary_slot_name", REPLICATION_SLOT.to_owned()));
    }
    let imposed = node_settings();
    let removed: Vec<&str> = imposed.iter().map(|(name, _)| *name).collect();
    auto_conf(data, &removed, &set)?;
    remove_slots(data, SLOT_PREFIX)?;
    let state = instance.state();
    restore_files(data, &state.join("former"))
        .map_err(|e| format!("fichiers de PostgreSQL ({}) : {e}", data.display()))?;
    // The tool had raised some of these: a standby refuses to start below
    // what its primary ran with.
    let control = captured(
        "pg_controldata",
        Command::new(instance.programs.join("pg_controldata"))
            .env("LC_ALL", "C")
            .arg(data),
    )?;
    let dir = configuration_dir(data);
    let mut raised = Vec::new();
    for (name, least) in least_settings(&control) {
        let own = instance.setting(&dir, name)?;
        if own.trim().parse::<u32>().is_ok_and(|own| own < least) {
            raised.push((name, least.to_string()));
        }
    }
    auto_conf(data, &[], &raised)?;
    let aside = beside(data, &format!(".witness-{}", now()));
    fs::rename(&state, &aside).map_err(|e| format!("{} : {e}", state.display()))?;
    say(&format!(
        "Mode manuel. État du témoin mis de côté : {}.\nEnsuite :\n  1. démarrez PostgreSQL ici, \
         puis `ostena core pair init` ;\n  2. retirez [pair.witness] de la configuration, puis \
         redémarrez ostena-pair et le core ;\n  3. les deux nœuds faits, `ostena core pair \
         status`.",
        aside.display()
    ));
    Ok(ExitCode::SUCCESS)
}

/// The settings that a standby cannot have below those of its primary, as
/// `pg_controldata` gives the latter.
fn least_settings(control: &str) -> Vec<(&'static str, u32)> {
    [
        "max_connections",
        "max_worker_processes",
        "max_wal_senders",
        "max_prepared_xacts",
        "max_locks_per_xact",
    ]
    .into_iter()
    .filter_map(|name| {
        let value = control.lines().find_map(|line| {
            let (label, value) = line.split_once(':')?;
            (label.trim() == format!("{name} setting")).then(|| value.trim().parse().ok())?
        })?;
        let name = match name {
            "max_prepared_xacts" => "max_prepared_transactions",
            "max_locks_per_xact" => "max_locks_per_transaction",
            name => name,
        };
        Some((name, value))
    })
    .collect()
}

/// Takes the includes of the tool out, and gives Debian its files back.
fn restore_files(data: &Path, former: &Path) -> io::Result<()> {
    let path = data.join(FILES[0]);
    let text = fs::read_to_string(&path)?;
    fs::write(&path, without_includes(&text))?;
    for entry in fs::read_dir(data)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(INCLUDED) && name.ends_with(".conf") {
            fs::remove_file(entry.path())?;
        }
    }
    // Absent on a node that the tool copied by itself.
    let Ok(dir) = fs::read_to_string(former.join("directory")) else {
        return Ok(());
    };
    let dir = PathBuf::from(dir);
    if dir == data {
        return Ok(());
    }
    // As they were before: `postgresql.conf` names its own paths there.
    for name in FILES.into_iter().chain(["start.conf"]) {
        if former.join(name).is_file() {
            fs::copy(former.join(name), dir.join(name))?;
        }
    }
    for name in FILES {
        fs::rename(data.join(name), former.join(format!("{name}.witness")))?;
    }
    Ok(())
}

fn without_includes(text: &str) -> String {
    text.lines()
        .filter(|l| !(l.trim_start().starts_with("include") && l.contains(INCLUDED)))
        .fold(String::new(), |mut out, line| {
            let _ = writeln!(out, "{line}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(current: &str, assigned: &str, health: i32) -> ToolNode {
        ToolNode {
            nodename: current.into(),
            current_group_state: current.into(),
            assigned_group_state: assigned.into(),
            health,
        }
    }

    #[test]
    fn alone_only_once_the_former_primary_had_its_time_to_stop() {
        for (current, assigned, alone) in [
            ("single", "single", true),
            ("wait_primary", "wait_primary", true),
            // Its standby is lost: this primary goes on.
            ("primary", "wait_primary", true),
            // Promoted, the former one may still run.
            ("stop_replication", "stop_replication", false),
            ("stop_replication", "wait_primary", false),
            ("prepare_promotion", "stop_replication", false),
            ("primary", "primary", false),
            ("wait_primary", "primary", false),
            ("primary", "draining", false),
            ("demote_timeout", "demoted", false),
            ("", "", false),
        ] {
            assert_eq!(
                node(current, assigned, 1).is_alone(),
                alone,
                "{current} -> {assigned}"
            );
        }
    }

    #[test]
    fn the_state_of_the_tool_is_read() {
        let nodes: Vec<ToolNode> = serde_json::from_str(
            r#"[{"health": 1, "node_id": 1, "group_id": 0, "nodename": "a",
                 "nodehost": "127.0.84.1", "nodeport": 5432, "reported_lsn": "0/3000",
                 "reported_tli": 1, "current_group_state": "primary",
                 "assigned_group_state": "primary"},
                {"health": 1, "nodename": "b", "current_group_state": "secondary",
                 "assigned_group_state": "secondary"}]"#,
        )
        .unwrap();
        let seen = Seen::new(Ok(nodes.clone()));
        assert!(seen.answers && seen.ready && seen.problems.is_empty());
        let mut lost = nodes.clone();
        lost[1].health = 0;
        let seen = Seen::new(Ok(lost));
        assert!(seen.answers && !seen.ready);
        assert_eq!(seen.problems.len(), 1);
        let seen = Seen::new(Err("délai".into()));
        assert!(!seen.answers && !seen.ready);
        assert!(seen.problems[0].contains("aucune bascule"));
    }

    #[test]
    fn settings_are_replaced_and_the_others_kept() {
        let text = "# Do not edit\nport = '5432'\nprimary_conninfo = 'host=/run'\n\
                    primary_slot_name = 'ostena_pair'\nwal_sender_timeout = '30s'\n";
        let new = replaced(
            text,
            &["primary_conninfo", "primary_slot_name"],
            &[
                ("wal_sender_timeout", "4s".into()),
                ("search_path", "it's".into()),
            ],
        );
        assert_eq!(
            new,
            "# Do not edit\nport = '5432'\nwal_sender_timeout = '4s'\nsearch_path = 'it''s'\n"
        );
        assert_eq!(
            replaced(&new, &[], &[("search_path", "it's".into())]),
            new,
            "idempotent"
        );
    }

    #[test]
    fn values_are_compared_whatever_their_unit() {
        for (a, b) in [("4s", "4000ms"), ("4s", "4000"), ("0", "0")] {
            assert_eq!(canonical(a), canonical(b));
        }
        assert_ne!(canonical("4s"), canonical("30s"));
        assert_ne!(canonical("/run"), canonical("/tmp"));
    }

    #[test]
    fn a_primary_never_isolated_has_a_contact() {
        assert!(with_contact(&[0; 10]).is_err());
        assert!(with_contact(&[0; STATE_LEN]).is_err());
        let mut state = vec![0; STATE_LEN];
        state[..4].copy_from_slice(&STATE_VERSION.to_ne_bytes());
        // What surrounds it: its role before, the lag after.
        state[56] = 7;
        state[72..80].fill(0xFF);
        let armed = with_contact(&state).unwrap().unwrap();
        assert_eq!(armed[..64], state[..64]);
        assert_eq!(armed[64..72], LONG_AGO.to_ne_bytes());
        assert_eq!(armed[72..], state[72..]);
        assert_eq!(with_contact(&armed), Ok(None));
    }

    #[test]
    fn the_first_line_that_matches_wins() {
        let expected = ["host a", "host all"];
        let of = |text| not_in_order(text, expected.into_iter());
        assert_eq!(of("# x\nhost   a\nlocal b\nhost\tall\n"), [""; 0]);
        assert_eq!(of("host all\nhost a\n"), ["host all"]);
        assert_eq!(of("#host a\nhost all\n"), ["host a"]);
        assert_eq!(of(""), expected);
    }

    #[test]
    fn the_includes_of_the_tool_go_and_no_other() {
        let text = "include 'postgresql-auto-failover-standby.conf' # by the tool\n\
                    include_dir = 'conf.d'\nport = 5432\n";
        assert_eq!(
            without_includes(text),
            "include_dir = 'conf.d'\nport = 5432\n"
        );
    }

    /// Only a PostgreSQL that is there and silent is frozen: one that is
    /// stopped, or that answers anything, is left to the tool.
    #[test]
    fn a_silent_postgresql_is_frozen_a_stopped_one_is_not() {
        let dir = std::env::temp_dir().join(format!("ostena-frozen-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        assert!(!is_frozen(&socket));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(is_frozen(&socket));
        // The first question is still waiting.
        let answers = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut question = [0; 8];
                stream.read_exact(&mut question).unwrap();
                assert_eq!(question, [0, 0, 0, 8, 4, 210, 22, 47]);
                let _ = stream.write_all(b"N");
            }
        });
        assert!(!is_frozen(&socket));
        answers.join().unwrap();
        // Its file remains, nobody listens.
        assert!(!is_frozen(&socket));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_children_of_a_process_are_found() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let found = children(std::process::id());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(found.contains(&child.id()));
        assert!(!found.contains(&std::process::id()));
    }

    #[test]
    fn a_standby_keeps_the_settings_its_primary_needs() {
        let control = "wal_log_hints setting:                on\n\
                       max_connections setting:              100\n\
                       max_worker_processes setting:         8\n\
                       max_wal_senders setting:              12\n\
                       max_prepared_xacts setting:           0\n\
                       max_locks_per_xact setting:           64\n";
        assert_eq!(
            least_settings(control),
            [
                ("max_connections", 100),
                ("max_worker_processes", 8),
                ("max_wal_senders", 12),
                ("max_prepared_transactions", 0),
                ("max_locks_per_transaction", 64),
            ]
        );
    }
}
