//! `ostena core backup` and `ostena vault backup` (ADR-0043): `pg_dump`
//! encrypted to the offline recovery key as it is produced, `pg_restore`
//! into an empty database, and the record that tells the restoration.
//!
//! Both run under the migration account, like `migrate`. Nothing is ever
//! written in clear.

use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use ostena_audit::{ChainId, ChainTip, Head};
use ostena_common::config::{Mode, OWNER_ROLE, VAULT_OWNER_ROLE};
use ostena_common::secret::SecretBytes;
use ostena_core::backup as core_db;
use ostena_crypto::backup::{self as sealed, CHUNK, Header, OpeningKey, Origin};
use ostena_crypto::release::hex;
use ostena_platform::private_file;
use ostena_vault::backup as vault_db;
use serde::{Deserialize, Serialize};

use crate::backup::{at, digest, hash_file, origin_name};
use crate::core::{fail, init_admin_logging, runtime};

const SUFFIX: &str = ".ostbak";
const PARTIAL: &str = ".partial";
const DAY: u64 = 86_400;
const MAX_MANIFEST: usize = 64 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum DbBackupCommand {
    /// Write an encrypted backup of the database, then remove the ones older
    /// than `--keep-days` (migration account).
    Create(CreateArgs),
    /// Restore a backup into the empty database that `db init` made, the
    /// service stopped (migration account).
    Restore(RestoreArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CreateArgs {
    /// Configuration file, the one of the other commands by default.
    #[arg(long)]
    config: Option<PathBuf>,
    /// The public recovery key.
    #[arg(long, default_value = "/etc/ostena/backup-recovery.pub")]
    recovery_key: PathBuf,
    /// Directory of the backups, which exists.
    #[arg(long)]
    out_dir: PathBuf,
    /// Days a backup is kept; the one just made always is.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3650))]
    keep_days: u64,
}

#[derive(Debug, Args)]
pub(crate) struct RestoreArgs {
    /// The backup.
    file: PathBuf,
    /// Configuration file, the one of the other commands by default.
    #[arg(long)]
    config: Option<PathBuf>,
    /// The key of this backup (`ostena backup unlock`).
    #[arg(long)]
    opening_key: PathBuf,
    /// SHA-256 noted when the backup was made. Required: whoever has the
    /// public key can make a backup, and a backup runs as the owner of the
    /// database.
    #[arg(long, value_parser = digest)]
    sha256: [u8; 32],
}

/// What a backup says of its content, before the dump.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    schema_version: i64,
    chain_id: String,
    last_seq: u64,
    last_hash: String,
    head: Option<String>,
}

impl Manifest {
    fn new(schema_version: i64, tip: &ChainTip, head: Option<&Head>) -> Self {
        Self {
            version: ostena_common::VERSION.into(),
            schema_version,
            chain_id: hex(&tip.chain_id.to_bytes()),
            last_seq: tip.seq,
            last_hash: hex(&tip.hash),
            head: head.map(Head::to_text),
        }
    }

    fn end(&self) -> Option<(ChainTip, Option<Head>)> {
        let chain = u128::from_str_radix(&self.chain_id, 16).ok()?;
        let tip = ChainTip {
            chain_id: ChainId::from_bytes(chain.to_be_bytes()),
            seq: self.last_seq,
            hash: digest(&self.last_hash).ok()?,
        };
        let head = self.head.as_deref().map(Head::from_text).transpose().ok()?;
        Some((tip, head))
    }
}

/// The database of a role, as its configuration names it.
struct Database {
    origin: Origin,
    config: PathBuf,
    socket_dir: PathBuf,
    port: u16,
    name: String,
    user: String,
    owner: &'static str,
    latest: i64,
    source: Source,
}

enum Source {
    Core(ostena_common::config::DatabaseConfig, Mode),
    Vault(ostena_common::config::VaultDatabaseConfig, Mode),
}

impl Database {
    fn load(origin: Origin, config: Option<PathBuf>) -> Result<Self, String> {
        let config = config.unwrap_or_else(|| match origin {
            Origin::Core => crate::core_config(),
            Origin::Vault => crate::vault::CONFIG.into(),
        });
        init_admin_logging(&config);
        let (source, tcp, socket_dir, port, name, user) = match origin {
            Origin::Core => {
                let loaded = crate::core::load_for_database(&config)?;
                let d = loaded.core.database;
                let parts = (
                    d.socket_dir.clone(),
                    d.name.clone(),
                    d.migration_user.clone(),
                );
                let (tcp, port) = (d.tcp.is_some(), d.port);
                let source = Source::Core(d, loaded.config.mode);
                (source, tcp, parts.0, port, parts.1, parts.2)
            }
            Origin::Vault => {
                let (mode, vault) = crate::vault::load(&config)?;
                let d = vault.database;
                let parts = (
                    d.socket_dir.clone(),
                    d.name.clone(),
                    d.migration_user.clone(),
                );
                let (tcp, port) = (d.tcp.is_some(), d.port);
                let source = Source::Vault(d, mode);
                (source, tcp, parts.0, port, parts.1, parts.2)
            }
        };
        if tcp {
            return Err(
                "sauvegarde : seule une base jointe par son socket Unix est prise en \
                        charge ; sauvegardez une base distante avec les moyens de son serveur"
                    .into(),
            );
        }
        // Never read as a connection string by the programs of PostgreSQL.
        if name.contains(['=', ':', '/']) {
            return Err(format!("nom de base refusé pour une sauvegarde : {name}"));
        }
        Ok(Self {
            origin,
            config,
            socket_dir,
            port,
            name,
            user,
            owner: match origin {
                Origin::Core => OWNER_ROLE,
                Origin::Vault => VAULT_OWNER_ROLE,
            },
            latest: match origin {
                Origin::Core => ostena_core::schema::latest_version(),
                Origin::Vault => ostena_vault::db::MIGRATOR
                    .iter()
                    .map(|m| m.version)
                    .max()
                    .unwrap_or(0),
            },
            source,
        })
    }

    async fn connect(&self) -> Result<ostena_core::db::Pool, String> {
        match &self.source {
            Source::Core(d, mode) => {
                ostena_core::db::connect(d, *mode, ostena_core::db::Role::Owner)
                    .await
                    .map_err(|e| e.to_string())
            }
            Source::Vault(d, mode) => {
                ostena_vault::db::connect(d, *mode, ostena_vault::db::Role::Owner)
                    .await
                    .map_err(|e| e.to_string())
            }
        }
    }

    /// A program of PostgreSQL on this database, as the owner of the schema,
    /// with nothing of the caller's environment.
    fn program(&self, name: &str) -> Command {
        let mut command = Command::new(name);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C.UTF-8")
            .arg("--host")
            .arg(&self.socket_dir)
            .args(["--port", &self.port.to_string()])
            .args(["--username", &self.user])
            .args(["--dbname", &self.name])
            .args(["--role", self.owner])
            .arg("--no-password");
        command
    }

    fn command(&self, rest: &str) -> String {
        format!(
            "ostena {} {rest} --config {}",
            origin_name(self.origin),
            self.config.display()
        )
    }
}

/// Runs a command.
pub(crate) fn main(origin: Origin, command: DbBackupCommand) -> ExitCode {
    let done = match command {
        DbBackupCommand::Create(args) => create(origin, args),
        DbBackupCommand::Restore(args) => restore(origin, &args),
    };
    match done {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn started(name: &str, e: &io::Error) -> String {
    format!("{name} : {e} (paquet postgresql-client)")
}

// ---------------------------------------------------------------- create

/// A file removed unless it is kept.
struct Unfinished(Option<PathBuf>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn create(origin: Origin, args: CreateArgs) -> Result<String, String> {
    let database = Database::load(origin, args.config)?;
    let key = fs::read(&args.recovery_key).map_err(at(&args.recovery_key))?;
    let key = sealed::parse_public(&key).map_err(|_| {
        format!(
            "{} : clé publique de récupération attendue (ostena backup key-new)",
            args.recovery_key.display()
        )
    })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    runtime(1)?.block_on(async {
        let pool = database.connect().await?;
        if origin == Origin::Core
            && core_db::is_replica(&pool)
                .await
                .map_err(|e| e.to_string())?
        {
            tracing::info!(
                event = "backup.skipped",
                "réplique : l'actif de la paire sauvegarde"
            );
            return Ok(
                "base en réplication : l'actif de la paire la sauvegarde, rien à faire".into(),
            );
        }
        // Held until pg_dump is done: the manifest and the dump see the same
        // state.
        let (snapshot, manifest, _held): (String, Manifest, Box<dyn std::any::Any>) = match origin {
            Origin::Core => {
                let s = core_db::snapshot(&pool).await.map_err(|e| e.to_string())?;
                let m = Manifest::new(s.schema_version, &s.end.tip, s.end.head.as_ref());
                (s.name.clone(), m, Box::new(s))
            }
            Origin::Vault => {
                let s = vault_db::snapshot(&pool).await.map_err(|e| e.to_string())?;
                let m = Manifest::new(s.schema_version, &s.end.tip, s.end.head.as_ref());
                (s.name.clone(), m, Box::new(s))
            }
        };
        let (path, named) = write_file(&database, &args.out_dir, &key, now, &snapshot, &manifest)?;
        let mut lines = vec![
            format!("sauvegarde : {}", path.display()),
            format!("identifiant : {}", hex(&named.id)),
            format!("taille : {}", named.size),
            format!("dernier enregistrement d'audit : n° {}", manifest.last_seq),
            format!("clé de récupération : {}", sealed::fingerprint(&key)),
            format!("sha256 : {}", hex(&named.sha256)),
        ];
        // For the journal of the system, kept apart from the machine: the
        // vault cannot write it in its own chain (ADR-0043).
        tracing::info!(
            event = "backup.created",
            origin = origin_name(origin),
            backup_id = %hex(&named.id),
            sha256 = %hex(&named.sha256),
            size = named.size,
            last_seq = manifest.last_seq,
            "sauvegarde chiffrée écrite"
        );
        if origin == Origin::Core {
            let seq = core_db::record_created(&pool, &named).await.map_err(|e| {
                format!(
                    "{e}\nla sauvegarde {} est complète (sha256 {}), mais absente de la chaîne \
                     d'audit",
                    path.display(),
                    hex(&named.sha256)
                )
            })?;
            lines.push(format!("inscrite dans la chaîne d'audit : n° {seq}"));
        }
        for old in prune(&args.out_dir, origin, now, args.keep_days, &path)? {
            lines.push(format!(
                "retirée (plus de {} j) : {}",
                args.keep_days,
                old.display()
            ));
        }
        Ok(lines.join("\n"))
    })
}

fn write_file(
    database: &Database,
    dir: &Path,
    key: &ostena_crypto::hybrid::envelope::RecipientPublicKey,
    now: u64,
    snapshot: &str,
    manifest: &Manifest,
) -> Result<(PathBuf, core_db::Named), String> {
    let tag: [u8; 4] = ostena_crypto::rand::array().map_err(|e| e.to_string())?;
    // Sorted by date; the draw keeps two backups of the same second apart.
    let name = format!(
        "ostena-{}-{}-{}{SUFFIX}",
        origin_name(database.origin),
        stamp(now),
        hex(&tag)
    );
    let path = dir.join(&name);
    let partial = dir.join(format!("{name}{PARTIAL}"));
    let file = private_file::create_new(&partial, private_file::Reader::CurrentProcess)
        .map_err(at(&partial))?;
    let mut unfinished = Unfinished(Some(partial.clone()));

    let mut out = sealed::Writer::new(file, key, database.origin, now).map_err(at(&partial))?;
    let id = out.header().id;
    let head = serde_json::to_vec(manifest).map_err(|e| e.to_string())?;
    let len = u32::try_from(head.len()).map_err(|e| e.to_string())?;
    out.write_all(&len.to_be_bytes())
        .and_then(|()| out.write_all(&head))
        .map_err(at(&partial))?;

    let mut child = database
        .program("pg_dump")
        .args(["--format=custom", "--snapshot", snapshot])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| started("pg_dump", &e))?;
    let copied = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("sortie de pg_dump absente"))
        .and_then(|mut dump| copy(&mut dump, &mut out));
    if copied.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| started("pg_dump", &e))?;
    copied.map_err(at(&partial))?;
    if !status.success() {
        return Err(format!(
            "pg_dump en échec ({status}) : aucune sauvegarde écrite"
        ));
    }
    let (file, size, sha256) = out.finish().map_err(at(&partial))?;
    file.sync_all().map_err(at(&partial))?;
    fs::rename(&partial, &path).map_err(at(&path))?;
    unfinished.0 = None;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(at(dir))?;
    Ok((
        path,
        core_db::Named {
            id,
            sha256,
            size,
            time: now,
        },
    ))
}

/// Copies in a buffer that is erased: the dump holds personal data.
fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// `YYYYMMDDTHHMMSSZ` of Unix seconds.
fn stamp(secs: u64) -> String {
    crate::audit::utc(secs.saturating_mul(1000))
        .chars()
        .take(19)
        .filter_map(|c| match c {
            '-' | ':' => None,
            ' ' => Some('T'),
            c => Some(c),
        })
        .chain(std::iter::once('Z'))
        .collect()
}

/// Removes the backups of `origin` begun more than `days` ago, never `last`,
/// and what an interrupted command left for more than a day.
fn prune(
    dir: &Path,
    origin: Origin,
    now: u64,
    days: u64,
    last: &Path,
) -> Result<Vec<PathBuf>, String> {
    let prefix = format!("ostena-{}-", origin_name(origin));
    let mut removed = Vec::new();
    for entry in fs::read_dir(dir).map_err(at(dir))? {
        let path = entry.map_err(at(dir))?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !name.starts_with(&prefix) || path == last {
            continue;
        }
        let old = if name.ends_with(SUFFIX) {
            // Only a file that is a backup of this role, by its own date.
            File::open(&path)
                .ok()
                .and_then(|mut f| Header::read(&mut f).ok())
                .is_some_and(|h| h.origin == origin && h.time.saturating_add(days * DAY) < now)
        } else {
            name.ends_with(PARTIAL)
                && fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > Duration::from_secs(DAY)))
        };
        if old {
            fs::remove_file(&path).map_err(at(&path))?;
            tracing::info!(event = "backup.removed", file = %path.display(), "sauvegarde échue");
            removed.push(path);
        }
    }
    removed.sort();
    Ok(removed)
}

// --------------------------------------------------------------- restore

/// The plaintext of a backup, as a stream.
struct Plain<R: Read> {
    reader: sealed::Reader<R>,
    chunk: zeroize::Zeroizing<Vec<u8>>,
    at: usize,
}

impl<R: Read> Read for Plain<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.chunk.len() {
            let Some(chunk) = self.reader.next_chunk().map_err(io::Error::other)? else {
                return Ok(0);
            };
            self.chunk.clear();
            self.chunk.extend_from_slice(chunk);
            self.at = 0;
        }
        let n = buf.len().min(self.chunk.len() - self.at);
        buf[..n].copy_from_slice(&self.chunk[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Opens the backup at the start of `file`; the manifest is read, the dump
/// comes next.
fn open<'a>(
    file: &'a mut File,
    key: &OpeningKey,
) -> Result<(Header, Manifest, Plain<io::BufReader<&'a mut File>>), String> {
    file.rewind().map_err(|e| e.to_string())?;
    let (header, reader) =
        sealed::Reader::new(io::BufReader::new(file), key).map_err(|e| e.to_string())?;
    let mut plain = Plain {
        reader,
        chunk: zeroize::Zeroizing::new(Vec::new()),
        at: 0,
    };
    let mut len = [0u8; 4];
    plain.read_exact(&mut len).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MANIFEST {
        return Err("manifeste de sauvegarde trop long".into());
    }
    let mut manifest = vec![0u8; len];
    plain.read_exact(&mut manifest).map_err(|e| e.to_string())?;
    let manifest = serde_json::from_slice(&manifest)
        .map_err(|e| format!("manifeste de sauvegarde illisible : {e}"))?;
    Ok((header, manifest, plain))
}

/// A backup checked from end to end.
struct Checked {
    file: File,
    key: OpeningKey,
    named: core_db::Named,
    tip: ChainTip,
    head: Option<Head>,
}

/// Checks everything before the database is touched. The file stays open:
/// what is restored is what was checked.
fn check(database: &Database, args: &RestoreArgs) -> Result<Checked, String> {
    let key = fs::read(&args.opening_key)
        .map(SecretBytes::from)
        .map_err(at(&args.opening_key))?;
    let key = OpeningKey::parse(&key).map_err(|_| {
        format!(
            "{} : clé d'ouverture attendue (ostena backup unlock)",
            args.opening_key.display()
        )
    })?;

    let mut file = File::open(&args.file).map_err(at(&args.file))?;
    let (sha256, size) = hash_file(&mut file).map_err(at(&args.file))?;
    if sha256 != args.sha256 {
        return Err(format!(
            "{} : SHA-256 {}, et non celui attendu ; rien n'est restauré",
            args.file.display(),
            hex(&sha256)
        ));
    }
    let (header, manifest, mut plain) = open(&mut file, &key)?;
    if header.origin != database.origin {
        return Err(format!(
            "sauvegarde de « {} », et non de « {} »",
            origin_name(header.origin),
            origin_name(database.origin)
        ));
    }
    if manifest.schema_version > database.latest {
        return Err(format!(
            "sauvegarde au schéma {} (version {}), plus récent que ce binaire ({}) : installez \
             d'abord cette version",
            manifest.schema_version, manifest.version, database.latest
        ));
    }
    let (tip, head) = manifest.end().ok_or("manifeste de sauvegarde incohérent")?;
    copy(&mut plain, &mut io::sink()).map_err(|e| e.to_string())?;
    drop(plain);
    let named = core_db::Named {
        id: header.id,
        sha256,
        size,
        time: header.time,
    };
    Ok(Checked {
        file,
        key,
        named,
        tip,
        head,
    })
}

fn restore(origin: Origin, args: &RestoreArgs) -> Result<String, String> {
    let database = Database::load(origin, args.config.clone())?;
    let Checked {
        mut file,
        key,
        named,
        tip,
        head,
    } = check(&database, args)?;
    runtime(1)?.block_on(async {
        let pool = database.connect().await?;
        // The service of the vault holds its database; the one of the core
        // does not start on an empty one.
        let _held = match origin {
            Origin::Core => {
                core_db::require_empty(&pool)
                    .await
                    .map_err(|e| e.to_string())?;
                None
            }
            Origin::Vault => {
                let service_lock = ostena_vault::db::hold(&pool)
                    .await
                    .map_err(|e| e.to_string())?;
                vault_db::require_empty(&pool)
                    .await
                    .map_err(|e| e.to_string())?;
                Some(service_lock)
            }
        };
        let (_, _, mut plain) = open(&mut file, &key)?;
        run_restore(&database, &mut plain)?;
        let seq = match origin {
            Origin::Core => {
                core_db::record_restored(&pool, &core_db::ChainEnd { tip, head }, &named)
                    .await
                    .map_err(|e| e.to_string())
            }
            Origin::Vault => vault_db::record_restored(
                &pool,
                &vault_db::ChainEnd { tip, head },
                &vault_db::Named {
                    id: named.id,
                    sha256: named.sha256,
                    size: named.size,
                    time: named.time,
                },
                uid(),
            )
            .await
            .map_err(|e| e.to_string()),
        }
        .map_err(|e| {
            format!(
                "{e}\nbase restaurée mais restauration non inscrite : ne démarrez pas le service, \
                 supprimez cette base et recommencez"
            )
        })?;
        tracing::warn!(
            event = "audit.restored",
            origin = origin_name(origin),
            backup_id = %hex(&named.id),
            sha256 = %hex(&named.sha256),
            last_seq = tip.seq,
            "base restaurée depuis une sauvegarde"
        );
        Ok(format!(
            "base restaurée au {} : la chaîne d'audit reprend après l'enregistrement n° {}, la \
             restauration y est inscrite au n° {seq}\nensuite : {}, puis les contrôles de \
             docs/exploitation/sauvegarde.md, avant de rouvrir les accès (ce qui a été révoqué \
             depuis cette date ne l'est plus)",
            crate::audit::utc(named.time.saturating_mul(1000)),
            tip.seq,
            database.command("migrate"),
        ))
    })
}

fn run_restore(database: &Database, dump: &mut impl Read) -> Result<(), String> {
    let mut child = database
        .program("pg_restore")
        .args(["--no-owner", "--single-transaction", "--exit-on-error"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| started("pg_restore", &e))?;
    let copied = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("entrée de pg_restore absente"))
        .and_then(|mut stdin| copy(dump, &mut stdin));
    // Its own message comes first: a broken pipe only says that it stopped.
    let status = child.wait().map_err(|e| started("pg_restore", &e))?;
    if !status.success() {
        return Err(format!(
            "pg_restore en échec ({status}) : rien n'est restauré, la base est restée vide"
        ));
    }
    copied.map_err(|e| format!("lecture de la sauvegarde : {e}"))
}

/// The account of this process, as the kernel tells it.
fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_sorts_by_date() {
        assert_eq!(stamp(0), "19700101T000000Z");
        assert_eq!(stamp(1_798_099_199), "20261224T075959Z");
    }

    #[test]
    fn only_old_backups_of_the_same_role_are_removed() {
        let dir = std::env::temp_dir().join(format!("ostena-prune-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (_, public) = sealed::new_recovery_key().unwrap();
        let key = sealed::parse_public(&public).unwrap();
        let now = 100 * DAY;
        let write = |name: &str, origin, time| {
            let path = dir.join(name);
            sealed::Writer::new(File::create(&path).unwrap(), &key, origin, time)
                .unwrap()
                .finish()
                .unwrap();
            path
        };
        let old = write("ostena-core-a.ostbak", Origin::Core, 60 * DAY);
        let kept = [
            write("ostena-core-b.ostbak", Origin::Core, 80 * DAY),
            // The last one, even with a clock set back.
            write("ostena-core-c.ostbak", Origin::Core, 1),
            // Not what its name says, or not ours.
            write("ostena-core-d.ostbak", Origin::Vault, 1),
            write("ostena-vault-e.ostbak", Origin::Vault, 1),
            write("other.ostbak", Origin::Core, 1),
        ];
        let removed = prune(&dir, Origin::Core, now, 30, &kept[1]).unwrap();
        assert_eq!(removed, [old]);
        assert!(kept.iter().all(|p| p.exists()));
        fs::remove_dir_all(&dir).unwrap();
    }
}
