//! The machines and the privileged accounts of the directories, to choose
//! destinations among them (ADR-0067).
//!
//! A directory is read when an administrator asks, with the service account
//! that reads its users; it is never written. What was read stays in
//! memory half an hour, to search it and leaf through it, then is dropped:
//! nothing of it goes to the database but the destinations created.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ostena_audit::{EventKind, field};
use ostena_common::api::discovery::{
    DiscoveredAccount, DiscoveredMachine, DiscoveryReading, DiscoverySource, DiscoverySources,
    MachineList, MachinesQuery,
};
use sqlx::PgPool;

use crate::audit::Clock;
use crate::error::CoreError;
use crate::identity::{Directories, Discovered, IdentityError};
use crate::inventory::{Admin, commit_granting};

/// How long a reading is kept.
const KEPT: Duration = Duration::from_mins(30);
/// Most accounts said of a directory.
const MAX_ACCOUNTS: usize = 500;

/// Why a directory gives nothing.
#[derive(Debug)]
pub enum DiscoveryError {
    /// No such source, one whose machines cannot be read, or one that was
    /// not read lately.
    Unread(String),
    /// The directory refused, or does not answer.
    Directory(IdentityError),
    /// Anything else.
    Core(CoreError),
}

impl From<CoreError> for DiscoveryError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for DiscoveryError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

struct Reading {
    at: u64,
    found: Discovered,
}

type Readings = Arc<Mutex<HashMap<String, Arc<Reading>>>>;

/// The discovery of a core.
pub struct Discovery {
    pool: PgPool,
    directories: Arc<Directories>,
    clock: Arc<dyn Clock>,
    readings: Readings,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery").finish_non_exhaustive()
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl Discovery {
    /// The discovery in `directories`.
    pub fn new(pool: PgPool, directories: Arc<Directories>, clock: Arc<dyn Clock>) -> Self {
        Self {
            pool,
            directories,
            clock,
            readings: Readings::default(),
        }
    }

    fn reading(&self, source: &str) -> Option<Arc<Reading>> {
        self.readings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(source)
            .cloned()
    }

    /// Reads the machines and the accounts of `source`, as `by`.
    ///
    /// # Errors
    ///
    /// [`DiscoveryError`]; the former reading stays then.
    pub async fn read(&self, by: Admin, source: &str) -> Result<(), DiscoveryError> {
        let directory = (self.directories.sources().iter())
            .find(|s| s.name == source && s.discovers())
            .ok_or_else(|| DiscoveryError::Unread(source.to_owned()))?;
        let found = directory
            .discover()
            .await
            .map_err(DiscoveryError::Directory)?;
        let mut tx = self.pool.begin().await?;
        let actor = by.actor(&mut tx).await?;
        let event = by
            .event(EventKind::IdentityDiscovered, actor)
            .text(field::IDENTITY_SOURCE, source)
            .u64(field::MACHINES, found.machines.len() as u64)
            .u64(field::PRIVILEGED_ACCOUNTS, found.accounts.len() as u64);
        // Written before anything is shown.
        commit_granting(tx, event).await?;
        let reading = Arc::new(Reading {
            at: self.clock.now_ms() / 1000,
            found,
        });
        self.readings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(source.to_owned(), reading.clone());
        let (readings, source) = (Arc::downgrade(&self.readings), source.to_owned());
        tokio::spawn(async move {
            tokio::time::sleep(KEPT).await;
            if let Some(readings) = readings.upgrade() {
                let mut readings = readings.lock().unwrap_or_else(PoisonError::into_inner);
                if readings
                    .get(&source)
                    .is_some_and(|r| Arc::ptr_eq(r, &reading))
                {
                    readings.remove(&source);
                }
            }
        });
        Ok(())
    }

    /// The directories, and what was read of each.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn sources(&self) -> Result<DiscoverySources, CoreError> {
        let mut sources = Vec::new();
        for directory in self.directories.sources() {
            let reading = match self.reading(&directory.name) {
                Some(reading) => Some(self.described(&reading).await?),
                None => None,
            };
            sources.push(DiscoverySource {
                name: directory.name.clone(),
                readable: directory.discovers(),
                reading,
            });
        }
        Ok(DiscoverySources { sources })
    }

    async fn described(&self, reading: &Reading) -> Result<DiscoveryReading, CoreError> {
        let known = self.destinations(&reading.found).await?;
        let found = &reading.found;
        let accounts = &found.accounts[..found.accounts.len().min(MAX_ACCOUNTS)];
        let logins: Vec<String> = accounts.iter().map(|a| a.login.to_lowercase()).collect();
        let names: Vec<String> = accounts.iter().map(|a| a.account.to_lowercase()).collect();
        // `login@domain`, or `DOMAIN\login`.
        let rows = sqlx::query!(
            r#"SELECT lower(name) AS "name!", count(DISTINCT resource_id) AS "n!"
                 FROM target_account
                WHERE lower(name) = ANY ($1)
                   OR (strpos(name, '\') > 0 AND lower(split_part(name, '\', 2)) = ANY ($2))
                GROUP BY 1"#,
            &names,
            &logins,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut opened: HashMap<&str, u32> = HashMap::new();
        for r in &rows {
            let login = r.name.split_once('\\').map_or_else(
                || r.name.split('@').next().unwrap_or(&r.name),
                |(_, login)| login,
            );
            let n = opened.entry(login).or_default();
            *n = n.saturating_add(u32::try_from(r.n).unwrap_or(u32::MAX));
        }
        Ok(DiscoveryReading {
            read_at: reading.at,
            machines: count(found.machines.len()),
            known: count(known.iter().filter(|k| k.is_some()).count()),
            skipped: count(found.skipped),
            accounts: accounts
                .iter()
                .zip(&logins)
                .map(|(a, login)| DiscoveredAccount {
                    account: a.account.clone(),
                    display_name: a.display_name.clone(),
                    groups: a.groups.clone(),
                    seen_at: a.seen_at,
                    password_changed_at: a.password_changed_at,
                    never_expires: a.never_expires,
                    destinations: opened.get(login.as_str()).copied().unwrap_or(0),
                })
                .collect(),
        })
    }

    /// For each machine of `found`, the destination that leads to it: the
    /// one whose host is its DNS name or its short name.
    async fn destinations(&self, found: &Discovered) -> Result<Vec<Option<String>>, CoreError> {
        let hosts: Vec<String> = (found.machines.iter())
            .flat_map(|m| [m.host.clone(), m.name.clone()])
            .collect();
        let rows = sqlx::query!(
            r#"SELECT lower(host) AS "host!", min(name) AS "name!" FROM resource
                WHERE lower(host) = ANY ($1) GROUP BY 1"#,
            &hosts,
        )
        .fetch_all(&self.pool)
        .await?;
        let by_host: BTreeMap<String, String> =
            rows.into_iter().map(|r| (r.host, r.name)).collect();
        Ok(found
            .machines
            .iter()
            .map(|m| {
                by_host
                    .get(&m.host)
                    .or_else(|| by_host.get(&m.name))
                    .cloned()
            })
            .collect())
    }

    /// The machines that `query` asks.
    ///
    /// # Errors
    ///
    /// [`DiscoveryError::Unread`] when the source was not read lately.
    pub async fn machines(&self, query: &MachinesQuery) -> Result<MachineList, DiscoveryError> {
        let reading = self
            .reading(&query.source)
            .ok_or_else(|| DiscoveryError::Unread(query.source.clone()))?;
        let known = self.destinations(&reading.found).await?;
        let words: Vec<String> = (query.part.search.as_deref().unwrap_or_default())
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let matching: Vec<_> = (reading.found.machines.iter())
            .zip(known)
            .filter(|(m, destination)| {
                query.kind.is_none_or(|k| k == m.kind)
                    && query.known.is_none_or(|k| k == destination.is_some())
                    && (words.is_empty() || {
                        let text = format!(
                            "{} {} {} {}",
                            m.name,
                            m.host,
                            m.system.as_deref().unwrap_or_default(),
                            m.place
                        )
                        .to_lowercase();
                        words.iter().all(|w| text.contains(w))
                    })
            })
            .collect();
        Ok(MachineList {
            total: count(matching.len()),
            machines: matching
                .into_iter()
                .skip(query.part.offset as usize)
                .take(query.part.limit as usize)
                .map(|(m, destination)| DiscoveredMachine {
                    name: m.name.clone(),
                    host: m.host.clone(),
                    kind: m.kind,
                    system: m.system.clone(),
                    place: m.place.clone(),
                    seen_at: m.seen_at,
                    destination,
                })
                .collect(),
        })
    }
}
