//! Who watches which session in progress (ADR-0045, section 5): the
//! observations opened by the supervisors, in the memory of the core.
//!
//! An observation is a lease: each window asked for renews it, and one left
//! by its page ends after [`LEASE`]. The agent of the session is told the
//! number of observers at each change, then again every few seconds
//! ([`Observations::watched`]), so that the user is told whatever message
//! was lost. A stop of the core ends them all: the agent, told nothing
//! more, says so to the user.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::web::Role;
use ostena_tunnel::Uuid;
use ostena_tunnel::control::CoreMessage;
use tokio::time::Instant;

/// How long an observation lives without a request of its page: longer than
/// [`WAIT`], with room for a slow network.
pub const LEASE: Duration = Duration::from_secs(25);
/// Longest wait of a request for what follows.
pub const WAIT: Duration = Duration::from_secs(10);
/// [`LEASE`] of a supervised session (section 7): its user can type until
/// then after the supervisor is gone without a word.
pub const SUPERVISED_LEASE: Duration = Duration::from_secs(8);
/// [`WAIT`] for a supervised session.
pub const SUPERVISED_WAIT: Duration = Duration::from_secs(3);
/// How often the observations left by their page are looked for.
pub const SWEEP: Duration = Duration::from_secs(1);
/// Most observations at the same time, for the whole core.
const MAX_OBSERVATIONS: usize = 32;
/// Of which one login session holds at most these.
const MAX_PER_LOGIN: usize = 4;

/// An observation: the login session of the supervisor, then the session
/// watched.
pub type Key = (Uuid, Uuid);

/// What the core keeps of an observation.
#[derive(Debug, Clone)]
pub struct Observation {
    /// The agent of the session.
    pub agent: Uuid,
    /// The user watched.
    pub user: Uuid,
    /// The supervisor.
    pub supervisor: Uuid,
    /// Their address when they started.
    pub address: String,
    /// The session waits for a supervisor to go on (section 7).
    pub supervised: bool,
}

impl Observation {
    fn lease(&self) -> Duration {
        if self.supervised {
            SUPERVISED_LEASE
        } else {
            LEASE
        }
    }
}

#[derive(Debug)]
struct Entry {
    observation: Observation,
    since: Instant,
    seen: Instant,
}

/// An observation that is over.
#[derive(Debug)]
pub struct Over {
    /// Who watched what.
    pub key: Key,
    /// Its session, its supervisor.
    pub observation: Observation,
    /// From its start to its last request.
    pub lasted: Duration,
    /// Observers left on the session.
    pub left: u16,
}

impl Over {
    /// Its record, `access.session_observation_ended`.
    pub fn event(&self) -> Event {
        let (login, session) = self.key;
        let o = &self.observation;
        Event::new(
            EventKind::AccessSessionObservationEnded,
            Outcome::Success,
            ActorKind::User,
            o.supervisor.to_string(),
        )
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .uuid(field::AGENT_ID, o.agent.to_bytes())
        .uuid(field::USER_ID, o.user.to_bytes())
        .uuid(field::LOGIN_SESSION, login.to_bytes())
        .text(field::ROLE, Role::Supervisor.as_str())
        .text(field::CHANNEL, "web")
        .text(field::CLIENT_ADDR, o.address.as_str())
        .u64(field::DURATION_SECS, self.lasted.as_secs())
    }
}

/// The observations in progress.
#[derive(Debug, Default)]
pub struct Observations(Mutex<HashMap<Key, Entry>>);

impl Observations {
    fn entries(&self) -> MutexGuard<'_, HashMap<Key, Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts one; the number of observers of the session, or `None` if
    /// there are too many observations.
    pub fn start(&self, key: Key, observation: Observation) -> Option<u16> {
        let mut entries = self.entries();
        let of_login = entries.keys().filter(|k| k.0 == key.0).count();
        if !entries.contains_key(&key)
            && (entries.len() >= MAX_OBSERVATIONS || of_login >= MAX_PER_LOGIN)
        {
            return None;
        }
        let now = Instant::now();
        entries.insert(
            key,
            Entry {
                observation,
                since: now,
                seen: now,
            },
        );
        Some(count(&entries, key.1))
    }

    /// Renews one; how long its page may wait for what follows, `None` if
    /// it is not in progress.
    pub fn renew(&self, key: Key) -> Option<Duration> {
        let now = Instant::now();
        match self.entries().get_mut(&key) {
            Some(entry) if now.duration_since(entry.seen) < entry.observation.lease() => {
                entry.seen = now;
                Some(if entry.observation.supervised {
                    SUPERVISED_WAIT
                } else {
                    WAIT
                })
            }
            // Ended with its record by `expired`.
            _ => None,
        }
    }

    /// Ends one.
    pub fn stop(&self, key: Key) -> Option<Over> {
        let mut entries = self.entries();
        let entry = entries.remove(&key)?;
        Some(over(&entries, key, entry))
    }

    /// Ends those left by their page.
    pub fn expired(&self) -> Vec<Over> {
        let now = Instant::now();
        let mut entries = self.entries();
        let old: Vec<(Key, Entry)> = entries
            .extract_if(|_, e| now.duration_since(e.seen) >= e.observation.lease())
            .collect();
        old.into_iter()
            .map(|(key, entry)| over(&entries, key, entry))
            .collect()
    }

    /// How many supervisors watch `session`.
    pub fn observers(&self, session: Uuid) -> u16 {
        count(&self.entries(), session)
    }

    /// The sessions watched: their agent, then the session.
    pub fn watched(&self) -> Vec<(Uuid, Uuid)> {
        let entries = self.entries();
        let sessions: HashMap<Uuid, Uuid> = entries
            .iter()
            .map(|(key, e)| (key.1, e.observation.agent))
            .collect();
        sessions
            .into_iter()
            .map(|(session, agent)| (agent, session))
            .collect()
    }
}

fn count(entries: &HashMap<Key, Entry>, session: Uuid) -> u16 {
    let n = entries.keys().filter(|k| k.1 == session).count();
    u16::try_from(n).unwrap_or(u16::MAX)
}

fn over(entries: &HashMap<Key, Entry>, key: Key, entry: Entry) -> Over {
    Over {
        key,
        lasted: entry.seen.duration_since(entry.since),
        observation: entry.observation,
        left: count(entries, key.1),
    }
}

/// Tells the agent of `session` how many supervisors watch it.
pub fn message(session: Uuid, observers: u16) -> CoreMessage {
    CoreMessage::SessionObserved {
        session_id: session.to_string(),
        observers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn by(n: u8) -> Observation {
        Observation {
            agent: id(100),
            user: id(101),
            supervisor: id(n),
            address: "192.0.2.1:1".into(),
            supervised: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_observation_left_by_its_page_ends() {
        let all = Observations::default();
        assert_eq!(all.start((id(1), id(9)), by(1)), Some(1));
        assert_eq!(all.start((id(2), id(9)), by(2)), Some(2));
        assert_eq!(all.watched(), [(id(100), id(9))]);
        assert_eq!(all.observers(id(9)), 2);
        for _ in 0..3 {
            tokio::time::advance(WAIT).await;
            assert_eq!(all.renew((id(1), id(9))), Some(WAIT));
        }
        // The second one asked for nothing more.
        assert_eq!(all.renew((id(2), id(9))), None);
        let over = all.expired();
        assert_eq!(over.len(), 1);
        assert_eq!((over[0].key, over[0].left), ((id(2), id(9)), 1));
        assert_eq!(over[0].lasted, Duration::ZERO);
        let over = all.stop((id(1), id(9))).unwrap();
        assert_eq!((over.lasted, over.left), (3 * WAIT, 0));
        assert!(all.stop((id(1), id(9))).is_none());
        assert_eq!(all.renew((id(1), id(9))), None);
        assert_eq!(all.watched(), []);
    }

    #[tokio::test(start_paused = true)]
    async fn a_supervised_session_loses_its_supervisor_sooner() {
        let all = Observations::default();
        let supervised = Observation {
            supervised: true,
            ..by(1)
        };
        all.start((id(1), id(9)), supervised);
        all.start((id(1), id(8)), by(1));
        tokio::time::advance(SUPERVISED_WAIT).await;
        assert_eq!(all.renew((id(1), id(9))), Some(SUPERVISED_WAIT));
        tokio::time::advance(SUPERVISED_LEASE).await;
        assert_eq!(all.renew((id(1), id(9))), None);
        let over = all.expired();
        assert_eq!((over.len(), over[0].key), (1, (id(1), id(9))));
        assert_eq!(all.renew((id(1), id(8))), Some(WAIT));
    }

    #[tokio::test(start_paused = true)]
    async fn the_observations_are_bounded() {
        let all = Observations::default();
        for n in 0..4 {
            assert!(all.start((id(1), id(n)), by(1)).is_some());
        }
        assert_eq!(all.start((id(1), id(4)), by(1)), None);
        // The same again takes no other place.
        assert_eq!(all.start((id(1), id(3)), by(1)), Some(1));
        for n in 4..32 {
            assert!(all.start((id(n), id(1)), by(n)).is_some());
        }
        assert_eq!(all.start((id(40), id(1)), by(40)), None);
    }
}
