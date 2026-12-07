//! The direct grants waiting for their native connection (ADR-0028
//! section 2).
//!
//! Checking an NTLM answer needs the password beforehand: when the core
//! issues a direct grant, it pushes it to the agents of the audience
//! group, which keep it **in memory only** until it expires, indexed by
//! `(account, target)`. One pending grant per pair: a new one replaces the
//! previous (one session per account at once, ADR-0026). Nothing is ever
//! written to disk; the grants are wiped when dropped.
//!
//! The table is bounded ([`MAX_PENDING`]): a full table refuses the new
//! grant after purging the expired ones, rather than growing.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ostena_common::secret::SecretString;

use super::login::LoginKey;

/// Pending grants kept at once by an agent. Each CredSSP exchange gets a
/// copy of the pending grants (SPNEGO needs its candidates before the
/// client names itself): at most `MAX_PENDING × MAX_GRANT_LEN`, 1 MiB,
/// freed after the exchange.
pub const MAX_PENDING: usize = 1024;
/// Longest life of a pending grant: the bound of the verifier (ADR-0004).
pub const MAX_TTL: Duration = Duration::from_secs(300);
/// Longest grant kept (a v2 grant is 246 characters; the direct door
/// carries it as a typed password, 256 characters at most).
pub const MAX_GRANT_LEN: usize = 1024;

struct Entry {
    grant: SecretString,
    expires_at: Instant,
}

/// Why a pushed grant is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushRefused {
    /// Empty, too long, or a life of zero or beyond [`MAX_TTL`].
    Invalid,
    /// [`MAX_PENDING`] grants pending.
    Full,
}

/// Outcome of a push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushed {
    /// Kept; no grant was pending for the pair.
    New,
    /// Kept, the previous grant of the pair withdrawn.
    Replaced,
}

/// The table of the pending direct grants, shared by the listener and the
/// link to the core.
#[derive(Default)]
pub struct PendingGrants {
    entries: Mutex<HashMap<LoginKey, Entry>>,
}

impl std::fmt::Debug for PendingGrants {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingGrants")
            .field("len", &self.len())
            .finish()
    }
}

/// A copy of a pending grant, for CredSSP (wiped when dropped).
pub struct PendingGrant(SecretString);

impl PendingGrant {
    /// The grant.
    pub fn secret(&self) -> &SecretString {
        &self.0
    }
}

fn copy(secret: &SecretString) -> SecretString {
    // SECRET-EXPOSURE: copied into another Secret, never logged.
    #[expect(clippy::disallowed_methods)]
    let text = secret.expose_secret().to_owned();
    SecretString::from(text)
}

impl PendingGrants {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<LoginKey, Entry>> {
        // A panic while holding the lock leaves a consistent map.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Grants pending, expired ones included until the next purge.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// No grant pending.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Keeps `grant` for `key` during `ttl` from `now`, withdrawing the
    /// grant pending for the pair.
    ///
    /// # Errors
    ///
    /// [`PushRefused`].
    pub fn push(
        &self,
        key: LoginKey,
        grant: SecretString,
        ttl: Duration,
        now: Instant,
    ) -> Result<Pushed, PushRefused> {
        // SECRET-EXPOSURE: only the length is read.
        #[expect(clippy::disallowed_methods)]
        let len = grant.expose_secret().len();
        if len == 0 || len > MAX_GRANT_LEN || ttl.is_zero() || ttl > MAX_TTL {
            return Err(PushRefused::Invalid);
        }
        let mut entries = self.lock();
        if !entries.contains_key(&key) && entries.len() >= MAX_PENDING {
            entries.retain(|_, e| e.expires_at > now);
            if entries.len() >= MAX_PENDING {
                return Err(PushRefused::Full);
            }
        }
        let entry = Entry {
            grant,
            expires_at: now + ttl,
        };
        Ok(match entries.insert(key, entry) {
            Some(_) => Pushed::Replaced,
            None => Pushed::New,
        })
    }

    /// A copy of the grant pending for `key`, if it has not expired at
    /// `now` (NTLM checks the answer of the client against it).
    pub fn peek(&self, key: &LoginKey, now: Instant) -> Option<PendingGrant> {
        let entries = self.lock();
        entries
            .get(key)
            .filter(|e| e.expires_at > now)
            .map(|e| PendingGrant(copy(&e.grant)))
    }

    /// Copies of the grants pending at `now`, with their pair: the
    /// candidates of SPNEGO (wiped when dropped).
    pub fn snapshot(&self, now: Instant) -> Vec<(LoginKey, PendingGrant)> {
        self.lock()
            .iter()
            .filter(|(_, e)| e.expires_at > now)
            .map(|(k, e)| (k.clone(), PendingGrant(copy(&e.grant))))
            .collect()
    }

    /// Withdraws the grant pending for `key` if it equals `presented`
    /// (constant-time comparison) and has not expired: the grant is then
    /// used, whatever the verification that follows says.
    pub fn take_matching(&self, key: &LoginKey, presented: &SecretString, now: Instant) -> bool {
        let mut entries = self.lock();
        let Some(entry) = entries.get(key) else {
            return false;
        };
        if entry.expires_at <= now {
            entries.remove(key);
            return false;
        }
        // SECRET-EXPOSURE: compared in constant time, never kept.
        #[expect(clippy::disallowed_methods)]
        let equal = ostena_crypto::constant_time_eq(
            entry.grant.expose_secret().as_bytes(),
            presented.expose_secret().as_bytes(),
        );
        if equal {
            entries.remove(key);
        }
        equal
    }

    /// Withdraws the grant pending for `key` (revoked by the core).
    pub fn withdraw(&self, key: &LoginKey) -> bool {
        self.lock().remove(key).is_some()
    }

    /// Drops the grants expired at `now`; how many.
    pub fn purge(&self, now: Instant) -> usize {
        let mut entries = self.lock();
        let before = entries.len();
        entries.retain(|_, e| e.expires_at > now);
        before - entries.len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use proptest::prelude::*;

    use super::*;

    fn key(account: &str, target: &str) -> LoginKey {
        LoginKey {
            account: account.into(),
            target: target.into(),
        }
    }

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn one_grant_per_pair_used_once() {
        let t = PendingGrants::new();
        let now = Instant::now();
        let k = key("corp\\admin", "srv01");
        assert_eq!(t.push(k.clone(), secret("g1"), TTL, now), Ok(Pushed::New));
        assert_eq!(
            t.push(k.clone(), secret("g2"), TTL, now),
            Ok(Pushed::Replaced)
        );
        assert_eq!(t.len(), 1);
        assert!(t.peek(&k, now).is_some());
        assert_eq!(t.snapshot(now).len(), 1);
        assert!(t.snapshot(now + TTL).is_empty());
        assert!(!t.take_matching(&k, &secret("g1"), now));
        assert!(t.take_matching(&k, &secret("g2"), now));
        assert!(!t.take_matching(&k, &secret("g2"), now));
        assert!(t.peek(&k, now).is_none());
    }

    #[test]
    fn expiry() {
        let t = PendingGrants::new();
        let now = Instant::now();
        let k = key("a", "b");
        t.push(k.clone(), secret("g"), TTL, now).unwrap();
        assert!(t.peek(&k, now + TTL).is_none());
        assert!(!t.take_matching(&k, &secret("g"), now + TTL));
        assert!(t.is_empty());
        t.push(k.clone(), secret("g"), TTL, now).unwrap();
        assert_eq!(t.purge(now + Duration::from_secs(59)), 0);
        assert_eq!(t.purge(now + TTL), 1);
    }

    #[test]
    fn invalid_pushes() {
        let t = PendingGrants::new();
        let now = Instant::now();
        for (grant, ttl) in [
            (String::new(), TTL),
            ("x".repeat(MAX_GRANT_LEN + 1), TTL),
            ("g".into(), Duration::ZERO),
            ("g".into(), MAX_TTL + Duration::from_secs(1)),
        ] {
            assert_eq!(
                t.push(key("a", "b"), SecretString::from(grant), ttl, now),
                Err(PushRefused::Invalid)
            );
        }
        assert!(!t.withdraw(&key("a", "b")));
    }

    #[test]
    fn bounded() {
        let t = PendingGrants::new();
        let now = Instant::now();
        for i in 0..MAX_PENDING {
            t.push(key(&i.to_string(), "t"), secret("g"), TTL, now)
                .unwrap();
        }
        assert_eq!(
            t.push(key("new", "t"), secret("g"), TTL, now),
            Err(PushRefused::Full)
        );
        // Replacing a pending pair is always possible.
        assert_eq!(
            t.push(key("0", "t"), secret("g"), TTL, now),
            Ok(Pushed::Replaced)
        );
        // Once expired, room is made.
        assert_eq!(
            t.push(key("new", "t"), secret("g"), TTL, now + TTL),
            Ok(Pushed::New)
        );
        assert_eq!(t.len(), 1);
    }

    proptest! {
        /// Whatever the sequence, at most one grant per pair, the last one
        /// pushed, and none after expiry.
        #[test]
        fn at_most_one_per_pair(ops in proptest::collection::vec((0u8..4, 0u8..3, 0u64..120), 1..60)) {
            let t = PendingGrants::new();
            let start = Instant::now();
            let mut last: HashMap<u8, (String, u64)> = HashMap::new();
            for (n, (pair, op, at)) in ops.into_iter().enumerate() {
                let now = start + Duration::from_secs(at);
                let k = key(&pair.to_string(), "t");
                match op {
                    0 | 1 => {
                        let g = format!("g{n}");
                        t.push(k, secret(&g), TTL, now).unwrap();
                        last.insert(pair, (g, at + 60));
                    }
                    _ => {
                        let expected = last.get(&pair).filter(|(_, exp)| *exp > at).map(|(g, _)| g.clone());
                        match expected {
                            Some(g) => {
                                prop_assert!(t.take_matching(&k, &secret(&g), now));
                                last.remove(&pair);
                            }
                            None => prop_assert!(t.peek(&k, now).is_none()),
                        }
                    }
                }
                prop_assert!(t.len() <= 4);
            }
        }
    }
}
