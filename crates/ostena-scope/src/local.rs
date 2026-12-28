//! Addresses of the gateway host itself, part of the floor.
//!
//! The standard library cannot list interfaces; `if-addrs` does. The snapshot
//! is swapped atomically and refreshed periodically (DHCP, new interfaces).

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::net::{Family, key, normalize};

/// Default refresh period.
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(60);

/// Sorted, normalised addresses of the gateway host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalAddresses {
    v4: Vec<u128>,
    v6: Vec<u128>,
    /// IPv4 broadcast addresses that are not also the address of an
    /// interface.
    broadcast: Vec<u128>,
}

impl LocalAddresses {
    /// A snapshot from explicit addresses (tests, or the caller's own list).
    pub fn from_addrs(addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut out = Self::default();
        for ip in addrs {
            let (ip, _) = normalize(ip);
            match key(ip) {
                (Family::V4, k) => out.v4.push(k),
                (Family::V6, k) => out.v6.push(k),
            }
        }
        out.v4.sort_unstable();
        out.v4.dedup();
        out.v6.sort_unstable();
        out.v6.dedup();
        out
    }

    /// Adds the broadcast addresses of the interfaces.
    #[must_use]
    pub fn with_broadcast(mut self, addrs: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        for ip in addrs {
            let (_, k) = key(IpAddr::V4(ip));
            // The broadcast of a /32 is the address itself.
            if self.v4.binary_search(&k).is_err() {
                self.broadcast.push(k);
            }
        }
        self.broadcast.sort_unstable();
        self.broadcast.dedup();
        self
    }

    /// Every interface address of the host, with IPv4 broadcast addresses.
    ///
    /// # Errors
    ///
    /// The operating system refuses to list the interfaces.
    pub fn system() -> io::Result<Self> {
        let interfaces = if_addrs::get_if_addrs()?;
        // IPv6 has no broadcast.
        let broadcast = interfaces.iter().filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(v4) => v4.broadcast,
            if_addrs::IfAddr::V6(_) => None,
        });
        Ok(
            Self::from_addrs(interfaces.iter().map(if_addrs::Interface::ip))
                .with_broadcast(broadcast),
        )
    }

    /// Whether a normalised address is one of the host, or a broadcast
    /// address of its networks. Never allocates.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.is_own(ip)
            || matches!(key(ip), (Family::V4, k) if self.broadcast.binary_search(&k).is_ok())
    }

    /// Whether a normalised address is the one of an interface of the host.
    /// Never allocates.
    pub fn is_own(&self, ip: IpAddr) -> bool {
        match key(ip) {
            (Family::V4, k) => self.v4.binary_search(&k).is_ok(),
            (Family::V6, k) => self.v6.binary_search(&k).is_ok(),
        }
    }

    /// Number of addresses.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len() + self.broadcast.len()
    }

    /// Whether the snapshot is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A snapshot shared between the decision path and the refresher.
#[derive(Debug, Clone, Default)]
pub struct SharedLocalAddresses(Arc<RwLock<Arc<LocalAddresses>>>);

impl SharedLocalAddresses {
    /// Shares an initial snapshot.
    pub fn new(initial: LocalAddresses) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(initial))))
    }

    /// The current snapshot (a reference count increment, no copy).
    pub fn snapshot(&self) -> Arc<LocalAddresses> {
        match self.0.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Replaces the snapshot.
    pub fn replace(&self, next: LocalAddresses) {
        let next = Arc::new(next);
        match self.0.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }
}

/// Background refresh of a [`SharedLocalAddresses`]; stops when dropped.
#[derive(Debug)]
pub struct Refresher {
    stop: Option<mpsc::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl Refresher {
    /// Reads the system addresses now (failing if impossible: the floor would
    /// be incomplete), then every `period` on a dedicated thread. A later
    /// failure keeps the previous snapshot and logs `scope.local_addresses_failed`.
    ///
    /// # Errors
    ///
    /// The first listing fails, or the thread cannot be started.
    pub fn start(shared: SharedLocalAddresses, period: Duration) -> io::Result<Self> {
        shared.replace(LocalAddresses::system()?);
        let (stop, stopped) = mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("ostena-scope-local".into())
            .spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(period) {
                    match LocalAddresses::system() {
                        Ok(next) => shared.replace(next),
                        Err(e) => tracing::warn!(
                            event = "scope.local_addresses_failed",
                            "liste des adresses locales indisponible, ancienne liste conservée : {e}"
                        ),
                    }
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            handle: Some(handle),
        })
    }
}

impl Drop for Refresher {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_normalised_addresses() {
        let local = LocalAddresses::from_addrs([
            "10.0.0.5".parse().unwrap(),
            "::ffff:10.0.0.6".parse().unwrap(),
            "2001:db8::5".parse().unwrap(),
        ]);
        assert!(local.contains("10.0.0.5".parse().unwrap()));
        assert!(local.contains("10.0.0.6".parse().unwrap()));
        assert!(local.contains("2001:db8::5".parse().unwrap()));
        assert!(!local.contains("10.0.0.7".parse().unwrap()));
        assert_eq!(local.len(), 3);
    }

    #[test]
    fn a_broadcast_address_is_not_the_host() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let local = LocalAddresses::from_addrs([ip("10.0.0.5"), ip("192.0.2.1")])
            .with_broadcast(["10.0.0.255".parse().unwrap(), "192.0.2.1".parse().unwrap()]);
        assert!(local.contains(ip("10.0.0.255")) && !local.is_own(ip("10.0.0.255")));
        assert!(local.is_own(ip("10.0.0.5")));
        // A /32 is its own broadcast address.
        assert!(local.is_own(ip("192.0.2.1")));
        assert_eq!(local.len(), 3);
    }

    #[test]
    fn system_lists_something() {
        let local = LocalAddresses::system().unwrap();
        // Every host has at least a loopback interface.
        assert!(!local.is_empty());
    }

    #[test]
    fn refresher_replaces_and_stops() {
        let shared = SharedLocalAddresses::new(LocalAddresses::default());
        assert!(shared.snapshot().is_empty());
        let refresher = Refresher::start(shared.clone(), Duration::from_millis(10)).unwrap();
        assert!(!shared.snapshot().is_empty());
        drop(refresher); // joins the thread
    }
}
