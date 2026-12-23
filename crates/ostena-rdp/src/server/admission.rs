//! Bounds on the native connections not yet authenticated (ADR-0028
//! section 6, `RDP-E034`): a global bound and a bound per source address,
//! as for the native SSH server (ADR-0010). A slot is held from the TCP
//! accept to the end of CredSSP and the verification of the grant, within
//! the login delay; dropping the [`Slot`] gives it back.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// The bounds of `[agent.rdp_native]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionBounds {
    /// Connections not yet authenticated.
    pub max_unauthenticated: usize,
    /// Of which from one source address.
    pub max_unauthenticated_per_source: usize,
}

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    sources: HashMap<IpAddr, usize>,
}

/// The counters of a listener.
#[derive(Debug, Clone)]
pub struct Admission {
    bounds: AdmissionBounds,
    counts: Arc<Mutex<Counts>>,
}

/// Which bound refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limited {
    /// The global bound.
    Total,
    /// The bound of the source address.
    Source,
}

/// A slot of a connection not yet authenticated.
#[derive(Debug)]
pub struct Slot {
    counts: Arc<Mutex<Counts>>,
    source: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(n) = counts.sources.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.sources.remove(&self.source);
            }
        }
    }
}

impl Admission {
    /// Counters for `bounds`.
    pub fn new(bounds: AdmissionBounds) -> Self {
        Self {
            bounds,
            counts: Arc::default(),
        }
    }

    /// Takes a slot for a connection from `source`.
    ///
    /// # Errors
    ///
    /// The bound reached ([`Limited`]).
    pub fn admit(&self, source: IpAddr) -> Result<Slot, Limited> {
        let source = source.to_canonical();
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.total >= self.bounds.max_unauthenticated {
            return Err(Limited::Total);
        }
        let n = counts.sources.get(&source).copied().unwrap_or(0);
        if n >= self.bounds.max_unauthenticated_per_source {
            return Err(Limited::Source);
        }
        counts.total += 1;
        counts.sources.insert(source, n + 1);
        Ok(Slot {
            counts: self.counts.clone(),
            source,
        })
    }

    /// Slots held.
    pub fn held(&self) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use proptest::prelude::*;

    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn bounds_and_release() {
        let a = Admission::new(AdmissionBounds {
            max_unauthenticated: 3,
            max_unauthenticated_per_source: 2,
        });
        let s1 = a.admit(ip(1)).unwrap();
        let _s2 = a.admit(ip(1)).unwrap();
        assert_eq!(a.admit(ip(1)).unwrap_err(), Limited::Source);
        // The same address in IPv4-mapped IPv6 form counts once.
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(a.admit(mapped).unwrap_err(), Limited::Source);
        let _s3 = a.admit(ip(2)).unwrap();
        assert_eq!(a.admit(ip(3)).unwrap_err(), Limited::Total);
        drop(s1);
        assert_eq!(a.held(), 2);
        let _s4 = a.admit(ip(1)).unwrap();
    }

    proptest! {
        #[test]
        fn never_beyond_the_bounds(ops in proptest::collection::vec((0u8..4, any::<bool>()), 1..80)) {
            let a = Admission::new(AdmissionBounds { max_unauthenticated: 5, max_unauthenticated_per_source: 2 });
            let mut held: Vec<(u8, Slot)> = Vec::new();
            for (source, take) in ops {
                if take {
                    if let Ok(slot) = a.admit(ip(source)) {
                        held.push((source, slot));
                    }
                } else if let Some(i) = held.iter().position(|(s, _)| *s == source) {
                    held.remove(i);
                }
                prop_assert!(held.len() <= 5);
                prop_assert_eq!(a.held(), held.len());
                for s in 0..4 {
                    prop_assert!(held.iter().filter(|(x, _)| *x == s).count() <= 2);
                }
            }
            drop(held);
            prop_assert_eq!(a.held(), 0);
        }
    }
}
