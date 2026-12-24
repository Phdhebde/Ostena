//! What a session recorded and the pump of its recording has not taken yet
//! (ADR-0016): the back-pressure of the desktop sessions.
//!
//! The recording of a desktop is out of the critical path: what is recorded
//! waits in memory. Past [`Backlog::new`]'s threshold the session **freezes**
//! ([`Backlog::full`]): it takes nothing more from its target, so nothing
//! more is shown, and passes no input on, until the pump took enough of it
//! ([`Backlog::room`]). The pump takes nothing while its own buffer is full:
//! the core is slow, or gone for the time of the grace.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

/// The bytes recorded and not taken by the pump, and the threshold above
/// which the session freezes.
#[derive(Debug)]
pub struct Backlog {
    bytes: AtomicUsize,
    threshold: usize,
    freed: Notify,
}

impl Backlog {
    /// An empty backlog, full above `threshold` bytes.
    #[must_use]
    pub fn new(threshold: usize) -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            threshold,
            freed: Notify::new(),
        }
    }

    /// Counts `len` bytes more; returns the bytes waiting, these included.
    pub fn add(&self, len: usize) -> usize {
        self.bytes.fetch_add(len, Ordering::AcqRel) + len
    }

    /// `len` bytes were taken, or given up.
    pub fn sub(&self, len: usize) {
        let before = self.bytes.fetch_sub(len, Ordering::AcqRel);
        if before > self.threshold && before - len <= self.threshold {
            self.freed.notify_waiters();
        }
    }

    /// Bytes waiting.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }

    /// Whether the session is frozen.
    #[must_use]
    pub fn full(&self) -> bool {
        self.bytes() > self.threshold
    }

    /// Waits until the session is no longer frozen. Cancel safe.
    pub async fn room(&self) {
        loop {
            let freed = self.freed.notified();
            tokio::pin!(freed);
            // Registered before the check: a release in between is seen.
            freed.as_mut().enable();
            if !self.full() {
                return;
            }
            freed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn full_above_the_threshold_until_enough_was_taken() {
        let backlog = Arc::new(Backlog::new(100));
        assert_eq!(backlog.add(100), 100);
        assert!(!backlog.full());
        backlog.room().await;
        assert_eq!(backlog.add(50), 150);
        assert!(backlog.full());
        let waiting = tokio::spawn({
            let backlog = Arc::clone(&backlog);
            async move { backlog.room().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        backlog.sub(20);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        backlog.sub(30);
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(backlog.bytes(), 100);
    }
}
