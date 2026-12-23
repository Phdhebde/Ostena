//! Property (ADR-0031): whatever deadlines the core sends, in any order,
//! the deadline of a session is the earliest of its maximum length and of
//! them; never later.

#![allow(clippy::unwrap_used, reason = "test")]

use std::sync::Arc;
use std::time::Duration;

use ostena_session::{Claim, Deadline, EndReason, Limits, Protocol, SessionManager, Shortened};
use proptest::prelude::*;
use tokio::time::Instant;

fn claim() -> Claim {
    Claim {
        protocol: Protocol::Ssh,
        subject: [1; 16],
        login_session: [1; 16],
        target: Arc::from("a"),
    }
}

proptest! {
    #[test]
    fn the_deadline_is_the_earliest(
        length in 1u64..86_400,
        sent in proptest::collection::vec((0u64..100_000, any::<bool>()), 0..16),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let m = SessionManager::new(Limits::new(4), Vec::new());
            let s = m.open(claim(), [7; 16], Duration::from_secs(length)).unwrap();
            let start = Instant::now();
            let mut expected = Deadline {
                at: start + Duration::from_secs(length),
                reason: EndReason::Expired,
            };
            for (secs, revoked) in sent {
                let asked = Deadline {
                    at: start + Duration::from_secs(secs),
                    reason: if revoked { EndReason::Revoked } else { EndReason::Expired },
                };
                let outcome = m.shorten([7; 16], asked);
                if asked.at < expected.at {
                    prop_assert_eq!(outcome, Shortened::Shortened);
                    expected = asked;
                } else {
                    prop_assert_eq!(outcome, Shortened::Kept);
                }
                prop_assert_eq!(s.deadline(), expected);
            }
            Ok(())
        })?;
    }
}
