//! The grace of the native desktop sessions, RDP and VNC (ADR-0041,
//! section 8): their recording resumed on the new connection, on this core
//! or on the other one, as the transcript of an SSH session.
//!
//! While the core is away the recording waits on the agent, in memory only:
//! [`recording::BUFFER`] for each session, then what the reserve of the
//! agent gives it. Without room the session freezes
//! (`ostena_session::Backlog`): nothing is shown that is not kept. At the
//! end of the grace it is cut.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use ostena_tunnel::Uuid;
use ostena_tunnel::gateway::Gateway;
use ostena_tunnel::recording::{self, BUFFER, DESKTOP_BUFFER, DESKTOP_RESERVE};

/// The memory every desktop session of this agent shares.
static RESERVE: LazyLock<Arc<recording::Reserve>> =
    LazyLock::new(|| Arc::new(recording::Reserve::new(DESKTOP_RESERVE)));

/// The pump of the recording of `session`, which survives a lost connection
/// for `grace`; zero: not at all (the desktops of the portal, whose stream
/// goes through the same connection).
pub(crate) fn pump(gateway: &Gateway, session: Uuid, grace: Duration) -> recording::Options {
    if grace.is_zero() {
        return recording::Options::default();
    }
    recording::Options {
        growth: Some(recording::Growth {
            reserve: Arc::clone(&RESERVE),
            most: DESKTOP_BUFFER - BUFFER,
        }),
        resume: Some(recording::Resume {
            link: Arc::clone(gateway.link()),
            session,
            grace,
        }),
        ..recording::Options::default()
    }
}
