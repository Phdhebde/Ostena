//! The recording of a VNC session on the agent (ADR-0029, section 10),
//! shared by the desktops of the portal ([`crate::web_vnc`]) and the
//! native listener ([`crate::native_vnc`]): the recording stream of the
//! session opened before the target is joined, the screen recorded by
//! `ostena_rfb::recording`, the transcript pump of the tunnel (ADR-0016)
//! in a task of its own. A recording that cannot be opened refuses the
//! session; a recording lost while the session runs cuts it (`RFB-E016`).

use std::time::Duration;

use ostena_rfb::recording::{self, EndReason as Recorded, Feed, Options, ScreenRecording};
use ostena_session::EndReason;
use ostena_tunnel::gateway::Gateway;
use ostena_tunnel::{Channel, TunnelError, Uuid};
use tokio::sync::mpsc;

/// Code of a lost recording.
pub(crate) const LOST: &str = "RFB-E016";

/// The end of a session as the recording writes it.
pub(crate) fn recorded_end(end: EndReason) -> Recorded {
    match end {
        EndReason::Closed => Recorded::Closed,
        // The transcript has no reason of its own for a cut (ADR-0045).
        EndReason::Revoked | EndReason::Cut => Recorded::Revoked,
        EndReason::Expired | EndReason::Idle => Recorded::Expired,
        EndReason::Shutdown => Recorded::Shutdown,
        EndReason::Error => Recorded::Error,
    }
}

/// The transcript pump of a recording, in a task of its own.
struct Pump {
    task: tokio::task::JoinHandle<Result<(), TunnelError>>,
    /// Its result, once it returned: `Err` with what was lost.
    result: Option<Result<(), String>>,
}

impl Pump {
    /// Sends what `feed` takes from the recording on `channel`, the
    /// recording stream of the session.
    fn start(feed: Feed, channel: Channel, options: ostena_tunnel::recording::Options) -> Self {
        let (to_pump, pieces) = mpsc::channel(ostena_tunnel::recording::QUEUE);
        tokio::spawn(feed.forward(to_pump));
        let task = tokio::spawn(ostena_tunnel::recording::run(pieces, channel, options));
        Self { task, result: None }
    }

    /// Waits for the end of the pump: every byte acknowledged by the core
    /// once the recording is finished, or the loss.
    async fn wait(&mut self) -> &Result<(), String> {
        if self.result.is_none() {
            let result = match (&mut self.task).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("{} : {e}", e.code())),
                Err(_) => Err("pompe de l'enregistrement arrêtée".to_owned()),
            };
            self.result = Some(result);
        }
        self.result.get_or_insert(Ok(()))
    }
}

/// The recording of one session: the screen and its pump.
pub(crate) struct VncRecording {
    screen: ScreenRecording,
    pump: Pump,
}

impl VncRecording {
    /// Opens the recording stream of `session_id` and starts its
    /// recording; the header waits for the size of the screen. A lost
    /// connection to the core is survived for `grace`
    /// ([`crate::native_grace`]).
    ///
    /// # Errors
    ///
    /// The stream refused by the core or the tunnel.
    pub(crate) async fn open(
        gateway: &Gateway,
        session_id: Uuid,
        grace: Duration,
    ) -> Result<Self, String> {
        let channel = gateway
            .open_recording(session_id)
            .await
            .map_err(|e| format!("[{LOST}] flux d'enregistrement refusé ({}) : {e}", e.code()))?;
        let started_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let (screen, feed) = ScreenRecording::start(Options {
            session: session_id.to_bytes(),
            started_ms,
            budget: recording::BUDGET,
            freeze: recording::FREEZE,
        });
        Ok(Self {
            screen,
            pump: Pump::start(
                feed,
                channel,
                crate::native_grace::pump(gateway, session_id, grace),
            ),
        })
    }

    /// The screen to give the bridge or the relay.
    pub(crate) fn screen(&self) -> ScreenRecording {
        self.screen.clone()
    }

    /// `Err` if the core already refused the recording: nothing must
    /// reach the target.
    pub(crate) async fn refused(&mut self) -> Result<(), String> {
        if self.pump.task.is_finished()
            && let Err(e) = self.pump.wait().await
        {
            return Err(format!("[{LOST}] enregistrement refusé : {e}"));
        }
        Ok(())
    }

    /// Resolves only when the recording is lost while the session runs.
    pub(crate) async fn lost(&mut self) -> String {
        if let Err(e) = self.pump.wait().await {
            return format!("[{LOST}] enregistrement perdu : {e}");
        }
        std::future::pending().await
    }

    /// Writes the end block, then waits until the core acknowledged every
    /// byte (bounded by the pump, ADR-0016).
    pub(crate) async fn end(&mut self, session_id: Uuid, end: EndReason) {
        self.screen.finish(recorded_end(end));
        let counters = self.screen.counters();
        if let Err(e) = self.pump.wait().await {
            tracing::warn!(
                event = "agent.transcript_lost",
                session = %session_id,
                code = LOST,
                "enregistrement incomplet : {e}"
            );
        }
        tracing::info!(
            event = "vnc.recording_ended",
            session = %session_id,
            pictures = counters.pictures,
            idr_pictures = counters.key_pictures,
            pcm_macroblocks = counters.pcm,
            largest_picture = counters.largest_picture,
            bytes = counters.bytes,
            peak_queued = counters.peak_queued,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_end_is_written_in_the_recording() {
        assert_eq!(recorded_end(EndReason::Closed), Recorded::Closed);
        assert_eq!(recorded_end(EndReason::Revoked), Recorded::Revoked);
        assert_eq!(recorded_end(EndReason::Idle), Recorded::Expired);
        assert_eq!(recorded_end(EndReason::Expired), Recorded::Expired);
        assert_eq!(recorded_end(EndReason::Shutdown), Recorded::Shutdown);
        assert_eq!(recorded_end(EndReason::Error), Recorded::Error);
    }
}
