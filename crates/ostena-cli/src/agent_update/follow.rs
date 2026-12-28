//! The agent's part of an update (ADR-0063, section 3): it tells the core
//! where it stands, verifies what the core offers, downloads the packages of
//! its system, and hands them over to the installer. It has no right on its
//! own program.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ostena_crypto::agent_release::{Head, Package, Platform};
use ostena_crypto::sha256::Hasher;
use ostena_tunnel::control::{
    AgentMessage, CoreMessage, UPDATE_CHUNK, UpdateOutcome, UpdateStatus, UpdateStep, chunk_data,
    update_detail,
};
use ostena_tunnel::gateway::Gateway;
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::engine::check;
use super::{
    Code, Failure, Outcome, REQUEST, create_file, installed_build, io_error, ready, renew_dir,
    replace, staged_dir, trusted,
};

/// Pieces asked for in advance: enough for a link of 100 ms, never more than
/// 128 KiB on its way.
const AHEAD: u64 = 4;
/// Without a piece for that long, they are asked for again.
const PIECE_WAIT: Duration = Duration::from_secs(15);
/// Times in a row before giving up: a core that restarts is waited for.
const PIECE_RETRIES: u32 = 40;
/// The result of the installer is looked for this often...
const RESULT_PERIOD: Duration = Duration::from_secs(5);
/// ...for that long after a start or an update: never at rest.
const RESULT_WAIT: Duration = Duration::from_mins(20);

/// Follows the updates until the link is gone; `None` without link.
pub(crate) fn follow(config: PathBuf, gateway: Arc<OnceLock<Gateway>>) -> Option<JoinHandle<()>> {
    let mut messages = gateway.get()?.subscribe_updates();
    let mut connected = gateway.get()?.link().subscribe_connected();
    Some(tokio::spawn(async move {
        let Some(gateway) = gateway.get() else { return };
        let follower = Follower { config, gateway };
        // What the installer has taken is no longer of any use.
        let _ = std::fs::remove_dir_all(staged_dir(&follower.config));
        let mut told = Outcome::last(&follower.config);
        let mut watch_until = Instant::now() + RESULT_WAIT;
        connected.mark_changed();
        loop {
            tokio::select! {
                changed = connected.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if connected.borrow_and_update().is_some() {
                        told = Outcome::last(&follower.config);
                        follower.tell().await;
                    }
                }
                message = messages.recv() => match message {
                    Ok(CoreMessage::UpdateOffer { serial, manifest, signature, description }) => {
                        let head = Head {
                            manifest: manifest.into_bytes(),
                            signature,
                            description: description.into_bytes(),
                        };
                        follower.take(serial, &head, &mut messages).await;
                        watch_until = Instant::now() + RESULT_WAIT;
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return,
                },
                () = tokio::time::sleep(RESULT_PERIOD), if Instant::now() < watch_until => {
                    let last = Outcome::last(&follower.config);
                    if last != told {
                        let _ = std::fs::remove_dir_all(staged_dir(&follower.config));
                        told = last;
                        follower.tell().await;
                    }
                }
            }
        }
    }))
}

/// Where this agent stands.
fn status(config: &Path) -> UpdateStatus {
    let build = installed_build();
    let refusal = ready(config).err();
    UpdateStatus {
        serial: build.as_ref().map(|b| b.serial).filter(|s| *s > 0),
        version: build.map(|b| b.version),
        platform: Platform::own().map(|p| p.as_str().to_owned()),
        code: refusal.as_ref().map(|e| e.code.as_str().to_owned()),
        detail: refusal.map_or_else(String::new, |e| update_detail(&e.detail)),
        last: Outcome::last(config).map(|last| UpdateOutcome {
            serial: last.offered.map(|b| b.serial),
            code: last.code,
            detail: update_detail(&last.detail),
            finished_at: last.finished_at,
        }),
    }
}

struct Follower<'a> {
    config: PathBuf,
    gateway: &'a Gateway,
}

impl Follower<'_> {
    async fn send(&self, message: AgentMessage) {
        if let Err(e) = self.gateway.link().send(&message).await {
            // An older core, or a link that has just been lost: the state is
            // told again at the next connection.
            tracing::debug!(event = "agent.update_untold", code = e.code(), "{e}");
        }
    }

    async fn tell(&self) {
        let status = status(&self.config);
        self.send(AgentMessage::UpdateStatus { status }).await;
    }

    async fn progress(&self, serial: u64, step: UpdateStep, failure: Option<&Failure>) {
        self.send(AgentMessage::UpdateProgress {
            serial,
            step,
            code: failure.map(|e| e.code.as_str().to_owned()),
            detail: failure.map_or_else(String::new, |e| update_detail(&e.detail)),
        })
        .await;
    }

    /// One offer, up to the installer.
    async fn take(&self, serial: u64, head: &Head, messages: &mut Receiver<CoreMessage>) {
        tracing::info!(event = "agent.update_offered", serial);
        let done = self.fetch_all(serial, head, messages).await;
        let done = done.and_then(|()| {
            replace(&staged_dir(&self.config).join(REQUEST), &head.encode())?;
            ostena_platform::service::start_updater()
                .map_err(|e| Failure::new(Code::Io, e.to_string()))
        });
        match done {
            Ok(()) => {
                tracing::info!(event = "agent.update_handed_over", serial);
                self.progress(serial, UpdateStep::Installing, None).await;
            }
            Err(e) => {
                tracing::warn!(
                    event = "agent.update_refused",
                    serial,
                    code = e.code.as_str(),
                    "{e}"
                );
                let _ = std::fs::remove_dir_all(staged_dir(&self.config));
                self.progress(serial, UpdateStep::Refused, Some(&e)).await;
            }
        }
    }

    async fn fetch_all(
        &self,
        serial: u64,
        head: &Head,
        messages: &mut Receiver<CoreMessage>,
    ) -> Result<(), Failure> {
        let installed = ready(&self.config)?;
        let platform = Platform::own()
            .ok_or_else(|| Failure::new(Code::Unsupported, "système non pris en charge"))?;
        // The installer checks all of it again: this only avoids a download
        // for nothing.
        let release = check(head, &trusted(&self.config)?, platform, &installed)?;
        if release.description().serial() != serial {
            return Err(Failure::new(
                Code::Description,
                "la série annoncée n'est pas celle signée",
            ));
        }
        self.progress(serial, UpdateStep::Downloading, None).await;
        let dir = staged_dir(&self.config);
        renew_dir(&dir)?;
        for (package, digest, _) in release.located() {
            if package.platform == platform {
                self.fetch(serial, package, digest, &dir, messages).await?;
            }
        }
        Ok(())
    }

    /// Downloads one package, hashed as it is written.
    async fn fetch(
        &self,
        serial: u64,
        package: &Package,
        digest: &[u8; 32],
        dir: &Path,
        messages: &mut Receiver<CoreMessage>,
    ) -> Result<(), Failure> {
        let path = dir.join(&package.name);
        let mut file = create_file(&path).map_err(io_error(&path))?;
        let mut hasher = Hasher::new();
        let piece = UPDATE_CHUNK as u64;
        let mut asked = 0;
        let mut silences = 0;
        while hasher.len() < package.size {
            while asked < package.size && asked < hasher.len() + AHEAD * piece {
                self.send(AgentMessage::UpdateFetch {
                    serial,
                    name: package.name.clone(),
                    offset: asked,
                })
                .await;
                asked += piece;
            }
            let Some(data) = expected(messages, serial, &package.name, hasher.len()).await else {
                silences += 1;
                if silences == PIECE_RETRIES {
                    return Err(Failure::new(Code::Io, "téléchargement interrompu"));
                }
                asked = hasher.len();
                continue;
            };
            silences = 0;
            let bytes =
                chunk_data(&data).map_err(|e| Failure::new(Code::Altered, e.to_string()))?;
            let expected = piece.min(package.size - hasher.len());
            if bytes.len() as u64 != expected {
                return Err(Failure::new(
                    Code::Altered,
                    if bytes.is_empty() {
                        "le core n'a plus ce fichier"
                    } else {
                        "morceau de taille inattendue"
                    },
                ));
            }
            hasher.update(&bytes);
            file.write_all(&bytes).map_err(io_error(&path))?;
        }
        if hasher.finish() != *digest {
            return Err(Failure::new(
                Code::Altered,
                format!("{} : empreinte différente de celle signée", package.name),
            ));
        }
        file.sync_all().map_err(io_error(&path))
    }
}

/// The piece that starts at `at`; `None` after a silence. What answers an
/// older question is dropped.
async fn expected(
    messages: &mut Receiver<CoreMessage>,
    of: u64,
    package: &str,
    at: u64,
) -> Option<String> {
    let end = Instant::now() + PIECE_WAIT;
    loop {
        match tokio::time::timeout_at(end, messages.recv()).await {
            Ok(Ok(CoreMessage::UpdateChunk {
                serial,
                name,
                offset,
                data,
            })) if serial == of && name == package && offset == at => return Some(data),
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) | Err(_) => return None,
        }
    }
}
