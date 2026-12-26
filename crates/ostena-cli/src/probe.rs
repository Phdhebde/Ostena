//! The test of a destination (ADR-0054): the agent does what it would do
//! for a session, up to the identity of the target, and says where it
//! stopped. For SSH, it may also try its key on an account. No session is
//! opened and no secret of the agent is sent.

use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::config::AgentConfig;
use ostena_crypto::p256::VerifyingKey;
use ostena_crypto::tls::TrustAnchor;
use ostena_scope::{PinnedTarget, ScopeError};
use ostena_ssh::SshError;
use ostena_ssh::driver::SshDriver;
use ostena_tunnel::control::{Probe, ProbeReport, ProbeStep, SessionProtocol, p256_point};
use ostena_tunnel::gateway::{Gateway, SessionError};
use tokio::sync::{Semaphore, broadcast};
use tokio::task::JoinHandle;

/// Tests at once; one more is refused, never queued.
const AT_ONCE: usize = 4;
/// Time for each connection of a test; the core waits for 20 s.
const TIMEOUT: Duration = Duration::from_secs(8);

/// What the agent serves, and how it checks the targets.
struct Prober {
    gateway: Arc<OnceLock<Gateway>>,
    /// The key of the agent on the SSH targets.
    ssh: Option<SshDriver>,
    #[cfg(feature = "vnc")]
    vnc: Option<Authorities>,
    #[cfg(feature = "web")]
    web: Option<Authorities>,
    #[cfg(all(windows, feature = "rdp"))]
    rdp: Option<Authorities>,
}

/// The authorities of the customer for one protocol, if it has a PKI.
#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
struct Authorities(Vec<TrustAnchor>);

#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
impl Authorities {
    /// Those of `path`; none when it cannot be read: the start of the
    /// driver already said why.
    fn read(path: Option<&Path>) -> Self {
        let read = path
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|pem| ostena_crypto::tls::target::anchors_from_pem(&pem).ok());
        Self(read.unwrap_or_default())
    }
}

/// Follows the tests the core asks for, until the link is gone; `None`
/// without link.
pub(crate) fn follow(
    loaded: &ostena_common::config::Config,
    agent: &AgentConfig,
    gateway: &Arc<OnceLock<Gateway>>,
    ssh: Option<SshDriver>,
) -> Option<JoinHandle<()>> {
    let mut asked = gateway.get()?.subscribe_probes();
    #[cfg(not(all(windows, feature = "rdp")))]
    let _ = loaded;
    let prober = Arc::new(Prober {
        gateway: gateway.clone(),
        ssh,
        #[cfg(feature = "vnc")]
        vnc: agent
            .vnc
            .as_ref()
            .map(|vnc| Authorities::read(vnc.pki_ca_bundle.as_deref())),
        #[cfg(feature = "web")]
        web: agent
            .web
            .as_ref()
            .map(|web| Authorities::read(web.ca_bundle.as_deref())),
        #[cfg(all(windows, feature = "rdp"))]
        rdp: agent
            .rdp
            .as_ref()
            .map(|_| Authorities::read(loaded.rdp.pki_ca_bundle.as_deref())),
    });
    let slots = Arc::new(Semaphore::new(AT_ONCE));
    Some(tokio::spawn(async move {
        loop {
            let (request_id, probe) = match asked.recv().await {
                Ok(asked) => asked,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let (prober, slot) = (prober.clone(), slots.clone().try_acquire_owned());
            tokio::spawn(async move {
                let report = match slot {
                    Ok(_held) => prober.run(&probe).await,
                    Err(_) => ProbeReport::stopped(ProbeStep::Busy, ""),
                };
                tracing::info!(
                    event = "agent.destination_tested",
                    protocol = ?probe.protocol,
                    host = probe.host,
                    port = probe.port,
                    step = ?report.step,
                );
                if let Some(gateway) = prober.gateway.get() {
                    gateway.report_probe(request_id, report).await;
                }
            });
        }
    }))
}

/// A stop of the test; the report says what was presented, if anything.
struct Stop {
    step: ProbeStep,
    detail: String,
    presented: Option<String>,
}

fn stop(step: ProbeStep, detail: &dyn std::fmt::Display) -> Stop {
    Stop {
        step,
        detail: detail.to_string(),
        presented: None,
    }
}

fn point(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.to_bytes())
}

/// The refusals of the scope control, told apart from a name that does not
/// resolve.
fn unpinned(e: &SessionError) -> Stop {
    let step = match e {
        SessionError::Scope(e) if matches!(**e, ScopeError::Resolution { .. }) => ProbeStep::Name,
        _ => ProbeStep::Scope,
    };
    stop(step, e)
}

/// `presented`, when the target is the expected one or the PKI vouches for
/// it.
#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
fn identified(probe: &Probe, presented: [u8; 32], verified: bool) -> Result<String, Stop> {
    use std::fmt::Write as _;
    let shown = presented.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    });
    if verified {
        return Ok(shown);
    }
    let detail = if probe.expected.is_some() {
        "la cible présente une autre empreinte que celle attendue"
    } else {
        "aucune empreinte attendue, et la PKI de la passerelle ne reconnaît pas la cible"
    };
    Err(Stop {
        presented: Some(shown),
        ..stop(ProbeStep::Identity, &detail)
    })
}

/// The pin of `probe`; a pin that nothing matches when nothing vouches for
/// the target: what it presents is still read, and refused.
#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
fn pin(probe: &Probe) -> Option<[u8; 32]> {
    let hex = probe.expected.as_ref()?;
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
fn target_trust(
    probe: &Probe,
    authorities: &Authorities,
) -> ostena_crypto::tls::target::TargetTrust {
    use ostena_crypto::tls::target::TargetTrust;
    match pin(probe) {
        Some(pin) => TargetTrust::Pinned(pin),
        None if authorities.0.is_empty() => TargetTrust::Pinned([0; 32]),
        None => TargetTrust::Pki(authorities.0.clone()),
    }
}

impl Prober {
    async fn run(&self, probe: &Probe) -> ProbeReport {
        let agent_key = self
            .ssh
            .as_ref()
            .filter(|_| probe.protocol == SessionProtocol::Ssh)
            .and_then(SshDriver::public_point)
            .map(|point| URL_SAFE_NO_PAD.encode(point));
        let report = match self.steps(probe).await {
            Ok(presented) => ProbeReport {
                presented,
                ..ProbeReport::stopped(ProbeStep::Done, "")
            },
            Err(stop) => ProbeReport {
                presented: stop.presented,
                ..ProbeReport::stopped(stop.step, &stop.detail)
            },
        };
        ProbeReport {
            agent_key,
            ..report
        }
    }

    async fn steps(&self, probe: &Probe) -> Result<Option<String>, Stop> {
        if !self.serves(probe.protocol) {
            return Err(stop(
                ProbeStep::Served,
                &"cette machine n'ouvre pas ce protocole",
            ));
        }
        let gateway = self
            .gateway
            .get()
            .ok_or_else(|| stop(ProbeStep::Served, &"lien avec le core absent"))?;
        let target = gateway
            .state()
            .pin(&probe.host, probe.port)
            .await
            .map_err(|e| unpinned(&e))?;
        let tried = tokio::time::timeout(TIMEOUT * 2, self.reach(probe, &target)).await;
        tried.unwrap_or_else(|_| {
            Err(stop(
                ProbeStep::Protocol,
                &"la cible a accepté la connexion, puis n'a pas répondu à temps",
            ))
        })
    }

    fn serves(&self, protocol: SessionProtocol) -> bool {
        match protocol {
            SessionProtocol::Ssh => self.ssh.is_some(),
            #[cfg(all(windows, feature = "rdp"))]
            SessionProtocol::Rdp => self.rdp.is_some(),
            #[cfg(feature = "vnc")]
            SessionProtocol::Vnc => self.vnc.is_some(),
            #[cfg(feature = "web")]
            SessionProtocol::Web => self.web.is_some(),
            #[allow(unreachable_patterns, reason = "every protocol may be linked")]
            _ => false,
        }
    }

    async fn reach(&self, probe: &Probe, target: &PinnedTarget) -> Result<Option<String>, Stop> {
        if probe.protocol == SessionProtocol::Ssh {
            return self.ssh(probe, target).await.map(Some);
        }
        // A target that filters the port never answers: said as such, and
        // before anything of the protocol.
        reachable(target).await?;
        match probe.protocol {
            #[cfg(all(windows, feature = "rdp"))]
            SessionProtocol::Rdp => self.rdp(probe, target).await.map(Some),
            #[cfg(feature = "vnc")]
            SessionProtocol::Vnc => self.vnc(probe, target).await,
            #[cfg(feature = "web")]
            SessionProtocol::Web => self.web(probe, target).await.map(Some),
            _ => Err(stop(ProbeStep::Served, &"protocole absent de ce binaire")),
        }
    }

    async fn ssh(&self, probe: &Probe, target: &PinnedTarget) -> Result<String, Stop> {
        let refused = |e: SshError| {
            let step = match e {
                SshError::TargetUnreachable(_) => ProbeStep::Connect,
                _ => ProbeStep::Protocol,
            };
            stop(step, &e)
        };
        let key = ostena_ssh::driver::host_key(target, TIMEOUT)
            .await
            .map_err(refused)?;
        let presented = point(&key);
        let at = |step, detail: &dyn std::fmt::Display| Stop {
            presented: Some(presented.clone()),
            ..stop(step, detail)
        };
        let Some(expected) = &probe.expected else {
            return Err(at(
                ProbeStep::Identity,
                &"clé d'hôte lue, à comparer avec celle de la machine",
            ));
        };
        let expected = p256_point("expected", expected).map_err(|e| at(ProbeStep::Identity, &e))?;
        if expected != key {
            return Err(at(
                ProbeStep::Identity,
                &"la cible présente une autre clé d'hôte que celle attendue",
            ));
        }
        if let (Some(account), Some(own)) = (&probe.account, &self.ssh) {
            own.try_account(target, &expected, account, TIMEOUT)
                .await
                .map_err(|e| {
                    let step = match e {
                        SshError::TargetAuth => ProbeStep::Account,
                        SshError::TargetHostKey => ProbeStep::Identity,
                        _ => ProbeStep::Protocol,
                    };
                    at(step, &e)
                })?;
        }
        Ok(presented)
    }

    #[cfg(all(windows, feature = "rdp"))]
    async fn rdp(&self, probe: &Probe, target: &PinnedTarget) -> Result<String, Stop> {
        let (Some(authorities), Some(addr)) = (&self.rdp, target.addrs().first()) else {
            return Err(stop(ProbeStep::Served, &"RDP absent"));
        };
        let trust = target_trust(probe, authorities);
        let read = ostena_rdp::connect::certificate(
            *addr,
            &tls_name(probe),
            &trust,
            ostena_rdp::guard::Required::Nla,
        )
        .await;
        let presented = read.map_err(|e| stop(ProbeStep::Protocol, &e))?;
        identified(probe, presented.fingerprint, presented.verified)
    }

    #[cfg(feature = "vnc")]
    async fn vnc(&self, probe: &Probe, target: &PinnedTarget) -> Result<Option<String>, Stop> {
        let refused = |e: &dyn std::fmt::Display| stop(ProbeStep::Protocol, e);
        let authorities = self.vnc.as_ref().ok_or_else(|| refused(&"VNC absent"))?;
        let trust = target_trust(probe, authorities);
        let vencrypt = if probe.vencrypt {
            let name = ostena_crypto::tls::ServerName::try_from(tls_name(probe))
                .map_err(|_| refused(&"nom TLS invalide"))?;
            Some((&trust, name))
        } else {
            None
        };
        let tcp = tokio::net::TcpStream::connect(target.addrs())
            .await
            .map_err(|e| stop(ProbeStep::Connect, &e))?;
        let offer = ostena_rfb::handshake::offer(tcp, vencrypt)
            .await
            .map_err(|e| refused(&e))?;
        offer
            .certificate
            .map(|c| identified(probe, c.fingerprint, c.verified))
            .transpose()
    }

    #[cfg(feature = "web")]
    async fn web(&self, probe: &Probe, target: &PinnedTarget) -> Result<String, Stop> {
        use ostena_webproxy::{WebTls, WebTrust};
        let authorities = self
            .web
            .as_ref()
            .ok_or_else(|| stop(ProbeStep::Served, &"applications web absentes"))?;
        let trust = match pin(probe) {
            Some(pin) => WebTrust::SpkiPin(pin),
            None if authorities.0.is_empty() => WebTrust::SpkiPin([0; 32]),
            None => WebTrust::Pki(authorities.0.clone()),
        };
        let versions = if probe.tls12 {
            WebTls::AllowTls12
        } else {
            WebTls::Tls13
        };
        let key =
            ostena_webproxy::presented_key(target.addrs(), &tls_name(probe), &trust, versions)
                .await
                .map_err(|e| stop(ProbeStep::Protocol, &e))?;
        identified(probe, key.spki_sha256, key.verified)
    }
}

#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
fn tls_name(probe: &Probe) -> String {
    probe.tls_name.as_ref().unwrap_or(&probe.host).clone()
}

/// Whether anything answers at `target`.
async fn reachable(target: &PinnedTarget) -> Result<(), Stop> {
    match tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(target.addrs())).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(stop(ProbeStep::Connect, &e)),
        Err(_) => Err(stop(
            ProbeStep::Connect,
            &format!("pas de réponse en {} s", TIMEOUT.as_secs()),
        )),
    }
}
