//! The web applications of the portal on the agent (ADR-0030), when
//! `[agent.web]` is configured.
//!
//! - The **lifeline**: the core presents the grant of a web session on a
//!   browser stream; the session is opened as every browser session
//!   (grant verified and consumed, parameters from the core, target pinned)
//!   and lives as long as that stream, within the manager shared with the
//!   other sessions of the agent (quotas, idle delay, maximum length, stop
//!   of the agent).
//! - The **requests**: for each connection of the browser to a public host
//!   of the session, the core opens a `Transfer` stream of the session,
//!   where the agent serves HTTP/1.1 (hyper, bounded) with the engine
//!   `ostena-webproxy`: rights of the grant (write, upload, download),
//!   allowed paths and origins, scope control of the gateway group for each
//!   origin, TLS profile of the web applications (TLS 1.3, TLS 1.2 only for
//!   an application that admits it, logged at every session).
//!
//! The cookies of the application stay in the jar of the session on the
//! agent; the browser never sees them.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use ostena_common::config::AgentConfig;
use ostena_crypto::tls::TrustAnchor;
use ostena_grant::Rights;
use ostena_scope::PinnedTarget;
use ostena_session::{Claim, EndReason, SessionManager};
use ostena_tunnel::browser::Ended;
use ostena_tunnel::control::WebTargetParams;
use ostena_tunnel::gateway::{Gateway, Session};
use ostena_tunnel::{Channel, Uuid};
use ostena_webproxy::{
    AppOrigin, Code, Denial, NoJournal, OriginSpec, Pinning, PublicSite, SessionSpec, WebSession,
    WebTls, WebTrust,
};
use tokio::sync::watch;

/// Buffer of one relayed connection, each direction.
const PIPE: usize = 64 * 1024;
/// Most request headers from the core.
const MAX_HEADERS: usize = 64;
/// Reading the head of a request.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// The scope control of the gateway group: the local ceiling and the
/// policy pushed by the core, both (as for every driver).
struct GatewayPinning(Arc<OnceLock<Gateway>>);

impl Pinning for GatewayPinning {
    async fn pin(&self, host: &str, port: u16) -> Result<PinnedTarget, Denial> {
        let gateway = self.0.get().ok_or_else(|| Denial {
            code: Code::Scope,
            reason: "pas de lien avec le core".into(),
            scope_code: None,
        })?;
        gateway.state().pin(host, port).await.map_err(|e| Denial {
            code: Code::Scope,
            reason: e.to_string(),
            scope_code: match &e {
                ostena_tunnel::gateway::SessionError::Scope(s) => Some(s.code().as_str()),
                _ => None,
            },
        })
    }
}

type Engine = WebSession<GatewayPinning>;

/// One open web session: its engine, its traffic mark and its end.
struct Open {
    engine: Arc<Engine>,
    activity: ostena_session::Activity,
    ended: watch::Receiver<bool>,
}

/// The web applications of this agent.
#[derive(Clone)]
pub(crate) struct WebApps {
    gateway: Arc<OnceLock<Gateway>>,
    sessions: SessionManager,
    /// The CA bundle of `[agent.web]`, for the applications without pins.
    anchors: Option<Arc<Vec<TrustAnchor>>>,
    open: Arc<Mutex<HashMap<Uuid, Open>>>,
}

fn ended(reason: impl Into<String>) -> Ended {
    Ended {
        reason: reason.into(),
        bytes_to_target: 0,
        bytes_from_target: 0,
    }
}

/// 32 bytes written in lower-case hex.
fn sha256_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// The description of a session for the engine, from the parameters of
/// the core and the rights of the verified grant.
fn spec_of(
    session_id: Uuid,
    params: &WebTargetParams,
    rights: Rights,
    anchors: Option<&Arc<Vec<TrustAnchor>>>,
) -> Result<SessionSpec, String> {
    if !params.spki_sha256.is_empty() && params.spki_sha256.len() != params.origins.len() {
        return Err("une empreinte par origine, ou aucune".into());
    }
    let tls = if params.tls12 {
        WebTls::AllowTls12
    } else {
        WebTls::Tls13
    };
    let mut origins = Vec::with_capacity(params.origins.len());
    for (i, text) in params.origins.iter().enumerate() {
        let origin = AppOrigin::parse(text).map_err(|e| format!("origine {text} : {e}"))?;
        let trust = match params.spki_sha256.get(i) {
            Some(pin) => WebTrust::SpkiPin(
                sha256_hex(pin).ok_or_else(|| format!("empreinte invalide pour {text}"))?,
            ),
            None => WebTrust::Pki(
                anchors
                    .map(|a| a.as_ref().clone())
                    .ok_or("application sans empreinte et [agent.web] ca_bundle absent")?,
            ),
        };
        origins.push(OriginSpec { origin, trust, tls });
    }
    Ok(SessionSpec {
        session_id: session_id.to_string(),
        site: PublicSite::new(&params.site, &params.apps_domain, params.public_port)
            .map_err(|e| e.to_string())?,
        origins,
        read_only: !rights.contains(Rights::WEB_WRITE),
        paths: params.paths.clone(),
        upload: rights.contains(Rights::FILE_UPLOAD),
        download: rights.contains(Rights::FILE_DOWNLOAD),
        limits: ostena_webproxy::Limits::default(),
    })
}

impl WebApps {
    /// The web applications of `agent`, `None` without `[agent.web]`.
    ///
    /// # Errors
    ///
    /// The CA bundle cannot be read.
    pub(crate) fn start(
        agent: &AgentConfig,
        gateway: Arc<OnceLock<Gateway>>,
        sessions: SessionManager,
    ) -> Result<Option<Self>, String> {
        let Some(web) = &agent.web else {
            return Ok(None);
        };
        let anchors = match &web.ca_bundle {
            Some(path) => {
                let pem = std::fs::read(path)
                    .map_err(|e| format!("agent.web.ca_bundle {} : {e}", path.display()))?;
                let anchors = ostena_crypto::tls::target::anchors_from_pem(&pem)
                    .map_err(|e| format!("agent.web.ca_bundle {} : {e}", path.display()))?;
                Some(Arc::new(anchors))
            }
            None => None,
        };
        Ok(Some(Self {
            gateway,
            sessions,
            anchors,
            open: Arc::default(),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs the web session `session` as long as its lifeline `channel`.
    pub(crate) async fn run(&self, session: Session, channel: Channel) -> Ended {
        let session_id = session.session_id;
        let Some(params) = session
            .web
            .clone()
            .and_then(|v| serde_json::from_value::<WebTargetParams>(v).ok())
        else {
            return ended("paramètres web absents de la réponse du core");
        };
        let spec = match spec_of(
            session_id,
            &params,
            session.grant.claims.rights,
            self.anchors.as_ref(),
        ) {
            Ok(spec) => spec,
            Err(e) => {
                tracing::warn!(event = "web.session_refused", session = %session_id, "{e}");
                return ended(format!("application web refusée : {e}"));
            }
        };
        if params.tls12 {
            // Accepted deviation (ADR-0030, section 6), per application.
            tracing::warn!(
                event = "web.tls12_admitted",
                session = %session_id,
                origin = %params.origins.first().map_or("", String::as_str),
                "TLS 1.2 admis pour cette application web (écart accepté)"
            );
        }
        let engine = match WebSession::new(
            spec,
            Arc::new(GatewayPinning(self.gateway.clone())),
            Arc::new(NoJournal),
        ) {
            Ok(engine) => Arc::new(engine),
            Err(e) => {
                tracing::warn!(event = "web.session_refused", session = %session_id, "{e}");
                return ended(format!("application web refusée : {e}"));
            }
        };
        let resource = Uuid::from_bytes(session.grant.claims.resource.to_bytes()).to_string();
        let claim = Claim {
            protocol: ostena_session::Protocol::Web,
            subject: session.grant.claims.subject.to_bytes(),
            // The core ends the lifeline of a revoked login session.
            login_session: session_id.to_bytes(),
            target: Arc::from(resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match self.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(
                    event = "web.session_refused",
                    cause = e.code(),
                    session = %session_id,
                    "limite des sessions de l'agent atteinte : {e}"
                );
                return ended(format!("limite atteinte ({})", e.code()));
            }
        };
        let (end, ended_rx) = watch::channel(false);
        self.lock().insert(
            session_id,
            Open {
                engine,
                activity: managed.activity(),
                ended: ended_rx,
            },
        );
        tracing::info!(
            event = "web.session_opened",
            session = %session_id,
            origins = params.origins.len(),
            "application web ouverte"
        );
        let Channel {
            mut send, mut recv, ..
        } = channel;
        let mut buf = [0u8; 64];
        let reason = tokio::select! {
            reason = managed.ended() => reason,
            () = async {
                // The core writes nothing on the lifeline: its end is the end
                // of the session.
                while let Ok(Some(_)) = recv.read(&mut buf).await {}
            } => EndReason::Closed,
        };
        let _ = end.send(true);
        self.lock().remove(&session_id);
        let _ = send.finish();
        managed.finish(reason);
        ended(match reason {
            EndReason::Closed => "session fermée par le core",
            EndReason::Revoked => "session révoquée",
            EndReason::Expired => "durée maximale atteinte",
            EndReason::Idle => "inactivité",
            EndReason::Shutdown => "arrêt de l'agent",
            EndReason::Error => "erreur",
        })
    }

    /// Serves the requests of one connection of the browser, relayed by the
    /// core on `channel`, for the web session `session`; an unknown session
    /// has its stream reset.
    pub(crate) fn attach(&self, session: Uuid, channel: Channel) {
        let found = self
            .lock()
            .get(&session)
            .map(|o| (o.engine.clone(), o.activity.clone(), o.ended.clone()));
        let Some((engine, activity, mut ended)) = found else {
            tracing::warn!(event = "web.stream_refused", session = %session, "session web inconnue");
            channel.refuse();
            return;
        };
        tokio::spawn(async move {
            let (io, _copies) = ostena_tunnel::pipe::duplex(channel, PIPE);
            let service = hyper::service::service_fn(move |request| {
                let engine = engine.clone();
                let activity = activity.clone();
                async move {
                    activity.touch();
                    Ok::<_, Infallible>(engine.handle(request).await)
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(true)
                .max_headers(MAX_HEADERS);
            let connection = builder
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            tokio::select! {
                _ = connection => {}
                _ = ended.wait_for(|e| *e) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> WebTargetParams {
        WebTargetParams {
            account: "admin".into(),
            site: "abcdefghijklmnopqrstuvwxyz".into(),
            apps_domain: "apps.example".into(),
            public_port: 443,
            origins: vec![
                "https://bmc.example".into(),
                "https://bmc.example:8443".into(),
            ],
            spki_sha256: vec!["ab".repeat(32), "cd".repeat(32)],
            tls12: false,
            paths: vec!["/ui".into()],
        }
    }

    #[test]
    fn the_rights_of_the_grant_decide() {
        let id = Uuid::from_bytes([1; 16]);
        let spec = spec_of(id, &params(), Rights::NONE, None).unwrap();
        assert!(spec.read_only && !spec.upload && !spec.download);
        assert_eq!(spec.paths, vec!["/ui".to_owned()]);
        assert_eq!(spec.origins.len(), 2);
        assert!(matches!(spec.origins[0].trust, WebTrust::SpkiPin(p) if p == [0xab; 32]));
        assert_eq!(spec.origins[1].tls, WebTls::Tls13);
        let all = Rights::WEB_WRITE
            .with(Rights::FILE_UPLOAD)
            .with(Rights::FILE_DOWNLOAD);
        let spec = spec_of(id, &params(), all, None).unwrap();
        assert!(!spec.read_only && spec.upload && spec.download);
        let tls12 = WebTargetParams {
            tls12: true,
            ..params()
        };
        assert_eq!(
            spec_of(id, &tls12, all, None).unwrap().origins[0].tls,
            WebTls::AllowTls12
        );
    }

    #[test]
    fn trust_is_never_nothing() {
        let id = Uuid::from_bytes([1; 16]);
        let pki = WebTargetParams {
            spki_sha256: vec![],
            ..params()
        };
        assert!(spec_of(id, &pki, Rights::NONE, None).is_err());
        let anchors = Arc::new(Vec::new());
        assert!(matches!(
            spec_of(id, &pki, Rights::NONE, Some(&anchors))
                .unwrap()
                .origins[0]
                .trust,
            WebTrust::Pki(_)
        ));
        for bad in [
            WebTargetParams {
                spki_sha256: vec!["ab".repeat(32)],
                ..params()
            },
            WebTargetParams {
                spki_sha256: vec!["AB".repeat(32), "cd".repeat(32)],
                ..params()
            },
            WebTargetParams {
                origins: vec!["http://bmc.example".into(), "https://x.example".into()],
                ..params()
            },
            WebTargetParams {
                site: "short".into(),
                ..params()
            },
        ] {
            assert!(spec_of(id, &bad, Rights::NONE, None).is_err(), "{bad:?}");
        }
        assert_eq!(sha256_hex(&"0f".repeat(32)), Some([0x0f; 32]));
        assert_eq!(sha256_hex("0f"), None);
    }
}
