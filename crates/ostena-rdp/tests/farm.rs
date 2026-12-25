//! A session towards an RDS farm (ADR-0042), through the `Driver` trait
//! both doors use: the broker and the hosts are test targets on loopback
//! addresses of their own, on one port, named through a real scope control.
//!
//! What a real farm adds (its broker, the moment and the content of its
//! PDU, the licences) is not here: see the limits of the ADR.
#![cfg(not(target_os = "macos"))] // 127.0.0.2 is not configured there
#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

#[path = "farm/licences.rs"]
mod licences;
mod support;

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ironrdp_pdu::rdp::server_redirection::{ServerRedirectionFlags, ServerRedirectionPdu};
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::config::{DisconnectedSessions, Mode};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, TargetIdentity, Usage, self_signed};
use ostena_frame::DecoderCapabilities;
use ostena_rdp::RdpError;
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::driver::{
    Graphics, NativeGraphics, RdpConnection, RdpDriver, RdpMode, RdpPolicy, RdpSessionParams,
    SecretSource, TargetParams, Validation,
};
use ostena_rdp::farm::{Farm, FarmMember};
use ostena_rdp::keyboard::KeyboardLayout;
use ostena_rdp::profile::to_hex;
use ostena_rdp::session::{BrowserLink, SessionEnd};
use ostena_rdp::target_sessions::{
    OpenError, Opened, SessionControl, SessionState, SessionView, TargetSession, ViewRequest,
};
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_session::{Driver, DriverConnection};
use support::{GRAPHICS_FRAMES, Options, PASSWORD, Script, Seen, USER, serve_connection};
use tokio::sync::mpsc;

const BROKER: &str = "broker.example.test";
const A: &str = "a.example.test";
const B: &str = "b.example.test";
/// Declared in the farm, resolved out of the allowed networks.
const OUTSIDE: &str = "outside.example.test";
/// Declared in the farm, resolved to the metadata service of the clouds.
const METADATA: &str = "metadata.example.test";

/// The names of the farm.
struct Dns;

fn address_of(name: &str) -> Option<IpAddr> {
    let v4 = match name {
        BROKER => [127, 0, 0, 1],
        A => [127, 0, 0, 2],
        B => [127, 0, 0, 3],
        OUTSIDE => [127, 0, 0, 66],
        METADATA => [169, 254, 169, 254],
        _ => return None,
    };
    Some(IpAddr::from(v4))
}

impl Resolver for Dns {
    fn resolve(
        &self,
        name: &Hostname,
    ) -> impl Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send {
        std::future::ready(
            address_of(name.as_str())
                .map(|a| vec![a])
                .ok_or_else(|| ResolveError("nom inconnu".into())),
        )
    }
}

/// The three hosts allowed; the loopback exception of the tests does not
/// cover the metadata service.
fn scope(port: u16) -> Scope<Dns> {
    let spec = PolicySpec {
        gateway_group: "rdp-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: [BROKER, A, B]
                .iter()
                .map(|n| format!("{}/32", address_of(n).unwrap()))
                .chain(["169.254.0.0/16".to_owned()])
                .collect(),
            ports: vec![port.to_string(), ostena_rdp::smb::PORT.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "tests: cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    Scope::new(
        Arc::new(CompiledPolicy::compile(&spec, Mode::Development).unwrap()),
        SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        Dns,
    )
}

/// A host of the farm: plays one script per connection, in order (the last
/// one again if there are more).
struct Host {
    identity: Arc<TargetIdentity>,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Vec<Seen>>,
}

impl Host {
    fn start(listener: TcpListener, identity: Arc<TargetIdentity>, scripts: Vec<Options>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (id, stopped) = (identity.clone(), stop.clone());
        listener.set_nonblocking(true).unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            loop {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        tcp.set_nonblocking(false).unwrap();
                        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                        let options = scripts[seen.len().min(scripts.len() - 1)];
                        seen.push(serve_connection(tcp, options, &id, Seen::default()));
                    }
                    Err(_) if stopped.load(Ordering::Acquire) => return seen,
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Self {
            identity,
            stop,
            handle,
        }
    }

    /// What each connection saw.
    fn join(self) -> Vec<Seen> {
        self.stop.store(true, Ordering::Release);
        self.handle.join().unwrap()
    }
}

/// Listeners of the broker, of A and of B on one port.
fn listeners() -> (u16, [TcpListener; 3]) {
    loop {
        let broker = TcpListener::bind((address_of(BROKER).unwrap(), 0)).unwrap();
        let port = broker.local_addr().unwrap().port();
        let bind = |n| TcpListener::bind((address_of(n).unwrap(), port));
        if let (Ok(a), Ok(b)) = (bind(A), bind(B)) {
            return (port, [broker, a, b]);
        }
    }
}

struct Secrets;

impl SecretSource for Secrets {
    fn password(&self, _: &str) -> Result<SecretString, RdpError> {
        Ok(SecretString::from(PASSWORD.to_owned()))
    }
}

/// The Windows sessions of every host, and those logged off.
#[derive(Default)]
struct Windows {
    open: Vec<(IpAddr, TargetSession)>,
    logged_off: Vec<(IpAddr, u32)>,
}

#[derive(Clone, Default)]
struct Sessions(Arc<Mutex<Windows>>);

impl Sessions {
    fn add(&self, host: &str, id: u32, state: SessionState) {
        self.0.lock().unwrap().open.push((
            address_of(host).unwrap(),
            TargetSession {
                id,
                state,
                user: USER.into(),
                domain: "FARM".into(),
            },
        ));
    }

    fn logged_off(&self) -> Vec<(IpAddr, u32)> {
        self.0.lock().unwrap().logged_off.clone()
    }
}

struct View(Sessions, IpAddr);

impl SessionView for View {
    fn sessions(&mut self) -> Result<Vec<TargetSession>, String> {
        let state = self.0.0.lock().unwrap();
        let here = state.open.iter().filter(|(a, _)| *a == self.1);
        Ok(here.map(|(_, s)| s.clone()).collect())
    }

    fn logoff(&mut self, id: u32) -> Result<(), String> {
        let mut state = self.0.0.lock().unwrap();
        state.open.retain(|(a, s)| (*a, s.id) != (self.1, id));
        state.logged_off.push((self.1, id));
        Ok(())
    }
}

impl SessionControl for Sessions {
    fn open(&self, request: &ViewRequest) -> Result<Opened, OpenError> {
        // The channel goes to the host it names.
        assert_eq!(address_of(&request.server), Some(request.address));
        Ok(Opened {
            view: Box::new(View(self.clone(), request.address)),
            kerberos: true,
        })
    }

    fn smb_signing(&self, _: SocketAddr) -> Result<bool, String> {
        Ok(true)
    }
}

/// A farm of A and B behind a broker, everything running.
struct Setup {
    port: u16,
    broker: Host,
    a: Host,
    b: Host,
    validation: Validation,
    sessions: Sessions,
    /// The identity key of the agent.
    key: SecretBytes,
}

fn leak(pdus: Vec<ServerRedirectionPdu>) -> &'static [ServerRedirectionPdu] {
    Box::leak(pdus.into_boxed_slice())
}

/// The PDU a broker sends to designate `name`.
fn to(name: &str, session_id: u32) -> ServerRedirectionPdu {
    ServerRedirectionPdu {
        session_id,
        target_net_address: address_of(name).map(|a| a.to_string()),
        username: Some("someone-else".into()),
        domain: Some("ELSEWHERE".into()),
        password: Some(b"not for the agent".to_vec()),
        target_fqdn: Some(name.into()),
        target_netbios_name: Some(name.split('.').next().unwrap().to_uppercase()),
        ..ServerRedirectionPdu::default()
    }
}

fn redirecting(pdus: Vec<ServerRedirectionPdu>) -> Options {
    Options {
        restricted_admin: true,
        redirect: leak(pdus),
        ..Options::default()
    }
}

fn serving(script: Script) -> Options {
    Options {
        restricted_admin: true,
        script,
        ..Options::default()
    }
}

impl Setup {
    fn new(broker: Vec<Options>, a: Vec<Options>, b: Vec<Options>) -> Self {
        let id = |n: &str| Arc::new(self_signed(KeyKind::EcdsaP256, n).unwrap());
        Self::with([id(BROKER), id(A), id(B)], Validation::Pinned, broker, a, b)
    }

    fn with(
        [broker_id, a_id, b_id]: [Arc<TargetIdentity>; 3],
        validation: Validation,
        broker: Vec<Options>,
        a: Vec<Options>,
        b: Vec<Options>,
    ) -> Self {
        let (port, [l0, l1, l2]) = listeners();
        Self {
            port,
            broker: Host::start(l0, broker_id, broker),
            a: Host::start(l1, a_id, a),
            b: Host::start(l2, b_id, b),
            validation,
            sessions: Sessions::default(),
            key: HmacKey::generate().unwrap(),
        }
    }

    /// The farm declared for the broker: `members`, with the fingerprint
    /// of each running host (another one for the hosts that do not exist).
    fn farm(&self, members: &[&str]) -> Farm {
        Farm {
            members: members
                .iter()
                .map(|n| FarmMember {
                    name: (*n).into(),
                    certificate_sha256: Some(match *n {
                        BROKER => to_hex(&self.broker.identity.fingerprint()),
                        A => to_hex(&self.a.identity.fingerprint()),
                        B => to_hex(&self.b.identity.fingerprint()),
                        _ => "ab".repeat(32),
                    }),
                })
                .collect(),
            load_balance_info: None,
        }
    }

    fn driver(&self) -> RdpDriver {
        RdpDriver::new(
            Arc::new(RdpPolicy {
                production: true,
                validation: self.validation.clone(),
                password_delegation: false,
                ntlm_fallback: true,
                realms: Vec::new(),
                identity_key: HmacKey::new(&self.key).unwrap(),
                workstation: "OST-AGENT".into(),
                disconnected_sessions: DisconnectedSessions::Logoff,
            }),
            Arc::new(Secrets),
            Arc::new(scope(self.port)),
        )
        .with_session_control(Arc::new(self.sessions.clone()))
    }

    async fn connect(
        &self,
        farm: Option<Farm>,
        graphics: Option<Graphics>,
    ) -> Result<RdpConnection, RdpError> {
        self.connect_by(self.driver(), farm, graphics).await
    }

    async fn connect_by(
        &self,
        driver: RdpDriver,
        farm: Option<Farm>,
        graphics: Option<Graphics>,
    ) -> Result<RdpConnection, RdpError> {
        let pinned = scope(self.port).pin(BROKER, self.port).await.unwrap();
        let params = TargetParams {
            session: RdpSessionParams {
                account: USER.into(),
                target_name: Some(BROKER.into()),
                certificate_sha256: Some(to_hex(&self.broker.identity.fingerprint())),
                mode: RdpMode::RestrictedAdmin,
                width: 1280,
                height: 720,
                profile: None,
                farm,
                laps: false,
                remote_app: None,
                target_ends_sessions: false,
            },
            keyboard: KeyboardLayout::UNSPECIFIED,
            label: "admin@farm".into(),
            graphics,
            entra: None,
        };
        driver
            .connect(&pinned, params, Duration::from_secs(20))
            .await
    }

    /// The code the session is refused with.
    async fn refused(&self, farm: Option<Farm>) -> &'static str {
        self.connect(farm, None).await.unwrap_err().code()
    }

    fn join(self) -> [Vec<Seen>; 3] {
        [self.broker.join(), self.a.join(), self.b.join()]
    }
}

const SUPPORTED: u32 = 1;
const SESSION_VALID: u32 = 2;

fn idle() -> Vec<Options> {
    vec![serving(Script::WaitClient)]
}

/// The session opens on the member the broker designates, with its own
/// certificate and name; the designated session is asked for; the password
/// and the account of the PDU go nowhere.
#[tokio::test]
async fn a_redirection_to_a_member_is_followed() {
    let setup = Setup::new(
        vec![redirecting(vec![to(B, 7)])],
        idle(),
        vec![serving(Script::LogonThenWait)],
    );
    let connection = setup
        .connect(Some(setup.farm(&[A, B])), None)
        .await
        .unwrap();
    let report = connection.report();
    assert_eq!(report.redirected_to, [B]);
    assert_eq!(
        report.profile.certificate,
        to_hex(&setup.b.identity.fingerprint())
    );
    let phases: Vec<&str> = report.phases.iter().map(|p| p.phase).collect();
    assert_eq!(phases[..3], ["sessions", "redirection", "tcp"]);
    // The Windows session is logged off where it is: on B.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let id = support::LOGON_SESSION;
    setup.sessions.add(BROKER, id, SessionState::Disconnected);
    setup.sessions.add(B, id, SessionState::Disconnected);
    connection.close().await;
    assert_eq!(setup.sessions.logged_off(), [(address_of(B).unwrap(), id)]);
    let [broker, a, b] = setup.join();
    assert_eq!((broker.len(), a.len(), b.len()), (1, 0, 1));
    assert!(broker[0].left_after_redirection);
    assert_eq!(broker[0].cluster, Some((SUPPORTED, 0)));
    assert!(b[0].accepted);
    assert_eq!(b[0].cluster, Some((SUPPORTED | SESSION_VALID, 7)));
    // One device for the licences of the farm.
    assert_eq!(broker[0].client_name, b[0].client_name);
    for seen in broker.iter().chain(&b) {
        for pdu in &seen.received_pdus {
            for unwanted in [&b"not for the agent"[..], b"s\0o\0m\0e\0o\0n\0e\0-"] {
                assert!(!pdu.windows(unwanted.len()).any(|w| w == unwanted));
            }
        }
    }
}

/// The two doors, a browser and a native client, through the redirection:
/// the graphics of the member reach them.
#[tokio::test]
async fn both_doors_get_the_graphics_of_the_member() {
    for native in [false, true] {
        let setup = Setup::new(
            vec![redirecting(vec![to(A, 0)])],
            vec![serving(Script::Graphics)],
            idle(),
        );
        let (to_browser, mut relayed) = mpsc::channel(16);
        let (acks_tx, acks) = mpsc::channel(16);
        let graphics = Graphics {
            decoder: DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES),
            avc444: false,
            link: BrowserLink {
                to_browser,
                acks,
                clipboard: None,
                drives: None,
            },
            observer: None,
            clipboard: ClipboardPolicy::DENIED,
            native: native.then(|| NativeGraphics {
                graphics: true,
                versions: vec![
                    ironrdp_egfx::pdu::CapabilityVersion::V8,
                    ironrdp_egfx::pdu::CapabilityVersion::V8_1,
                ],
                pointer_cache: 32,
            }),
        };
        let connection = setup
            .connect(Some(setup.farm(&[A])), Some(graphics))
            .await
            .unwrap();
        let mut frames = Vec::new();
        while let Some(message) = tokio::time::timeout(Duration::from_secs(10), relayed.recv())
            .await
            .unwrap()
        {
            for frame_id in message.end_frames {
                frames.push(frame_id);
                let ack = ostena_frame::GraphicsAck::Frame {
                    frame_id,
                    queue_depth: 0,
                    total_decoded: frame_id,
                };
                let _ = acks_tx.send(ack).await;
            }
        }
        assert_eq!(frames, (1..=GRAPHICS_FRAMES).collect::<Vec<_>>());
        assert_eq!(connection.ended().await.unwrap().end, SessionEnd::Closed);
        let [_, a, _] = setup.join();
        assert_eq!(a[0].error, None);
        // Session 0 is a new session, never asked for as such.
        assert_eq!(a[0].cluster, Some((SUPPORTED, 0)));
    }
}

/// Without a declared farm nothing changes: nothing announced, refused.
#[tokio::test]
async fn without_a_farm_a_redirection_is_refused() {
    let setup = Setup::new(vec![redirecting(vec![to(A, 7)])], idle(), idle());
    assert_eq!(setup.refused(None).await, "RDP-E013");
    let [broker, a, _] = setup.join();
    assert_eq!(broker[0].cluster, None);
    assert!(broker[0].left_after_redirection);
    assert_eq!(a.len(), 0);
}

/// A host not declared, whatever else is true, is never contacted.
#[tokio::test]
async fn a_host_outside_the_farm_is_refused() {
    let named_b_at_a = ServerRedirectionPdu {
        target_net_address: to(A, 1).target_net_address,
        ..to(B, 1)
    };
    for pdu in [to(B, 1), named_b_at_a, ServerRedirectionPdu::default()] {
        let setup = Setup::new(vec![redirecting(vec![pdu])], idle(), idle());
        assert_eq!(setup.refused(Some(setup.farm(&[A]))).await, "RDP-E036");
        let [_, a, b] = setup.join();
        assert_eq!((a.len(), b.len()), (0, 0));
    }
}

/// A declared member out of the scope, at the metadata service, or at an
/// address that is not its own, is refused before any connection.
#[tokio::test]
async fn an_address_out_of_scope_is_refused() {
    let a_at_b = ServerRedirectionPdu {
        target_net_address: to(B, 1).target_net_address,
        ..to(A, 1)
    };
    for pdu in [to(OUTSIDE, 1), to(METADATA, 1), a_at_b] {
        let setup = Setup::new(vec![redirecting(vec![pdu])], idle(), idle());
        let farm = setup.farm(&[A, B, OUTSIDE, METADATA]);
        let error = setup.connect(Some(farm), None).await.unwrap_err();
        assert_eq!(error.code(), "RDP-E037", "{error}");
        assert_eq!(error.event(), "rdp.redirection_refused");
        let [_, a, b] = setup.join();
        assert_eq!((a.len(), b.len()), (0, 0));
    }
}

/// The certificate of the member is checked like that of any target, before
/// any credential: pinned to its own fingerprint, or issued for its name.
#[tokio::test]
async fn a_member_with_a_wrong_certificate_gets_no_credential() {
    let setup = Setup::new(vec![redirecting(vec![to(A, 1)])], idle(), idle());
    let mut farm = setup.farm(&[A, B]);
    // The certificate of another member is not that of A.
    farm.members[0].certificate_sha256 = farm.members[1].certificate_sha256.clone();
    assert_eq!(setup.refused(Some(farm)).await, "RDP-E001");
    let [_, a, _] = setup.join();
    assert_eq!((a[0].credssp_bytes, a[0].credssp_done), (0, false));

    // PKI: A presents a certificate the authority issued for B.
    let ca = TargetCa::new("farm").unwrap();
    let issue = |n: &str| {
        Arc::new(
            ca.issue(KeyKind::EcdsaP256, &[n], Some(Usage::ServerAuth))
                .unwrap(),
        )
    };
    for (presented, expected) in [(B, Err("RDP-E001")), (A, Ok(()))] {
        let setup = Setup::with(
            [issue(BROKER), issue(presented), issue(B)],
            Validation::Pki(vec![ca.anchor()]),
            vec![redirecting(vec![to(A, 1)])],
            idle(),
            idle(),
        );
        let mut farm = setup.farm(&[A]);
        farm.members[0].certificate_sha256 = None;
        let connected = setup.connect(Some(farm), None).await;
        assert_eq!(
            connected.as_ref().map(|_| ()).map_err(RdpError::code),
            expected
        );
        if let Ok(connection) = connected {
            connection.close().await;
        }
        let [_, a, _] = setup.join();
        assert_eq!(a[0].credssp_done, expected.is_ok());
    }
}

/// Pinned mode: a member without a fingerprint refuses the session before
/// the broker is contacted.
#[tokio::test]
async fn a_member_without_fingerprint_is_refused_at_once() {
    let setup = Setup::new(vec![redirecting(vec![to(A, 1)])], idle(), idle());
    let mut farm = setup.farm(&[A, B]);
    farm.members[1].certificate_sha256 = None;
    assert_eq!(setup.refused(Some(farm)).await, "RDP-E017");
    assert_eq!(setup.join()[0].len(), 0);
}

/// Restricted Admin holds on every host: a member that does not announce it
/// is refused, without falling back to a delegation.
#[tokio::test]
async fn restricted_admin_is_required_of_the_member_too() {
    let without = Options {
        restricted_admin: false,
        ..serving(Script::WaitClient)
    };
    let setup = Setup::new(vec![redirecting(vec![to(A, 1)])], vec![without], idle());
    assert_eq!(setup.refused(Some(setup.farm(&[A]))).await, "RDP-E008");
    let [_, a, _] = setup.join();
    assert_eq!(a[0].credssp_bytes, 0);
}

/// Hosts that send the session to each other: cut at the first repeated
/// redirection, or at the bound when each one looks new.
#[tokio::test]
async fn a_loop_is_cut() {
    let setup = Setup::new(
        vec![redirecting(vec![to(A, 1)])],
        vec![redirecting(vec![to(B, 2)])],
        vec![redirecting(vec![to(A, 1)])],
    );
    assert_eq!(setup.refused(Some(setup.farm(&[A, B]))).await, "RDP-E038");
    let [broker, a, b] = setup.join();
    assert_eq!((broker.len(), a.len(), b.len()), (1, 1, 1));

    let setup = Setup::new(
        vec![redirecting(vec![to(A, 1)])],
        vec![redirecting(vec![to(B, 2)]), redirecting(vec![to(B, 4)])],
        vec![redirecting(vec![to(A, 3)])],
    );
    assert_eq!(setup.refused(Some(setup.farm(&[A, B]))).await, "RDP-E038");
    let [broker, a, b] = setup.join();
    // Three redirections followed, the fourth refused.
    assert_eq!((broker.len(), a.len(), b.len()), (1, 2, 1));
}

/// A target that designates itself: refused if it is not a member; joined
/// again if it is (a host of the farm that holds the session), once.
#[tokio::test]
async fn a_target_may_redirect_to_itself_once() {
    let itself = || redirecting(vec![to(BROKER, 5)]);
    let setup = Setup::new(vec![itself()], idle(), idle());
    assert_eq!(setup.refused(Some(setup.farm(&[A]))).await, "RDP-E036");
    assert_eq!(setup.join()[0].len(), 1);

    let setup = Setup::new(vec![itself()], idle(), idle());
    let farm = Some(setup.farm(&[BROKER, A]));
    assert_eq!(setup.refused(farm).await, "RDP-E038");
    assert_eq!(setup.join()[0].len(), 2);

    let setup = Setup::new(vec![itself(), serving(Script::WaitClient)], idle(), idle());
    let connection = setup
        .connect(Some(setup.farm(&[BROKER, A])), None)
        .await
        .unwrap();
    assert_eq!(connection.report().redirected_to, [BROKER]);
    connection.close().await;
    let [broker, ..] = setup.join();
    assert_eq!(broker[1].cluster, Some((SUPPORTED | SESSION_VALID, 5)));
}

/// The routing tokens: the one of the inventory names the collection to the
/// broker; the one of a PDU without address goes back to the same server
/// (a load balancer), where the certificate of the member is required.
#[tokio::test]
async fn routing_tokens_are_presented() {
    let id = |n: &str| Arc::new(self_signed(KeyKind::EcdsaP256, n).unwrap());
    let routed = ServerRedirectionPdu {
        session_id: 4,
        target_fqdn: Some(A.into()),
        load_balance_info: Some(b"Cookie: msts=33554559.15629.0000\r\n".to_vec()),
        ..ServerRedirectionPdu::default()
    };
    // Behind the balancer, A answers; then another host does.
    for reaches_a in [true, false] {
        let (a, other) = (id(A), id(BROKER));
        let front = if reaches_a { a.clone() } else { other };
        let setup = Setup::with(
            [front, a, id(B)],
            Validation::Pinned,
            vec![
                redirecting(vec![routed.clone()]),
                serving(Script::WaitClient),
            ],
            idle(),
            idle(),
        );
        let mut farm = setup.farm(&[A]);
        farm.load_balance_info = Some("Cookie: msts=collection".into());
        let connected = setup.connect(Some(farm), None).await;
        if reaches_a {
            let connection = connected.unwrap();
            assert_eq!(connection.report().redirected_to, [A]);
            connection.close().await;
        } else {
            assert_eq!(connected.unwrap_err().code(), "RDP-E001");
        }
        let [broker, a, _] = setup.join();
        assert_eq!((broker.len(), a.len()), (2, 0));
        let line = |s: &Seen| {
            let text = String::from_utf8_lossy(&s.connection_request[11..]).into_owned();
            text.split("\r\n").next().unwrap().to_owned()
        };
        assert_eq!(line(&broker[0]), "Cookie: msts=collection");
        assert_eq!(line(&broker[1]), "Cookie: msts=33554559.15629.0000");
        assert_eq!(broker[1].credssp_done, reaches_a);
        if reaches_a {
            assert_eq!(broker[1].cluster, Some((SUPPORTED | SESSION_VALID, 4)));
        }
    }
}

/// ADR-0026 on every host: the disconnected session the broker leads to is
/// logged off and never joined; a session another connection holds refuses.
#[tokio::test]
async fn the_sessions_of_the_member_are_logged_off_first() {
    let scripts = || (vec![redirecting(vec![to(A, 7)])], idle(), idle());
    let (broker, a, b) = scripts();
    let setup = Setup::new(broker, a, b);
    setup.sessions.add(A, 7, SessionState::Disconnected);
    setup.sessions.add(B, 7, SessionState::Disconnected);
    let connection = setup
        .connect(Some(setup.farm(&[A, B])), None)
        .await
        .unwrap();
    assert_eq!(connection.report().sessions_logged_off, [7]);
    assert_eq!(setup.sessions.logged_off(), [(address_of(A).unwrap(), 7)]);
    connection.close().await;
    let [_, a, _] = setup.join();
    assert_eq!(a[0].cluster, Some((SUPPORTED, 0)));

    let (broker, a, b) = scripts();
    let setup = Setup::new(broker, a, b);
    setup.sessions.add(A, 7, SessionState::Active);
    assert_eq!(setup.refused(Some(setup.farm(&[A]))).await, "RDP-E018");
    assert_eq!(setup.join()[1].len(), 0);
}

/// An informational PDU changes nothing, with or without a farm.
#[tokio::test]
async fn an_informational_redirection_is_ignored() {
    for farm in [false, true] {
        let mut pdu = to(A, 1);
        pdu.flags = ServerRedirectionFlags::NO_REDIRECT;
        let setup = Setup::new(vec![redirecting(vec![pdu])], idle(), idle());
        let farm = farm.then(|| setup.farm(&[A]));
        let connection = setup.connect(farm, None).await.unwrap();
        assert_eq!(connection.report().redirected_to, Vec::<String>::new());
        connection.close().await;
        let [broker, a, _] = setup.join();
        assert!(broker[0].accepted || broker[0].error.is_none());
        assert_eq!(a.len(), 0);
    }
}

/// One delay for the whole opening: a member that never answers does not
/// get one of its own.
#[tokio::test]
async fn the_delay_covers_every_connection() {
    let (port, [l0, silent, l2]) = listeners();
    let id = |n: &str| Arc::new(self_signed(KeyKind::EcdsaP256, n).unwrap());
    let setup = Setup {
        port,
        broker: Host::start(l0, id(BROKER), vec![redirecting(vec![to(A, 1)])]),
        a: Host::start(TcpListener::bind("127.0.0.1:0").unwrap(), id(A), idle()),
        b: Host::start(l2, id(B), idle()),
        validation: Validation::Pinned,
        sessions: Sessions::default(),
        key: HmacKey::generate().unwrap(),
    };
    let pinned = scope(port).pin(BROKER, port).await.unwrap();
    let params = TargetParams {
        session: RdpSessionParams {
            account: USER.into(),
            target_name: Some(BROKER.into()),
            certificate_sha256: Some(to_hex(&setup.broker.identity.fingerprint())),
            mode: RdpMode::RestrictedAdmin,
            width: 1280,
            height: 720,
            profile: None,
            farm: Some(setup.farm(&[A])),
            laps: false,
            remote_app: None,
            target_ends_sessions: false,
        },
        keyboard: KeyboardLayout::UNSPECIFIED,
        label: "admin@farm".into(),
        graphics: None,
        entra: None,
    };
    let started = std::time::Instant::now();
    let error = setup
        .driver()
        .connect(&pinned, params, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(error, RdpError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(silent);
    assert_eq!(setup.join()[0].len(), 1);
}
