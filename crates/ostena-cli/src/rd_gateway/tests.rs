#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::sync::atomic::{AtomicUsize, Ordering};

use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::native::{NativeVersions, native_listener_config};
use ostena_crypto::tls::target::{TargetTrust, vnc_client_config};
use ostena_tsgu::client::{self, FromGateway};
use ostena_tsgu::packet::{Packet, auth, decode, hresult};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as ClientTls;
use tokio_rustls::rustls::pki_types::ServerName;

use super::*;

const NAME: &str = "rdg.corp.example.test";
const GRANT: &str = "the-grant-of-the-rdp-file";
const PORTAL: Uuid = Uuid::from_bytes([7; 16]);
const NOTICE: &str = "Mention d'information\nNotice";

fn config(extra: &str) -> AgentRdGatewayConfig {
    let text =
        format!("listen = [\"127.0.0.1:0\"]\nnames = [\"{NAME}\"]\nlogin_grace_secs = 5\n{extra}");
    toml::from_str(&text).unwrap()
}

#[test]
fn the_settings_follow_the_section() {
    let s = settings(&config("basic = true\nmax_parked = 3\n"));
    assert!(s.policy.websocket && s.policy.basic);
    assert_eq!((s.login_grace, s.max_parked), (Duration::from_secs(5), 3));
    let s = settings(&config("websocket = false\n"));
    assert!(!s.policy.websocket && !s.policy.basic);
}

#[test]
fn redirections_follow_the_rights() {
    assert_eq!(redirect_flags(Rights::NONE), redirect::DISABLE_ALL);
    let clipboard = redirect_flags(Rights::CLIPBOARD_FROM_TARGET);
    assert_eq!(clipboard & redirect::DISABLE_CLIPBOARD, 0);
    assert_ne!(clipboard & redirect::DISABLE_DRIVE, 0);
    let drives = redirect_flags(Rights::DRIVE_REDIRECTION);
    assert_eq!(drives & redirect::DISABLE_DRIVE, 0);
    assert_ne!(drives & redirect::DISABLE_CLIPBOARD, 0);
}

proptest! {
    /// Printers, ports and devices are never offered, nothing is ever
    /// enabled wholesale.
    #[test]
    fn prop_printers_ports_and_devices_never(bits in any::<u32>()) {
        let rights = Rights::from_bits(bits & 0x7ff).unwrap_or(Rights::NONE);
        let flags = redirect_flags(rights);
        prop_assert_eq!(flags & redirect::ENABLE_ALL, 0);
        let never = redirect::DISABLE_PRINTER | redirect::DISABLE_PORT | redirect::DISABLE_PNP;
        prop_assert!(flags == redirect::DISABLE_ALL || flags & never == never);
    }
}

#[test]
fn the_admission_bounds_the_total_and_each_source() {
    let admission = Admission::new(3, 2);
    let a: IpAddr = [192, 0, 2, 1].into();
    let b: IpAddr = [192, 0, 2, 2].into();
    let first = admission.admit(a);
    let second = admission.admit(a);
    assert!(first.is_some() && second.is_some());
    assert!(admission.admit(a).is_none());
    let third = admission.admit(b);
    assert!(third.is_some());
    assert!(admission.admit(b).is_none());
    drop(first);
    assert!(admission.admit(a).is_some());
    drop((second, third));
    assert_eq!(admission.held(), 0);
}

#[test]
fn the_binding_names_the_portal_session_and_the_account() {
    let portal = [7; 16];
    let binding = Binding::of(portal, "CORP\\adm");
    assert!(check_binding(binding, portal, "CORP\\adm").is_ok());
    let e = check_binding(binding, portal, "CORP\\other").unwrap_err();
    assert_eq!(e.code(), "TSG-E004");
    assert!(check_binding(binding, [8; 16], "CORP\\adm").is_err());
}

/// A core that knows one grant, and counts the sessions reported closed.
#[derive(Default)]
struct FakeCore {
    closed: AtomicUsize,
}

impl Core for FakeCore {
    type Opened = u32;

    fn open<'a>(
        &'a self,
        grant: &'a SecretString,
    ) -> BoxFuture<'a, Result<(u32, Admitted), TsgError>> {
        Box::pin(async move {
            // SECRET-EXPOSURE: test core compares the grant.
            #[expect(clippy::disallowed_methods)]
            let good = grant.expose_secret() == GRANT;
            if !good {
                return Err(grant_refused("GRT-E003", "signature invalide"));
            }
            Ok((
                42,
                Admitted {
                    label: "session-42".into(),
                    rights: Rights::NONE,
                    account: "CORP\\adm".into(),
                    target_name: Some("srv01.corp.example.test".into()),
                    login_session: PORTAL,
                },
            ))
        })
    }

    fn closed(&self, opened: &u32, _reason: String) -> BoxFuture<'static, ()> {
        assert_eq!(*opened, 42);
        self.closed.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// A native server that echoes in upper case, and keeps the channels.
#[derive(Clone, Default)]
struct Echo {
    channels: Arc<Mutex<Vec<Channel>>>,
}

impl Inner<u32> for Echo {
    fn run(&self, opened: u32, channel: Channel, stream: DuplexStream) -> BoxFuture<'static, ()> {
        assert_eq!(opened, 42);
        self.channels.lock().unwrap().push(channel);
        Box::pin(async move {
            let (mut r, mut w) = tokio::io::split(stream);
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = r.read(&mut buf).await {
                buf[..n].make_ascii_uppercase();
                if w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        })
    }
}

struct Running {
    addr: SocketAddr,
    connector: TlsConnector,
    core: Arc<FakeCore>,
    echo: Echo,
    admission: Arc<Admission>,
    revocations: broadcast::Sender<Uuid>,
}

async fn start(extra: &str) -> Running {
    let pki = TestPki::new("rd-gateway").unwrap();
    let identity = pki.server(&[NAME]).unwrap();
    let pin = ostena_crypto::tls::fingerprint(identity.certificate());
    let tls = native_listener_config(&identity, NativeVersions::Tls13).unwrap();
    let (client, _) = vnc_client_config(&TargetTrust::Pinned(pin)).unwrap();
    let core = Arc::new(FakeCore::default());
    let echo = Echo::default();
    let config = config(extra);
    let admission = Admission::new(4, 2);
    let (revocations, revoked) = broadcast::channel(4);
    let (_, notice) = watch::channel(Some(Arc::from(NOTICE)));
    let gateway = Arc::new(RdGateway::new(
        core.clone(),
        echo.clone(),
        CoreSide {
            notice,
            revocations: revoked,
        },
        &config,
        admission.clone(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener, Arc::new(move || Some(tls.clone()))));
    Running {
        addr,
        connector: TlsConnector::from(client),
        core,
        echo,
        admission,
        revocations,
    }
}

type Client = (
    ReadHalf<ClientTls<TcpStream>>,
    WriteHalf<ClientTls<TcpStream>>,
);

async fn connect(running: &Running) -> Client {
    let tcp = TcpStream::connect(running.addr).await.unwrap();
    let tls = running
        .connector
        .connect(ServerName::try_from(NAME).unwrap(), tcp)
        .await
        .unwrap();
    tokio::io::split(tls)
}

async fn read_packets(
    r: &mut ReadHalf<ClientTls<TcpStream>>,
    from: &mut FromGateway,
    want: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(p) = from.next_raw() {
            out.push(p);
        }
        if out.len() >= want {
            return out;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut buf))
            .await
            .expect("the gateway answers")
            .unwrap_or(0);
        if n == 0 {
            return out;
        }
        from.feed(&buf[..n]);
    }
}

async fn send(w: &mut WriteHalf<ClientTls<TcpStream>>, packet: &[u8]) {
    w.write_all(&client::ws_frame(packet)).await.unwrap();
}

/// Up to the tunnel authenticated with `grant`.
async fn tunnel(running: &Running, grant: &str) -> (Client, FromGateway, Vec<Vec<u8>>) {
    let (mut r, mut w) = connect(running).await;
    w.write_all(&client::websocket_request(&[])).await.unwrap();
    let mut from = FromGateway::new(true);
    send(&mut w, &client::handshake(auth::PAA)).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert_eq!(from.status(), Some(101));
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::HandshakeResponse { error: 0, .. }
    ));
    send(&mut w, &client::tunnel_create(Some(grant))).await;
    send(&mut w, &client::tunnel_auth("POSTE-01")).await;
    let got = read_packets(&mut r, &mut from, 2).await;
    ((r, w), from, got)
}

#[tokio::test]
async fn a_channel_reaches_the_native_server_in_memory() {
    let running = start("").await;
    let ((mut r, mut w), mut from, got) = tunnel(&running, GRANT).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::TunnelResponse { status: 0, .. }
    ));
    assert!(matches!(
        decode(&got[1]).unwrap(),
        Packet::TunnelAuthResponse { error: 0, redirect: Some(r), .. } if r == redirect::DISABLE_ALL
    ));
    // Authenticated: out of the bounds of the connections not yet.
    assert_eq!(running.admission.held(), 0);
    send(&mut w, &client::channel_create(NAME, 3389)).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::ChannelResponse { error: 0, .. }
    ));
    send(&mut w, &client::data(b"x224")).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(decode(&got[0]).unwrap(), Packet::Data(b"X224")));
    let channel = running.echo.channels.lock().unwrap()[0].clone();
    assert_eq!(channel.resource, NAME);
    assert_eq!(channel.client_name, "POSTE-01");
    assert_eq!(channel.admitted.account, "CORP\\adm");
    assert!(channel.peer.ip().is_loopback());
    send(&mut w, &client::close_channel()).await;
    let _ = read_packets(&mut r, &mut from, 1).await;
    // Handed to the native server: never reported closed here.
    assert_eq!(running.core.closed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_refused_grant_opens_nothing() {
    let running = start("").await;
    let (_, _, got) = tunnel(&running, "not-the-grant").await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::TunnelResponse { status, .. } if status != hresult::S_OK
    ));
    assert!(running.echo.channels.lock().unwrap().is_empty());
    assert_eq!(running.core.closed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn another_resource_is_refused_and_the_session_reported_closed() {
    let running = start("").await;
    let ((mut r, mut w), mut from, _) = tunnel(&running, GRANT).await;
    send(
        &mut w,
        &client::channel_create("elsewhere.corp.example.test", 3389),
    )
    .await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::ChannelResponse { error, .. } if error == hresult::E_PROXY_RAP_ACCESSDENIED
    ));
    drop((r, w));
    tokio::time::timeout(Duration::from_secs(5), async {
        while running.core.closed.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session is reported closed");
    assert!(running.echo.channels.lock().unwrap().is_empty());
}

/// The notice pushed by the core reaches a client that shows consent
/// messages, before any channel; the longest one fits.
#[tokio::test]
async fn the_notice_is_the_consent_message() {
    use ostena_common::config::notice::BANNER_MAX_BYTES;
    use ostena_tsgu::packet::{MAX_CONSENT, caps};
    // Every line feed becomes CRLF; then the terminating zero.
    const { assert!(2 * (2 * BANNER_MAX_BYTES + 1) <= MAX_CONSENT) };

    let running = start("").await;
    let (mut r, mut w) = connect(&running).await;
    w.write_all(&client::websocket_request(&[])).await.unwrap();
    let mut from = FromGateway::new(true);
    send(&mut w, &client::handshake(auth::PAA)).await;
    let create = client::tunnel_create_with(caps::MESSAGING_CONSENT_SIGN, Some(GRANT));
    send(&mut w, &create).await;
    let got = read_packets(&mut r, &mut from, 2).await;
    assert!(matches!(
        decode(&got[1]).unwrap(),
        Packet::TunnelResponse { status: 0, consent: Some(text), .. }
            if text == "Mention d'information\r\nNotice"
    ));
    assert!(running.echo.channels.lock().unwrap().is_empty());
}

/// A portal session revoked while its user reads the notice opens no
/// channel; the revocation of another one changes nothing.
#[tokio::test]
async fn a_session_revoked_before_its_channel_is_refused() {
    for (revoked, open) in [(Uuid::from_bytes([8; 16]), true), (PORTAL, false)] {
        let running = start("").await;
        let ((mut r, mut w), mut from, _) = tunnel(&running, GRANT).await;
        running.revocations.send(revoked).unwrap();
        send(&mut w, &client::channel_create(NAME, 3389)).await;
        let got = read_packets(&mut r, &mut from, 1).await;
        let Packet::ChannelResponse { error, .. } = decode(&got[0]).unwrap() else {
            panic!("channel response expected");
        };
        assert_eq!(error == hresult::S_OK, open);
        assert_eq!(
            running.echo.channels.lock().unwrap().len(),
            usize::from(open)
        );
    }
}

#[tokio::test]
async fn the_target_of_the_grant_is_a_resource_too() {
    let running = start("").await;
    let ((mut r, mut w), mut from, _) = tunnel(&running, GRANT).await;
    send(
        &mut w,
        &client::channel_create("SRV01.corp.example.test.", 3389),
    )
    .await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::ChannelResponse { error: 0, .. }
    ));
}

fn resident_bytes() -> u64 {
    ostena_platform::memory::resident_bytes().unwrap_or(0)
}

/// Memory per established tunnel, measured on demand (Linux):
///
/// ```text
/// cargo test --release -p ostena-cli --bin ostena -- --ignored --nocapture memory_per_tunnel
/// ```
///
/// Both ends run in this process (the test client and its TLS too): the
/// figure is an upper bound of the gateway side. The native RDP session
/// behind the channel is measured by `ostena-rdp` (`tests/footprint.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measure on demand"]
#[allow(clippy::print_stdout, reason = "the result is printed")]
async fn memory_per_tunnel() {
    const TUNNELS: usize = 50;
    let running = start("").await;
    let chunk = vec![b'a'; ostena_tsgu::serve::READ_CHUNK];
    // One tunnel first: the code and the allocator warmed up.
    let mut held = Vec::with_capacity(TUNNELS + 1);
    let open = async |held: &mut Vec<_>| {
        let ((mut r, mut w), mut from, _) = tunnel(&running, GRANT).await;
        send(&mut w, &client::channel_create(NAME, 3389)).await;
        let _ = read_packets(&mut r, &mut from, 1).await;
        // 256 KiB each way through the channel.
        for _ in 0..16 {
            send(&mut w, &client::data(&chunk)).await;
            let _ = read_packets(&mut r, &mut from, 1).await;
        }
        held.push((r, w, from));
    };
    open(&mut held).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = resident_bytes();
    for _ in 0..TUNNELS {
        open(&mut held).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after = resident_bytes();
    let per_tunnel = after.saturating_sub(before) / TUNNELS as u64;
    println!(
        "FOOTPRINT tunnels={TUNNELS} resident_before={before} resident_after={after} \
         per_tunnel_bytes={per_tunnel} (gateway and test client together)"
    );
    assert!(before > 0, "resident memory readable (Linux)");
    drop(held);
}
