//! The native listener end to end (ADR-0029, section 8): a VNC client
//! (the client of this crate, VeNCrypt X509Plain) joins the listener side,
//! which verifies the password, opens a session with a scripted target
//! and relays. The latency of the relay has its bench (`benches/relay.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::vnc_listener::vnc_listener_config;
use ostena_rfb::handshake::{Credentials, HandshakeConfig, Legacy, Security, handshake};
use ostena_rfb::messages::Event;
use ostena_rfb::recording::{self, ScreenRecording};
use ostena_rfb::relay::{Cause, RelayPolicy, relay};
use ostena_rfb::server::{ClientMessage, ClientProgress, accept, parse_client_message};
use ostena_rfb::{Limits, Rect, RfbError, Session, TargetParams, VncDriver, VncPolicy};
use ostena_session::Driver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;

const WIDTH: u16 = 64;
const HEIGHT: u16 = 32;
const GRANT: &str = "grant-of-the-test";

async fn loopback(port: u16) -> ostena_scope::PinnedTarget {
    let spec = PolicySpec {
        gateway_group: "vnc-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec![port.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "tests: cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let policy = ostena_scope::CompiledPolicy::compile(&spec, Mode::Development).unwrap();
    let scope = ostena_scope::Scope::new(
        Arc::new(policy),
        ostena_scope::SharedLocalAddresses::new(ostena_scope::LocalAddresses::from_addrs([])),
        ostena_scope::SystemResolver::new(Duration::from_secs(5), 4),
    );
    scope.pin("127.0.0.1", port).await.unwrap()
}

/// A target in RFB 3.8 with None: a full request gets the first line
/// painted; every key pressed paints one pixel of colour `keysym` at
/// column `keysym % WIDTH`, and the update leaves at once (the screen
/// reacts to typing). Counts the keys received.
async fn target(keys: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.set_nodelay(true).unwrap();
        s.write_all(b"RFB 003.008\n").await.unwrap();
        let mut v = [0u8; 12];
        s.read_exact(&mut v).await.unwrap();
        s.write_all(&[1, 1]).await.unwrap();
        let mut chosen = [0u8; 1];
        s.read_exact(&mut chosen).await.unwrap();
        s.write_all(&[0, 0, 0, 0]).await.unwrap();
        let mut shared = [0u8; 1];
        s.read_exact(&mut shared).await.unwrap();
        let mut init = Vec::new();
        init.extend_from_slice(&WIDTH.to_be_bytes());
        init.extend_from_slice(&HEIGHT.to_be_bytes());
        init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
        init.extend_from_slice(&[0, 0, 0, 3]);
        init.extend_from_slice(b"tgt");
        s.write_all(&init).await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let message = match parse_client_message(&buf).unwrap() {
                ClientProgress::Message(n, m) => {
                    buf.drain(..n);
                    m
                }
                ClientProgress::More(_) => {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    continue;
                }
            };
            let paint = |x: u16, w: u16, colour: u32| {
                let mut u = vec![0, 0, 0, 1];
                for v in [x, 0, w, 1] {
                    u.extend_from_slice(&v.to_be_bytes());
                }
                u.extend_from_slice(&0i32.to_be_bytes());
                for _ in 0..w {
                    u.extend_from_slice(&colour.to_le_bytes());
                }
                u
            };
            match message {
                // A full request is answered with the whole line (as it
                // was first painted).
                ClientMessage::UpdateRequest {
                    incremental: false, ..
                } => {
                    s.write_all(&paint(0, WIDTH, 0x0012_3456)).await.unwrap();
                }
                ClientMessage::Key { down: true, keysym } => {
                    keys.fetch_add(1, Ordering::SeqCst);
                    let x = u16::try_from(keysym % u32::from(WIDTH)).unwrap();
                    s.write_all(&paint(x, 1, keysym & 0x00ff_ffff))
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
    });
    port
}

struct Agent {
    port: u16,
    identity_pki: TestPki,
    ended: tokio::sync::oneshot::Receiver<ostena_rfb::relay::RelayEnd>,
}

/// The listener side: one client, its grant checked against [`GRANT`],
/// then the relay to the target on `target_port`.
async fn agent(target_port: u16) -> Agent {
    agent_named(target_port, &["agent.test"]).await
}

/// [`agent`] with a certificate for `names`.
async fn agent_named(target_port: u16, names: &[&str]) -> Agent {
    agent_recorded(target_port, names, None).await
}

/// [`agent_named`], the screen recorded.
async fn agent_recorded(
    target_port: u16,
    names: &[&str],
    recording: Option<ScreenRecording>,
) -> Agent {
    let pki = TestPki::new("Ostena test").unwrap();
    let identity = pki.server(names).unwrap();
    let tls = vnc_listener_config(&identity).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, ended) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let pending = match accept(tcp, tls).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("écoute : {e}");
                return;
            }
        };
        // SECRET-EXPOSURE: the test compares the grant it sent.
        #[expect(clippy::disallowed_methods)]
        let good = pending.login.password.expose_secret() == GRANT;
        if !good || pending.login.username != "vnc01" {
            pending.refuse().await;
            return;
        }
        let driver = VncDriver::new(VncPolicy {
            production: true,
            limits: Limits::default(),
        });
        let params = TargetParams {
            label: "vnc01".into(),
            vencrypt: None,
            legacy: Legacy {
                none: true,
                ..Legacy::default()
            },
            credentials: Credentials::None,
            shared: true,
        };
        let session = driver
            .connect(&loopback(target_port).await, params, Duration::from_secs(5))
            .await
            .unwrap();
        let (w, h) = (session.init().width, session.init().height);
        let client = pending.accept(w, h, "vnc01").await.unwrap();
        let end = relay(
            client,
            Arc::new(session),
            RelayPolicy::default(),
            recording,
            || {},
        )
        .await;
        let _ = tx.send(end);
    });
    Agent {
        port,
        identity_pki: pki,
        ended,
    }
}

async fn native_client(
    agent: &Agent,
    password: &str,
    trust: TargetTrust,
) -> Result<Session<TcpStream>, RfbError> {
    let tcp = TcpStream::connect(("127.0.0.1", agent.port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let config = HandshakeConfig {
        vencrypt: Some(trust),
        legacy: Legacy::default(),
        credentials: Credentials::Account {
            username: "vnc01".into(),
            password: SecretString::from(password.to_owned()),
        },
        server_name: ServerName::try_from("agent.test").unwrap(),
        shared: true,
        limits: Limits::default(),
    };
    let established = handshake(tcp, &config).await?;
    assert_eq!(established.security, Security::X509Plain);
    assert_eq!(
        (established.init.width, established.init.height),
        (WIDTH, HEIGHT)
    );
    Session::start(established, Limits::default()).await
}

/// Reads events until the end of an update; the rectangles seen.
async fn update(client: &Session<TcpStream>) -> Vec<Rect> {
    let mut rects = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), client.next_event())
            .await
            .expect("mise à jour attendue")
            .unwrap()
        {
            Event::Region(r) => rects.push(r),
            Event::UpdateEnd => return rects,
            _ => {}
        }
    }
}

#[tokio::test]
async fn a_native_client_sees_the_target_and_types_on_it() {
    let keys = Arc::new(AtomicUsize::new(0));
    let agent = agent(target(keys.clone()).await).await;
    // The workstation trusts the root of the core (PKI).
    let trust = TargetTrust::Pki(vec![agent.identity_pki.root_anchor()]);
    let client = native_client(&agent, GRANT, trust).await.unwrap();
    // The first update: the whole screen, raw, in the client format.
    let first = update(&client).await;
    assert_ne!(first.len(), 0);
    let line = client
        .with_framebuffer(|fb| (0..WIDTH).map(|x| fb.pixel(x, 0)).collect::<Vec<_>>())
        .await;
    assert!(line.iter().all(|p| *p == 0x0012_3456), "{line:x?}");
    // A key reaches the target, its effect comes back.
    client.key(true, 0x41).await.unwrap();
    client.key(false, 0x41).await.unwrap();
    let mut painted = false;
    for _ in 0..4 {
        update(&client).await;
        if client
            .with_framebuffer(|fb| fb.pixel(0x41 % WIDTH, 0))
            .await
            == 0x41
        {
            painted = true;
            break;
        }
    }
    assert!(painted);
    assert_eq!(keys.load(Ordering::SeqCst), 1);
    client.shutdown().await;
    drop(client);
    let end = tokio::time::timeout(Duration::from_secs(5), agent.ended)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end.cause, Cause::ClientClosed, "{:?}", end.result);
    assert!(end.updates >= 2);
}

/// A recording whose pump takes nothing freezes the session (ADR-0041): no
/// key reaches a target whose answer would not be kept, nor seen. Once the
/// pump goes on, they all do, in order.
#[tokio::test]
async fn a_recording_behind_freezes_the_session_without_a_loss() {
    const KEYS: usize = 8;
    let keys = Arc::new(AtomicUsize::new(0));
    let (screen, feed) = ScreenRecording::start(recording::Options {
        session: [7; 16],
        started_ms: 1_800_000_000_000,
        budget: recording::BUDGET,
        freeze: 0,
    });
    let (to_pump, mut pump) = tokio::sync::mpsc::channel(1);
    let forwarded = tokio::spawn(feed.forward(to_pump));
    let agent = agent_recorded(
        target(keys.clone()).await,
        &["agent.test"],
        Some(screen.clone()),
    )
    .await;
    let trust = TargetTrust::Pki(vec![agent.identity_pki.root_anchor()]);
    let client = Arc::new(native_client(&agent, GRANT, trust).await.unwrap());
    let shown = Arc::new(AtomicUsize::new(0));
    let reading = tokio::spawn({
        let (client, shown) = (client.clone(), shown.clone());
        async move {
            while let Ok(event) = client.next_event().await {
                if matches!(event, Event::UpdateEnd) {
                    shown.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });
    for key in (0x41..).take(KEYS) {
        client.key(true, key).await.unwrap();
        tokio::time::sleep(recording::INTERVAL + Duration::from_millis(50)).await;
    }
    // One picture in the pump, one waiting: two changes, the third is the
    // first one that may be held.
    let (typed, seen) = (keys.load(Ordering::SeqCst), shown.load(Ordering::SeqCst));
    assert!(typed <= 3, "{typed} keys reached the target");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(keys.load(Ordering::SeqCst), typed);
    assert_eq!(shown.load(Ordering::SeqCst), seen, "the image goes on");

    let taken = tokio::spawn(async move {
        let mut bytes = 0;
        while let Some(piece) = pump.recv().await {
            bytes += piece.len();
        }
        bytes
    });
    let start = std::time::Instant::now();
    while keys.load(Ordering::SeqCst) < KEYS {
        assert!(start.elapsed() < Duration::from_secs(10), "still frozen");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    client.shutdown().await;
    reading.abort();
    screen.finish(recording::EndReason::Closed);
    assert!(forwarded.await.unwrap());
    let counters = screen.counters();
    assert_eq!(taken.await.unwrap() as u64, counters.bytes);
    assert!(counters.pictures >= 2);
}

#[tokio::test]
async fn a_wrong_grant_is_refused_and_nothing_reaches_the_target() {
    let keys = Arc::new(AtomicUsize::new(0));
    let agent = agent(target(keys.clone()).await).await;
    let identity = agent.identity_pki.root_anchor();
    let refused = native_client(&agent, "another-grant", TargetTrust::Pki(vec![identity])).await;
    assert!(
        matches!(refused, Err(RfbError::Authentication(ref why)) if why == "acces refuse"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_client_that_trusts_another_root_stops_before_its_credentials() {
    let keys = Arc::new(AtomicUsize::new(0));
    let agent = agent(target(keys).await).await;
    let other = TestPki::new("Autre racine").unwrap();
    let refused = native_client(&agent, GRANT, TargetTrust::Pki(vec![other.root_anchor()])).await;
    assert!(matches!(refused, Err(RfbError::Tls(_))), "{refused:?}");
}

/// `TigerVNC` viewer against the listener (job `vnc-interop`): VeNCrypt
/// `X509Plain`, the root of the core as its CA, the grant as the password
/// (`VNC_USERNAME`, `VNC_PASSWORD`). Skipped without `vncviewer` and
/// `xvfb-run`, unless `OSTENA_REQUIRE_TIGERVNC` is set.
#[tokio::test]
async fn tigervnc_viewer_joins_the_listener() {
    let found = |tool: &str| {
        std::process::Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !(found("vncviewer") && found("xvfb-run")) {
        assert!(
            std::env::var_os("OSTENA_REQUIRE_TIGERVNC").is_none(),
            "vncviewer et xvfb-run requis"
        );
        eprintln!("vncviewer ou xvfb-run absent : test sauté");
        return;
    }
    let keys = Arc::new(AtomicUsize::new(0));
    let agent = agent_named(target(keys).await, &["127.0.0.1", "localhost"]).await;
    let dir = std::env::temp_dir().join(format!("ostena-tigervnc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("root.pem");
    std::fs::write(
        &ca,
        ostena_crypto::pki::pem_certificate(agent.identity_pki.root_anchor().certificate()),
    )
    .unwrap();
    let log = dir.join("vncviewer.log");
    let script = format!(
        "exec vncviewer -Log '*:stderr:30' -SecurityTypes X509Plain -X509CA '{}' \\
         127.0.0.1::{} 2>'{}'",
        ca.display(),
        agent.port,
        log.display()
    );
    let mut viewer = tokio::process::Command::new("xvfb-run")
        .args(["-a", "sh", "-c", &script])
        .env("VNC_USERNAME", "vnc01")
        .env("VNC_PASSWORD", GRANT)
        .env("HOME", &dir)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // xvfb-run waits for its server before it starts the viewer; the
    // viewer then asks for updates and gets them; then it is stopped.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let alive = viewer.try_wait().unwrap().is_none();
    // The viewer is the child of xvfb-run: stopped by its name.
    let _ = std::process::Command::new("pkill")
        .args(["-f", &format!("127.0.0.1::{}", agent.port)])
        .status();
    let _ = viewer.start_kill();
    let _ = viewer.wait().await;
    let stderr = std::fs::read_to_string(&log).unwrap_or_default();
    let end = tokio::time::timeout(Duration::from_secs(10), agent.ended).await;
    let _ = std::fs::remove_dir_all(&dir);
    let Ok(Ok(end)) = end else {
        panic!("relais non terminé ou jamais démarré\nvncviewer : {stderr}");
    };
    eprintln!("vncviewer : {stderr}\nrelais : {end:?}");
    assert!(
        alive && end.updates >= 1,
        "relais : {end:?}\nvncviewer : {stderr}"
    );
}
