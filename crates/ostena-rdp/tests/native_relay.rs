//! The relay of the native server end to end (ADR-0028 section 4): a native
//! client (played by the session loop of the driver, as a browser bridge
//! would drive it) goes through the accept sequence of the direct door, the
//! agent opens the graphics channel towards it, opens the session towards
//! the test target with the EGFX versions of the client only, and relays:
//! the ZGFX segments of the target as they came (the client decompresses
//! them with its own history), its frame acknowledgements back to the
//! target, its fast-path inputs encoded again.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::too_many_lines,
    reason = "test helpers outside #[test] functions"
)]

mod support;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::DesktopSize;
use ironrdp_core::{decode, encode_vec};
use ironrdp_egfx::pdu::{CapabilitySet, GfxPdu};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_crypto::tls::target::TargetTrust;
use ostena_frame::{DecoderCapabilities, GraphicsAck, GraphicsKind};
use ostena_grant::Rights;
use ostena_rdp::RdpError;
use ostena_rdp::connect::{ConnectParams, establish};
use ostena_rdp::credssp::{Authentication, Mechanism};
use ostena_rdp::egfx::Egfx;
use ostena_rdp::keyboard::KeyboardLayout;
use ostena_rdp::server::accept::{GrantCheck, ListenerSettings, accept, accept_inner};
use ostena_rdp::server::admission::{Admission, AdmissionBounds};
use ostena_rdp::server::login::{self, DirectLogin};
use ostena_rdp::server::pending::PendingGrants;
use ostena_rdp::server::relay::{NativeClient, RelayCause, RelayLink};
use ostena_rdp::session::{BrowserLink, SessionEnd, SessionLoop};
use ostena_rdp::transport::Transport;
use support::{ECHO_DESKTOP, GRAPHICS_FRAMES, Options, PASSWORD, Script, Target, USER};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

const NAME: &str = "gw01.corp.example.test";
const GRANT: &str = "v2.test-grant-of-the-direct-door.signature";
const LOGIN: &str = "CORP\\admin#srv01";
/// Keyboard layout of the native client.
const JAPANESE: u32 = 0x0411;

struct Accept;

impl GrantCheck for Accept {
    type Verified = ();

    fn verify<'a>(
        &'a self,
        _login: &'a DirectLogin,
        _grant: &'a SecretString,
        _client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<(), RdpError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

fn target_params(target: &Target, desktop: (u16, u16), keyboard: KeyboardLayout) -> ConnectParams {
    ConnectParams {
        server_name: "target.example.test".into(),
        trust: TargetTrust::Pinned(target.fingerprint()),
        auth: Authentication {
            username: USER.into(),
            password: SecretString::from(PASSWORD.to_owned()),
            spn: "TERMSRV/target.example.test".into(),
            mechanism: Mechanism::Ntlm,
            restricted_admin: false,
            workstation: "OST-AGENT".into(),
        }
        .into(),
        desktop: DesktopSize {
            width: desktop.0,
            height: desktop.1,
        },
        keyboard,
        client_name: "OST-0123456789".into(),
        hardware_id: [1, 2, 3, 4],
        profile: None,
        licenses: ostena_rdp::license::Licenses::new(None),
        label: "admin@target".into(),
        graphics: true,
        clipboard: false,
        drives: false,
        remote_app: None,
    }
}

/// The agent: accepts the native client, opens the target, relays.
async fn agent(
    listener: TcpListener,
    settings: ListenerSettings,
    pending: Arc<PendingGrants>,
    target: Arc<Target>,
    desktop: (u16, u16),
) -> (ostena_rdp::server::relay::RelayEnd, SessionEnd, Vec<u32>) {
    let admission = Admission::new(AdmissionBounds {
        max_unauthenticated: 4,
        max_unauthenticated_per_source: 2,
    });
    let (tcp, peer) = listener.accept().await.unwrap();
    let slot = admission.admit(peer.ip()).unwrap();
    // Without a pending grant: the connection a gateway tunnel carries.
    let accepted = if pending.is_empty() {
        accept_inner(
            Transport::new(tcp),
            &settings,
            login::parse(LOGIN, None).unwrap(),
            (),
            Rights::NONE,
        )
        .await
    } else {
        accept(tcp, slot, &settings, &pending, &Accept).await
    }
    .unwrap();
    let keyboard = KeyboardLayout::from_native(accepted.client.keyboard_layout);
    let client = NativeClient::open(accepted.transport, &accepted.result)
        .await
        .unwrap();
    assert_eq!(client.desktop(), desktop);
    let (decoder, avc444, native) = client.graphics().unwrap();
    assert!(native.graphics);
    let offered: Vec<u32> = client
        .profile()
        .unwrap()
        .offered()
        .unwrap()
        .iter()
        .map(|s| s.version().0)
        .collect();
    let established = establish(
        target.addr,
        target_params(&target, client.desktop(), keyboard),
    )
    .await
    .unwrap();
    let mut egfx = Egfx::new(decoder, avc444);
    egfx.restrict(native.versions.clone());
    let (to_client, relayed) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let (inputs_tx, inputs) = mpsc::channel(16);
    let session = SessionLoop::new(established.transport, established.result)
        .with_native_graphics(
            egfx,
            BrowserLink {
                to_browser: to_client,
                acks,
                clipboard: None,
                drives: None,
            },
            native.graphics,
            native.pointer_cache,
        )
        .unwrap();
    let (_stop, stop_rx) = watch::channel(false);
    let looped = tokio::spawn(session.run(inputs, stop_rx, None));
    let end = client
        .relay(RelayLink {
            relayed,
            acks: acks_tx,
            inputs: inputs_tx,
            clipboard: None,
            drives: None,
        })
        .await;
    let (session_end, _) = looped.await.unwrap();
    (end, session_end, offered)
}

#[tokio::test]
async fn the_graphics_of_the_target_reach_the_native_client_as_they_came() {
    let target = Arc::new(Target::start(Options {
        script: Script::Graphics,
        ..Options::default()
    }));
    let pki = TestPki::new("native").unwrap();
    let identity = pki.server(&[NAME]).unwrap();
    let fingerprint = ostena_crypto::tls::fingerprint(identity.certificate());
    let settings = ListenerSettings {
        tls: native_listener_config(&identity, NativeVersions::Tls13).unwrap(),
        public_key: listener_public_key(&identity).unwrap(),
        login_grace: Duration::from_secs(10),
    };
    let pending = Arc::new(PendingGrants::new());
    pending
        .push(
            login::parse(LOGIN, None).unwrap().key(),
            SecretString::from(GRANT.to_owned()),
            Duration::from_secs(60),
            Instant::now(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let agent = tokio::spawn(agent(
        listener,
        settings,
        pending,
        target.clone(),
        (1600, 900),
    ));

    // The native client: the grant as password, the graphics channel taken,
    // AVC420 decoded (it advertises 8.1 with AVC420, and 8.0).
    let established = establish(
        addr,
        ConnectParams {
            server_name: NAME.into(),
            trust: TargetTrust::Pinned(fingerprint),
            auth: Authentication {
                username: LOGIN.into(),
                password: SecretString::from(GRANT.to_owned()),
                spn: format!("TERMSRV/{NAME}"),
                mechanism: Mechanism::Ntlm,
                restricted_admin: false,
                workstation: "ADMIN-WS".into(),
            }
            .into(),
            desktop: DesktopSize {
                width: 1600,
                height: 900,
            },
            // A layout the portal does not offer: the native client knows its own.
            keyboard: KeyboardLayout::from_native(JAPANESE),
            client_name: "ADMIN-WS".into(),
            hardware_id: [5, 6, 7, 8],
            profile: None,
            licenses: ostena_rdp::license::Licenses::new(None),
            label: "native".into(),
            graphics: true,
            clipboard: false,
            drives: false,
            remote_app: None,
        },
    )
    .await
    .unwrap();
    let (to_viewer, mut viewer) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let (inputs_tx, inputs) = mpsc::channel(16);
    let client = SessionLoop::new(established.transport, established.result)
        .with_graphics(
            Egfx::new(
                DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES),
                false,
            ),
            BrowserLink {
                to_browser: to_viewer,
                acks,
                clipboard: None,
                drives: None,
            },
        )
        .unwrap();
    let (_stop, stop_rx) = watch::channel(false);
    let client = tokio::spawn(client.run(inputs, stop_rx, None));

    let pdus = |data: &[u8]| {
        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
            out.push(decode::<GfxPdu>(&rest[..len]).unwrap());
            rest = &rest[len..];
        }
        out
    };
    let next = async |viewer: &mut mpsc::Receiver<ostena_rdp::pipeline::Relayed>| {
        tokio::time::timeout(Duration::from_secs(20), viewer.recv())
            .await
            .expect("graphics within 20 s")
            .expect("graphics")
    };
    // The confirmation of the target and its surface, decompressed by the
    // client with the history the target compressed with.
    let first = next(&mut viewer).await;
    assert_eq!(first.kind, GraphicsKind::Egfx);
    let first = pdus(&first.data);
    let GfxPdu::CapabilitiesConfirm(ref confirm) = first[0] else {
        panic!("confirmation expected: {first:?}");
    };
    assert!(matches!(
        confirm.0.parsed().unwrap(),
        Some(CapabilitySet::V8_1 { .. })
    ));
    assert!(matches!(first[1], GfxPdu::CreateSurface(_)));
    // A key, in fast-path, as the client writes it.
    let key = FastPathInput::new(vec![FastPathInputEvent::KeyboardEvent(
        KeyboardFlags::empty(),
        0x1E,
    )])
    .unwrap();
    inputs_tx.send(encode_vec(&key).unwrap()).await.unwrap();
    for frame in 1..=GRAPHICS_FRAMES {
        let message = pdus(&next(&mut viewer).await.data);
        assert!(matches!(message[0], GfxPdu::StartFrame(ref s) if s.frame_id == frame));
        assert!(matches!(message[1], GfxPdu::WireToSurface1(_)));
        assert!(matches!(message[2], GfxPdu::EndFrame(ref e) if e.frame_id == frame));
        acks_tx
            .send(GraphicsAck::Frame {
                frame_id: frame,
                queue_depth: 0,
                total_decoded: frame,
            })
            .await
            .unwrap();
    }

    // The target logs off: the session ends, the relay disconnects the
    // client.
    let (end, session_end, offered) = tokio::time::timeout(Duration::from_secs(20), agent)
        .await
        .expect("agent within 20 s")
        .unwrap();
    assert_eq!(session_end, SessionEnd::Closed);
    assert_eq!(end.cause, RelayCause::SessionEnded);
    assert_eq!(end.error, None);
    assert_eq!(end.relayed, u64::from(GRAPHICS_FRAMES) + 1);
    assert_eq!(end.acks, u64::from(GRAPHICS_FRAMES));
    assert!(end.inputs >= 1);
    // The target was offered only what the client advertised.
    assert_eq!(offered, [0x8_0105, 0x8_0004]);
    let (client_end, _) = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .expect("client within 10 s")
        .unwrap();
    assert_eq!(client_end, SessionEnd::Closed);

    let target = Arc::try_unwrap(target).ok().expect("one owner left");
    let seen = target.join();
    assert_eq!(seen.error, None);
    // The layout of the native client, announced to the target.
    assert_eq!(seen.keyboard_layout, JAPANESE);
    assert_eq!(seen.graphics_advertised, [0x8_0105, 0x8_0004]);
    assert_eq!(seen.frame_acks, (1..=GRAPHICS_FRAMES).collect::<Vec<_>>());
    let keys: Vec<FastPathInputEvent> = seen
        .fast_path_inputs
        .iter()
        .flat_map(|f| decode::<FastPathInput>(f).unwrap().input_events().to_vec())
        .collect();
    assert_eq!(
        keys.first(),
        Some(&FastPathInputEvent::KeyboardEvent(
            KeyboardFlags::empty(),
            0x1E
        ))
    );
}

/// `FreeRDP` against the direct door (job `vnc-interop`), up to the desktop
/// of the test target: without a Kerberos ticket it sends NTLM bare,
/// without SPNEGO, as `mstsc` does. Its keys reach the target, and it
/// acknowledges the frames they bring.
#[tokio::test]
async fn freerdp_opens_the_desktop_with_the_grant() {
    freerdp(true).await;
}

/// `FreeRDP` on the connection an RD Gateway tunnel carries: TLS alone, no
/// credentials checked, the user being the one of the tunnel.
#[tokio::test]
async fn freerdp_opens_the_desktop_of_a_gateway_tunnel() {
    freerdp(false).await;
}

/// Skipped without `xfreerdp3`, `xvfb-run` and `xdotool`, unless
/// `OSTENA_REQUIRE_FREERDP` is set.
async fn freerdp(direct: bool) {
    const TOOLS: [&str; 3] = ["xfreerdp3", "xvfb-run", "xdotool"];
    let found = |tool: &str| {
        std::process::Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !TOOLS.into_iter().all(found) {
        assert!(
            std::env::var_os("OSTENA_REQUIRE_FREERDP").is_none(),
            "requis : {TOOLS:?}"
        );
        eprintln!("un outil absent parmi {TOOLS:?} : test sauté");
        return;
    }
    let target = Arc::new(Target::start(Options {
        script: Script::Echo,
        ..Options::default()
    }));
    let pki = TestPki::new("native").unwrap();
    let identity = pki.server(&["localhost"]).unwrap();
    let settings = ListenerSettings {
        tls: native_listener_config(&identity, NativeVersions::Tls13).unwrap(),
        public_key: listener_public_key(&identity).unwrap(),
        login_grace: Duration::from_secs(20),
    };
    let pending = Arc::new(PendingGrants::new());
    if direct {
        pending
            .push(
                login::parse(LOGIN, None).unwrap().key(),
                SecretString::from(GRANT.to_owned()),
                Duration::from_secs(60),
                Instant::now(),
            )
            .unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut agent = tokio::spawn(agent(
        listener,
        settings,
        pending,
        target.clone(),
        ECHO_DESKTOP,
    ));

    let dir = std::env::temp_dir().join(format!("ostena-freerdp-{direct}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The certificate of the test is given by its fingerprint.
    let fingerprint: Vec<String> = ostena_crypto::tls::fingerprint(identity.certificate())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let arguments = dir.join("arguments");
    // FreeRDP asks for a name and a password even when nothing reads them.
    let credentials = if direct {
        format!("/u:{LOGIN}\n/p:{GRANT}")
    } else {
        "/sec:tls\n/u:unused\n/p:unused".to_owned()
    };
    std::fs::write(
        &arguments,
        format!(
            "/v:localhost:{port}\n{credentials}\n/size:{}x{}\n/cert:fingerprint:sha256:{}\n",
            ECHO_DESKTOP.0,
            ECHO_DESKTOP.1,
            fingerprint.join(":")
        ),
    )
    .unwrap();
    // Five keys, then the end of the client.
    let script = format!(
        "cd '{0}'; xfreerdp3 /args-from:stdin < arguments > client.log 2>&1 & \
         c=$!; sleep 6; w=$(xdotool search --onlyvisible --class freerdp | tail -n 1); \
         xdotool windowfocus $w; xdotool type --delay 200 azert; sleep 2; kill $c; wait $c",
        dir.display()
    );
    let home = dir.clone();
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new("xvfb-run")
            .args(["-a", "-s", "-screen 0 1400x900x24", "sh", "-c", &script])
            .env("HOME", home)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
    })
    .await
    .unwrap();
    let log = std::fs::read_to_string(dir.join("client.log")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let ended = tokio::time::timeout(Duration::from_secs(10), &mut agent).await;
    agent.abort();
    let Ok(Ok((end, session, offered))) = ended else {
        panic!("session jamais ouverte ou jamais finie ({status:?})\nxfreerdp3 : {log}");
    };
    let seen = Arc::try_unwrap(target).ok().expect("one owner left").join();
    eprintln!("cible : {:?} ; session : {session:?}", seen.error);
    eprintln!("relais : {end:?} ; versions EGFX : {offered:x?}\nxfreerdp3 : {log}");
    assert!(end.inputs >= 5, "{end:?}");
    assert!(end.relayed >= 6 && end.acks >= 5, "{end:?}");
}
