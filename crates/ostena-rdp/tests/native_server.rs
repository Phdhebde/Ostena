//! End-to-end tests of the native server of the direct door (ADR-0028):
//! the RDP driver of the agent plays the native client (NTLM, password
//! delegated: what `mstsc` does with `account#target` and the grant), the
//! server runs its accept sequence on the listener profile.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ironrdp_connector::DesktopSize;
use ironrdp_pdu::nego::SecurityProtocol;
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_crypto::tls::target::TargetTrust;
use ostena_rdp::RdpError;
use ostena_rdp::connect::{ConnectParams, establish};
use ostena_rdp::credssp::{Authentication, Mechanism};
use ostena_rdp::server::accept::{Accepted, GrantCheck, ListenerSettings, accept};
use ostena_rdp::server::admission::{Admission, AdmissionBounds};
use ostena_rdp::server::login::{self, DirectLogin};
use ostena_rdp::server::pending::PendingGrants;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "gw01.corp.example.test";
const GRANT: &str = "v2.test-grant-of-the-direct-door.signature";
const USER: &str = "CORP\\admin#srv01";

/// The verification of the grant: accepts [`GRANT`] for `CORP\admin` on
/// `srv01`, counts its calls.
#[derive(Default)]
struct FakeCheck {
    refuse: bool,
    calls: AtomicUsize,
}

impl GrantCheck for FakeCheck {
    type Verified = String;

    fn verify<'a>(
        &'a self,
        login: &'a DirectLogin,
        grant: &'a SecretString,
        _client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<String, RdpError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // SECRET-EXPOSURE: test only.
            #[expect(clippy::disallowed_methods)]
            let right = grant.expose_secret() == GRANT;
            if self.refuse || !right {
                return Err(RdpError::NativeGrant {
                    code: "GRT-E005".into(),
                    why: "jti déjà consommé".into(),
                });
            }
            Ok(format!("session:{}@{}", login.account(), login.target()))
        })
    }
}

struct Server {
    addr: SocketAddr,
    fingerprint: [u8; 32],
    pending: Arc<PendingGrants>,
    admission: Admission,
    handle: tokio::task::JoinHandle<Result<Accepted<String>, RdpError>>,
}

async fn start(check: Arc<FakeCheck>, versions: NativeVersions, grace: Duration) -> Server {
    let pki = TestPki::new("native").unwrap();
    let identity = pki.server(&[NAME]).unwrap();
    let fingerprint = ostena_crypto::tls::fingerprint(identity.certificate());
    let settings = ListenerSettings {
        tls: native_listener_config(&identity, versions).unwrap(),
        public_key: listener_public_key(&identity).unwrap(),
        login_grace: grace,
    };
    let pending = Arc::new(PendingGrants::new());
    let admission = Admission::new(AdmissionBounds {
        max_unauthenticated: 4,
        max_unauthenticated_per_source: 2,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let table = pending.clone();
    let counters = admission.clone();
    let handle = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let slot = counters.admit(peer.ip()).unwrap();
        // The connection stays up in the result until the test drops it.
        accept(tcp, slot, &settings, &table, check.as_ref()).await
    });
    Server {
        addr,
        fingerprint,
        pending,
        admission,
        handle,
    }
}

fn push(server: &Server, user: &str, grant: &str) {
    let login = login::parse(user, None).unwrap();
    server
        .pending
        .push(
            login.key(),
            SecretString::from(grant.to_owned()),
            Duration::from_secs(60),
            Instant::now(),
        )
        .unwrap();
}

fn client(server: &Server, user: &str, grant: &str, restricted_admin: bool) -> ConnectParams {
    ConnectParams {
        server_name: NAME.into(),
        trust: TargetTrust::Pinned(server.fingerprint),
        auth: Authentication {
            username: user.into(),
            password: SecretString::from(grant.to_owned()),
            spn: format!("TERMSRV/{NAME}"),
            mechanism: Mechanism::Ntlm,
            restricted_admin,
            workstation: "ADMIN-WS".into(),
        }
        .into(),
        desktop: DesktopSize {
            width: 1600,
            height: 900,
        },
        keyboard: ostena_rdp::keyboard::KeyboardLayout::from_native(0x0001_0407),
        client_name: "ADMIN-WS".into(),
        hardware_id: [1, 2, 3, 4],
        profile: None,
        licenses: ostena_rdp::license::Licenses::new(None),
        label: "native".into(),
        graphics: false,
        clipboard: false,
        drives: false,
        remote_app: None,
    }
}

async fn run(
    server: Server,
    params: ConnectParams,
) -> (
    Result<ostena_rdp::connect::Established, RdpError>,
    Result<Accepted<String>, RdpError>,
    Arc<PendingGrants>,
    Admission,
) {
    let client = tokio::time::timeout(Duration::from_secs(20), establish(server.addr, params))
        .await
        .expect("client within 20 s");
    let accepted = tokio::time::timeout(Duration::from_secs(20), server.handle)
        .await
        .expect("server within 20 s")
        .unwrap();
    (client, accepted, server.pending, server.admission)
}

#[tokio::test]
async fn the_grant_as_password_opens_the_direct_door() {
    let check = Arc::new(FakeCheck::default());
    let server = start(
        check.clone(),
        NativeVersions::Tls13,
        Duration::from_secs(10),
    )
    .await;
    push(&server, USER, GRANT);
    let params = client(&server, USER, GRANT, false);
    let (client, accepted, pending, admission) = run(server, params).await;
    let accepted = accepted.unwrap();
    let established = client.unwrap();
    assert_eq!(accepted.login.account(), "CORP\\admin");
    assert_eq!(accepted.login.target(), "srv01");
    assert_eq!(accepted.verified, "session:CORP\\admin@srv01");
    assert_eq!(accepted.protocol, SecurityProtocol::HYBRID_EX);
    assert_eq!(accepted.tls_version, "TLSv1_3");
    assert_eq!(accepted.client.name, "ADMIN-WS");
    assert_eq!(
        (
            accepted.client.desktop_width,
            accepted.client.desktop_height
        ),
        (1600, 900)
    );
    assert_eq!(accepted.client.keyboard_layout, 0x0001_0407);
    assert!(accepted.credssp_rounds >= 3);
    assert!(accepted.result.auto_reconnect.is_none());
    // The client sees the desktop size it asked for.
    assert_eq!(established.result.desktop_size.width, 1600);
    // Used once: withdrawn from the table, verified once.
    assert!(pending.is_empty());
    assert_eq!(check.calls.load(Ordering::SeqCst), 1);
    assert_eq!(admission.held(), 0);
}

#[tokio::test]
async fn tls12_when_admitted() {
    // The driver offers TLS 1.3 first: the option admits TLS 1.2 without
    // lowering a client that has 1.3.
    let check = Arc::new(FakeCheck::default());
    let server = start(
        check,
        NativeVersions::Tls13AndTls12,
        Duration::from_secs(10),
    )
    .await;
    push(&server, USER, GRANT);
    let params = client(&server, USER, GRANT, false);
    let (client, accepted, _, _) = run(server, params).await;
    client.unwrap();
    assert_eq!(accepted.unwrap().tls_version, "TLSv1_3");
}

#[tokio::test]
async fn without_a_pending_grant_nla_is_refused() {
    let check = Arc::new(FakeCheck::default());
    let server = start(
        check.clone(),
        NativeVersions::Tls13,
        Duration::from_secs(10),
    )
    .await;
    push(&server, "CORP\\admin#srv02", GRANT);
    let params = client(&server, USER, GRANT, false);
    let (client, accepted, pending, _) = run(server, params).await;
    assert_eq!(accepted.unwrap_err().code(), "RDP-E029");
    assert_eq!(client.unwrap_err().code(), "RDP-E005");
    assert_eq!(pending.len(), 1);
    assert_eq!(check.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_grant_fails_ntlm_and_keeps_the_pending_one() {
    let check = Arc::new(FakeCheck::default());
    let server = start(
        check.clone(),
        NativeVersions::Tls13,
        Duration::from_secs(10),
    )
    .await;
    push(&server, USER, GRANT);
    let params = client(&server, USER, "v2.another-grant", false);
    let (client, accepted, pending, _) = run(server, params).await;
    assert_eq!(accepted.unwrap_err().code(), "RDP-E029");
    assert!(client.is_err());
    assert_eq!(pending.len(), 1);
    assert_eq!(check.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_refused_grant_is_burnt_and_denied_early() {
    let check = Arc::new(FakeCheck {
        refuse: true,
        ..FakeCheck::default()
    });
    let server = start(
        check.clone(),
        NativeVersions::Tls13,
        Duration::from_secs(10),
    )
    .await;
    push(&server, USER, GRANT);
    let params = client(&server, USER, GRANT, false);
    let (client, accepted, pending, _) = run(server, params).await;
    let e = accepted.unwrap_err();
    assert_eq!(e.code(), "RDP-E030");
    assert_eq!(e.event(), "rdp.native_access_refused");
    // Early User Authorization Result: access denied.
    assert_eq!(client.unwrap_err().code(), "RDP-E009");
    // Burnt: never usable again.
    assert!(pending.is_empty());
}

#[tokio::test]
async fn restricted_admin_is_refused() {
    let check = Arc::new(FakeCheck::default());
    let server = start(check, NativeVersions::Tls13, Duration::from_secs(10)).await;
    push(&server, USER, GRANT);
    let params = client(&server, USER, GRANT, true);
    let (client, accepted, pending, _) = run(server, params).await;
    assert_eq!(accepted.unwrap_err().code(), "RDP-E031");
    assert!(client.is_err());
    assert_eq!(pending.len(), 1);
}

#[tokio::test]
async fn a_name_without_target_is_refused() {
    let check = Arc::new(FakeCheck::default());
    let server = start(check, NativeVersions::Tls13, Duration::from_secs(10)).await;
    push(&server, USER, GRANT);
    let params = client(&server, "CORP\\admin", GRANT, false);
    let (client, accepted, _, _) = run(server, params).await;
    assert_eq!(accepted.unwrap_err().code(), "RDP-E028");
    assert!(client.is_err());
}

#[tokio::test]
async fn a_silent_client_runs_out_of_its_login_delay() {
    let check = Arc::new(FakeCheck::default());
    let server = start(check, NativeVersions::Tls13, Duration::from_millis(300)).await;
    let mut tcp = TcpStream::connect(server.addr).await.unwrap();
    // A partial X.224 header, then nothing.
    tcp.write_all(&[3, 0]).await.unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(5), server.handle)
        .await
        .unwrap()
        .unwrap();
    let e = accepted.unwrap_err();
    assert_eq!(e.code(), "RDP-E034");
    assert_eq!(server.admission.held(), 0);
}

#[tokio::test]
async fn standard_rdp_security_is_refused() {
    let check = Arc::new(FakeCheck::default());
    let server = start(check, NativeVersions::Tls13, Duration::from_secs(5)).await;
    let mut tcp = TcpStream::connect(server.addr).await.unwrap();
    // X.224 Connection Request, RDP_NEG_REQ with PROTOCOL_SSL only.
    tcp.write_all(&[3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0])
        .await
        .unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(5), server.handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.unwrap_err().code(), "RDP-E027");
}
