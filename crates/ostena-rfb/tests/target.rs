//! The driver against a fake RFB server on the loopback: each security
//! type, the refusals, and the first update of a session.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::legacy_vnc;
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_rfb::handshake::{Credentials, Legacy, Security, Version};
use ostena_rfb::messages::Event;
use ostena_rfb::{Limits, Rect, RfbError, TargetParams, VncDriver, VncPolicy};
use ostena_session::{Driver, DriverConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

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

const PASSWORD: &[u8] = b"s3cret";

async fn read_n<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    s.read_exact(&mut b).await.unwrap();
    b
}

/// The end of the handshake and the start of the session, server side:
/// result, `ClientInit`, `ServerInit` of 16 × 8, the three client messages,
/// then one update with a raw rectangle.
async fn finish<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, result: bool) -> Vec<u8> {
    if result {
        s.write_all(&[0, 0, 0, 0]).await.unwrap();
    }
    let shared = read_n(s, 1).await;
    assert_eq!(shared, [1]);
    let mut init = vec![0, 16, 0, 8];
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&[0, 0, 0, 4]);
    init.extend_from_slice(b"desk");
    s.write_all(&init).await.unwrap();
    let pixel_format = read_n(s, 20).await;
    assert_eq!(pixel_format[0], 0);
    let encodings = read_n(s, 4).await;
    assert_eq!(encodings[0], 2);
    let n = usize::from(u16::from_be_bytes([encodings[2], encodings[3]]));
    read_n(s, 4 * n).await;
    let request = read_n(s, 10).await;
    assert_eq!(request, [3, 0, 0, 0, 0, 0, 0, 16, 0, 8]);
    let mut update = vec![0, 0, 0, 1, 0, 1, 0, 1, 0, 2, 0, 1, 0, 0, 0, 0];
    update.extend_from_slice(&[0x33, 0x22, 0x11, 0, 0x66, 0x55, 0x44, 0]);
    s.write_all(&update).await.unwrap();
    // The incremental request that follows the update.
    read_n(s, 10).await
}

/// A server playing `script` on its first connection.
async fn serve<F, Fut>(script: F) -> (u16, oneshot::Receiver<Vec<u8>>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = Vec<u8>> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = tx.send(script(tcp).await);
    });
    (port, rx)
}

fn params(vencrypt: Option<TargetTrust>, legacy: Legacy, credentials: Credentials) -> TargetParams {
    TargetParams {
        label: "vnc01".into(),
        vencrypt,
        legacy,
        credentials,
        shared: true,
    }
}

fn driver(production: bool) -> VncDriver {
    VncDriver::new(VncPolicy {
        production,
        limits: Limits::default(),
    })
}

fn password() -> Credentials {
    Credentials::Password(SecretBytes::from(PASSWORD.to_vec()))
}

fn account() -> Credentials {
    Credentials::Account {
        username: "admin".into(),
        password: SecretString::from(String::from("s3cret")),
    }
}

/// Reads the first update of the session and checks its pixels.
async fn first_update(conn: &ostena_rfb::VncConnection) {
    assert_eq!(conn.next_event().await.unwrap(), Event::UpdateBegin);
    assert_eq!(
        conn.next_event().await.unwrap(),
        Event::Region(Rect {
            x: 1,
            y: 1,
            width: 2,
            height: 1
        })
    );
    assert_eq!(conn.next_event().await.unwrap(), Event::UpdateEnd);
    let (a, b) = conn
        .with_framebuffer(|fb| (fb.pixel(1, 1), fb.pixel(2, 1)))
        .await;
    assert_eq!((a, b), (0x11_2233, 0x44_5566));
}

#[tokio::test]
async fn vnc_authentication_over_3_8() {
    let (port, done) = serve(|mut s| async move {
        s.write_all(b"RFB 003.008\n").await.unwrap();
        assert_eq!(read_n(&mut s, 12).await, b"RFB 003.008\n");
        s.write_all(&[2, 1, 2]).await.unwrap();
        assert_eq!(read_n(&mut s, 1).await, [2]);
        let challenge = [7u8; 16];
        s.write_all(&challenge).await.unwrap();
        let response = read_n(&mut s, 16).await;
        assert_eq!(
            response,
            legacy_vnc::vnc_auth_response(PASSWORD, &challenge)
        );
        finish(&mut s, true).await
    })
    .await;
    let target = loopback(port).await;
    let legacy = Legacy {
        vnc_auth: true,
        none: true,
        ..Legacy::default()
    };
    let conn = driver(true)
        .connect(
            &target,
            params(None, legacy, password()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.version(), Version::V3_8);
    assert_eq!(conn.security(), Security::VncAuth);
    assert_eq!(conn.init().name, "desk");
    first_update(&conn).await;
    assert_eq!(done.await.unwrap()[0], 3);
    conn.close().await;
    assert!(conn.is_closed());
}

#[tokio::test]
async fn none_over_3_3() {
    let (port, done) = serve(|mut s| async move {
        s.write_all(b"RFB 003.003\n").await.unwrap();
        assert_eq!(read_n(&mut s, 12).await, b"RFB 003.003\n");
        s.write_all(&[0, 0, 0, 1]).await.unwrap();
        // No SecurityResult for None before 3.8.
        finish(&mut s, false).await
    })
    .await;
    let target = loopback(port).await;
    let legacy = Legacy {
        none: true,
        ..Legacy::default()
    };
    let conn = driver(false)
        .connect(
            &target,
            params(None, legacy, Credentials::None),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.version(), Version::V3_3);
    first_update(&conn).await;
    done.await.unwrap();
}

#[tokio::test]
async fn ard_sends_credentials_and_public_value() {
    let (port, done) = serve(|mut s| async move {
        s.write_all(b"RFB 003.889\n").await.unwrap();
        assert_eq!(read_n(&mut s, 12).await, b"RFB 003.008\n");
        s.write_all(&[2, 30, 2]).await.unwrap();
        assert_eq!(read_n(&mut s, 1).await, [30]);
        // A 1 024-bit group: RFC 2409 group 2.
        let prime = hex("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF");
        let mut msg = vec![0, 2, 0, 128];
        msg.extend_from_slice(&prime);
        let mut public = vec![0u8; 128];
        public[127] = 5;
        msg.extend_from_slice(&public);
        s.write_all(&msg).await.unwrap();
        let answer = read_n(&mut s, 128 + 128).await;
        assert_ne!(&answer[128..], &[0u8; 128][..]);
        finish(&mut s, true).await
    })
    .await;
    let target = loopback(port).await;
    let legacy = Legacy {
        ard: true,
        vnc_auth: true,
        ..Legacy::default()
    };
    let conn = driver(true)
        .connect(
            &target,
            params(None, legacy, account()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.security(), Security::Ard);
    first_update(&conn).await;
    done.await.unwrap();
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// VeNCrypt up to the subtype, server side; the subtypes offered.
async fn vencrypt_head(s: &mut TcpStream, subtypes: &[u32]) -> u32 {
    s.write_all(b"RFB 003.008\n").await.unwrap();
    read_n(s, 12).await;
    s.write_all(&[3, 1, 2, 19]).await.unwrap();
    assert_eq!(read_n(s, 1).await, [19]);
    s.write_all(&[0, 2]).await.unwrap();
    assert_eq!(read_n(s, 2).await, [0, 2]);
    let mut msg = vec![0, u8::try_from(subtypes.len()).unwrap()];
    for t in subtypes {
        msg.extend_from_slice(&t.to_be_bytes());
    }
    s.write_all(&msg).await.unwrap();
    let chosen = read_n(s, 4).await;
    u32::from_be_bytes(chosen.try_into().unwrap())
}

#[tokio::test]
async fn vencrypt_x509_vnc_with_a_pinned_certificate() {
    let identity = self_signed(KeyKind::Rsa2048, "vnc01").unwrap();
    let pin = identity.fingerprint();
    let tls = server_config(&identity, Versions::Both).unwrap();
    let (port, done) = serve(move |mut s| async move {
        assert_eq!(vencrypt_head(&mut s, &[257, 261, 262]).await, 261);
        s.write_all(&[1]).await.unwrap();
        let mut s = TlsAcceptor::from(tls).accept(s).await.unwrap();
        let challenge = [9u8; 16];
        s.write_all(&challenge).await.unwrap();
        let response = read_n(&mut s, 16).await;
        assert_eq!(
            response,
            legacy_vnc::vnc_auth_response(PASSWORD, &challenge)
        );
        finish(&mut s, true).await
    })
    .await;
    let target = loopback(port).await;
    let conn = driver(true)
        .connect(
            &target,
            params(
                Some(TargetTrust::Pinned(pin)),
                Legacy::default(),
                password(),
            ),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.security(), Security::X509Vnc);
    first_update(&conn).await;
    done.await.unwrap();
}

#[tokio::test]
async fn vencrypt_x509_plain() {
    let identity = self_signed(KeyKind::EcdsaP256, "vnc01").unwrap();
    let pin = identity.fingerprint();
    let tls = server_config(&identity, Versions::Tls13).unwrap();
    let (port, done) = serve(move |mut s| async move {
        assert_eq!(vencrypt_head(&mut s, &[260, 262]).await, 262);
        s.write_all(&[1]).await.unwrap();
        let mut s = TlsAcceptor::from(tls).accept(s).await.unwrap();
        let lengths = read_n(&mut s, 8).await;
        assert_eq!(lengths, [0, 0, 0, 5, 0, 0, 0, 6]);
        assert_eq!(read_n(&mut s, 11).await, b"admins3cret");
        finish(&mut s, true).await
    })
    .await;
    let target = loopback(port).await;
    let conn = driver(true)
        .connect(
            &target,
            params(Some(TargetTrust::Pinned(pin)), Legacy::default(), account()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.security(), Security::X509Plain);
    first_update(&conn).await;
    done.await.unwrap();
}

#[tokio::test]
async fn vencrypt_refuses_another_certificate_before_any_credential() {
    let identity = self_signed(KeyKind::Rsa2048, "vnc01").unwrap();
    let tls = server_config(&identity, Versions::Tls13).unwrap();
    let (port, done) = serve(move |mut s| async move {
        vencrypt_head(&mut s, &[261]).await;
        s.write_all(&[1]).await.unwrap();
        // The client aborts the handshake: nothing reaches the server.
        if let Ok(mut s) = TlsAcceptor::from(tls).accept(s).await {
            let mut b = [0u8; 1];
            assert!(matches!(s.read(&mut b).await, Ok(0) | Err(_)));
        }
        Vec::new()
    })
    .await;
    let target = loopback(port).await;
    let err = driver(true)
        .connect(
            &target,
            params(
                Some(TargetTrust::Pinned([1; 32])),
                Legacy::default(),
                password(),
            ),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::Tls(_)), "{err}");
    assert!(err.to_string().contains("RFB-E006"));
    done.await.unwrap();
}

#[tokio::test]
async fn vencrypt_declared_but_not_offered_is_refused() {
    let (port, _done) = serve(|mut s| async move {
        s.write_all(b"RFB 003.008\n").await.unwrap();
        read_n(&mut s, 12).await;
        s.write_all(&[2, 1, 2]).await.unwrap();
        // The client refuses: it closes.
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
        Vec::new()
    })
    .await;
    let target = loopback(port).await;
    let legacy = Legacy {
        none: true,
        vnc_auth: true,
        ..Legacy::default()
    };
    let err = driver(false)
        .connect(
            &target,
            params(Some(TargetTrust::Pinned([1; 32])), legacy, password()),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(err, RfbError::NoSecurity("1,2".into()));
}

#[tokio::test]
async fn refused_credentials_carry_the_reason() {
    let (port, _done) = serve(|mut s| async move {
        s.write_all(b"RFB 003.008\n").await.unwrap();
        read_n(&mut s, 12).await;
        s.write_all(&[1, 2]).await.unwrap();
        read_n(&mut s, 1).await;
        s.write_all(&[0; 16]).await.unwrap();
        read_n(&mut s, 16).await;
        s.write_all(&[0, 0, 0, 1, 0, 0, 0, 6]).await.unwrap();
        s.write_all(b"bad\x1bpw").await.unwrap();
        Vec::new()
    })
    .await;
    let target = loopback(port).await;
    let legacy = Legacy {
        vnc_auth: true,
        ..Legacy::default()
    };
    let err = driver(false)
        .connect(
            &target,
            params(None, legacy, password()),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_eq!(err, RfbError::Authentication("bad?pw".into()));
}

#[tokio::test]
async fn plain_in_clear_is_refused_in_production_only() {
    let legacy = Legacy {
        plain: true,
        ..Legacy::default()
    };
    // Production: refused before any connection.
    let target = loopback(9).await;
    let err = driver(true)
        .connect(
            &target,
            params(None, legacy, account()),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::Params(_)), "{err}");
    // Development: played.
    let (port, done) = serve(|mut s| async move {
        assert_eq!(vencrypt_head(&mut s, &[256]).await, 256);
        assert_eq!(read_n(&mut s, 8).await, [0, 0, 0, 5, 0, 0, 0, 6]);
        assert_eq!(read_n(&mut s, 11).await, b"admins3cret");
        finish(&mut s, true).await
    })
    .await;
    let target = loopback(port).await;
    let conn = driver(false)
        .connect(
            &target,
            params(None, legacy, account()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(conn.security(), Security::Plain);
    first_update(&conn).await;
    done.await.unwrap();
}

#[tokio::test]
async fn a_silent_target_times_out() {
    let (port, _done) = serve(|s| async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(s);
        Vec::new()
    })
    .await;
    let target = loopback(port).await;
    let err = driver(false)
        .connect(
            &target,
            params(None, Legacy::default(), Credentials::None),
            Duration::from_millis(200),
        )
        .await
        .unwrap_err();
    assert_eq!(err, RfbError::Timeout);
}

/// The test of a destination (ADR-0054): what the target offers, and its
/// certificate whether it is trusted or not.
#[tokio::test]
async fn an_offer_is_read_without_any_authentication() {
    let read = async |port: u16, trust: Option<&TargetTrust>| {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("vnc01").unwrap();
        ostena_rfb::handshake::offer(tcp, trust.map(|t| (t, name))).await
    };
    let identity = self_signed(KeyKind::EcdsaP256, "vnc01").unwrap();
    let pin = identity.fingerprint();
    for (trust, verified) in [(pin, true), ([0; 32], false)] {
        let tls = server_config(&identity, Versions::Tls13).unwrap();
        let (port, _done) = serve(move |mut s| async move {
            assert_eq!(vencrypt_head(&mut s, &[257, 262]).await, 262);
            s.write_all(&[1]).await.unwrap();
            let _ = TlsAcceptor::from(tls).accept(s).await;
            Vec::new()
        })
        .await;
        let offer = read(port, Some(&TargetTrust::Pinned(trust))).await.unwrap();
        assert_eq!(offer.types, [1, 2, 19]);
        let seen = offer.certificate.unwrap();
        assert_eq!((seen.fingerprint, seen.verified), (pin, verified));
    }
    for asked in [false, true] {
        let (port, done) = serve(|mut s| async move {
            s.write_all(b"RFB 003.008\n").await.unwrap();
            read_n(&mut s, 12).await;
            s.write_all(&[1, 2]).await.unwrap();
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
            rest
        })
        .await;
        let trust = TargetTrust::Pinned(pin);
        let offer = read(port, asked.then_some(&trust)).await;
        if asked {
            assert!(matches!(offer, Err(RfbError::NoSecurity(_))), "{offer:?}");
        } else {
            assert_eq!(offer.unwrap().types, [2]);
        }
        // Nothing was chosen, nothing was sent.
        assert_eq!(done.await.unwrap(), Vec::<u8>::new());
    }
}
