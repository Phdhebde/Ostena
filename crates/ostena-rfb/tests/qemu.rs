//! The driver against the VNC server of QEMU (paused machine: QEMU draws
//! its own "display not initialized" screen): None, VNC Authentication and
//! VeNCrypt X509Vnc with a pinned certificate; the same screen decoded
//! through raw, CopyRect, ZRLE and Tight.
//!
//! Skipped without `qemu-system-x86_64`, unless `OSTENA_REQUIRE_QEMU=1`
//! (the CI job `vnc-interop`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::secret::SecretBytes;
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage};
use ostena_rfb::handshake::{Credentials, Legacy, Security};
use ostena_rfb::messages::{Event, encoding};
use ostena_rfb::{Limits, Rect, TargetParams, VncConnection, VncDriver, VncPolicy};
use ostena_session::Driver;

const BINARY: &str = "qemu-system-x86_64";

fn qemu_available() -> bool {
    let found = Command::new(BINARY)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !found {
        assert!(
            std::env::var_os("OSTENA_REQUIRE_QEMU").is_none(),
            "{BINARY} required (OSTENA_REQUIRE_QEMU)"
        );
        eprintln!("{BINARY} absent: test skipped");
    }
    found
}

struct Qemu {
    child: Child,
    port: u16,
}

impl Drop for Qemu {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A free display number (port 5900 + n).
fn free_display() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    for _ in 0..300 {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = 100 + (n + u16::try_from(std::process::id() % 97).unwrap() * 3) % 600;
        if std::net::TcpListener::bind(("127.0.0.1", 5900 + candidate)).is_ok() {
            return candidate;
        }
    }
    panic!("no free display");
}

/// Starts QEMU, paused, with a VNC server; `objects` and `options` are
/// added to `-object` and to the `-vnc` argument.
fn start(objects: &[String], options: &str) -> Qemu {
    let display = free_display();
    let mut cmd = Command::new(BINARY);
    cmd.args([
        "-machine",
        "pc",
        "-accel",
        "tcg",
        "-nodefaults",
        "-vga",
        "std",
        "-S",
        "-display",
        "none",
    ]);
    for o in objects {
        cmd.args(["-object", o]);
    }
    cmd.arg("-vnc")
        .arg(format!("127.0.0.1:{display}{options}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let child = cmd.spawn().unwrap();
    let port = 5900 + display;
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "QEMU did not listen on {port}");
        std::thread::sleep(Duration::from_millis(100));
    }
    Qemu { child, port }
}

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

async fn connect(port: u16, params: TargetParams) -> VncConnection {
    let driver = VncDriver::new(VncPolicy {
        production: true,
        limits: Limits::default(),
    });
    driver
        .connect(&loopback(port).await, params, Duration::from_secs(10))
        .await
        .unwrap()
}

/// Reads until the end of an update that changed at least one rectangle.
async fn until_drawn(conn: &VncConnection) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut drawn = false;
    loop {
        let event = tokio::time::timeout_at(deadline.into(), conn.next_event())
            .await
            .expect("update expected")
            .unwrap();
        match event {
            Event::Region(_) => drawn = true,
            Event::UpdateEnd if drawn => return,
            _ => {}
        }
    }
}

async fn whole_screen(conn: &VncConnection) -> (u16, u16, Vec<u32>) {
    conn.with_framebuffer(|fb| (fb.width(), fb.height(), fb.pixels().to_vec()))
        .await
}

fn params(vencrypt: Option<TargetTrust>, legacy: Legacy, credentials: Credentials) -> TargetParams {
    TargetParams {
        label: "qemu".into(),
        vencrypt,
        legacy,
        credentials,
        shared: true,
    }
}

#[tokio::test]
async fn none_and_every_encoding_give_the_same_screen() {
    if !qemu_available() {
        return;
    }
    let qemu = start(&[], "");
    let legacy = Legacy {
        none: true,
        ..Legacy::default()
    };
    let conn = connect(qemu.port, params(None, legacy, Credentials::None)).await;
    assert_eq!(conn.security(), Security::None);
    until_drawn(&conn).await;
    let mut screens = Vec::new();
    for list in [
        &[encoding::RAW][..],
        &[encoding::COPY_RECT, encoding::RAW],
        &[encoding::ZRLE, encoding::DESKTOP_SIZE],
        &[encoding::TIGHT, encoding::EXTENDED_DESKTOP_SIZE],
    ] {
        conn.set_encodings(list).await.unwrap();
        let (w, h, _) = whole_screen(&conn).await;
        conn.request_update(
            false,
            &Rect {
                x: 0,
                y: 0,
                width: w,
                height: h,
            },
        )
        .await
        .unwrap();
        until_drawn(&conn).await;
        screens.push((list[0], whole_screen(&conn).await));
    }
    let (_, (w, h, first)) = &screens[0];
    assert!(*w > 0 && *h > 0);
    assert!(first.iter().any(|p| *p != 0), "QEMU draws its own text");
    for (encoding, (sw, sh, pixels)) in &screens[1..] {
        assert_eq!((sw, sh), (w, h), "encoding {encoding}");
        assert!(pixels == first, "encoding {encoding}: another screen");
    }
    // QEMU answers a non-incremental request with ExtendedDesktopSize of
    // the same size, then the rectangle asked for: the screen is kept.
    let pixel = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    conn.request_update(false, &pixel).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let event = tokio::time::timeout_at(deadline.into(), conn.next_event())
            .await
            .expect("update expected")
            .unwrap();
        assert!(
            !matches!(event, Event::Resized { .. }),
            "same size: no resize"
        );
        if event == Event::UpdateEnd {
            break;
        }
    }
    assert!(whole_screen(&conn).await.2 == *first, "the screen is kept");
    // Inputs reach the target without error.
    conn.pointer(0, 10, 10).await.unwrap();
    conn.key(true, 0x61).await.unwrap();
    conn.key(false, 0x61).await.unwrap();
}

#[tokio::test]
async fn vnc_authentication() {
    if !qemu_available() {
        return;
    }
    let qemu = start(
        &["secret,id=vncpw,data=s3cret".into()],
        ",password-secret=vncpw",
    );
    let legacy = Legacy {
        vnc_auth: true,
        ..Legacy::default()
    };
    let password = Credentials::Password(SecretBytes::from(b"s3cret".to_vec()));
    let conn = connect(qemu.port, params(None, legacy, password)).await;
    assert_eq!(conn.security(), Security::VncAuth);
    until_drawn(&conn).await;

    // A wrong password is refused by the target.
    let driver = VncDriver::new(VncPolicy {
        production: true,
        limits: Limits::default(),
    });
    let wrong = Credentials::Password(SecretBytes::from(b"wrong".to_vec()));
    let err = driver
        .connect(
            &loopback(qemu.port).await,
            params(None, legacy, wrong),
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RFB-E005"), "{err}");
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out + "-----END " + label + "-----\n"
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(dir: &Path, name: &str, content: &str) {
    std::fs::write(dir.join(name), content).unwrap();
}

#[tokio::test]
async fn vencrypt_x509_vnc_pinned_and_pki() {
    if !qemu_available() {
        return;
    }
    let ca = TargetCa::new("Test CA").unwrap();
    let identity = ca
        .issue(
            KeyKind::Rsa2048,
            &["qemu.test", "127.0.0.1"],
            Some(Usage::ServerAuth),
        )
        .unwrap();
    let dir = Dir(std::env::temp_dir().join(format!("ostena-rfb-qemu-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    write(
        &dir.0,
        "ca-cert.pem",
        &pem("CERTIFICATE", ca.certificate.as_ref()),
    );
    write(
        &dir.0,
        "server-cert.pem",
        &pem("CERTIFICATE", identity.certificate.as_ref()),
    );
    // SECRET-EXPOSURE: the test key goes to the QEMU of the test.
    #[expect(clippy::disallowed_methods)]
    let key = pem("PRIVATE KEY", identity.key.expose_secret());
    write(&dir.0, "server-key.pem", &key);
    let qemu = start(
        &[
            "secret,id=vncpw,data=s3cret".into(),
            format!(
                "tls-creds-x509,id=tls0,dir={},endpoint=server,verify-peer=off",
                dir.0.display()
            ),
        ],
        ",tls-creds=tls0,password-secret=vncpw",
    );
    let password = || Credentials::Password(SecretBytes::from(b"s3cret".to_vec()));
    let pin = TargetTrust::Pinned(identity.fingerprint());
    let conn = connect(qemu.port, params(Some(pin), Legacy::default(), password())).await;
    assert_eq!(conn.security(), Security::X509Vnc);
    until_drawn(&conn).await;

    // The PKI of the customer: the chain and the address in the SAN.
    let pki = TargetTrust::Pki(vec![ca.anchor()]);
    let conn = connect(qemu.port, params(Some(pki), Legacy::default(), password())).await;
    until_drawn(&conn).await;

    // Another pin: refused before the password.
    let driver = VncDriver::new(VncPolicy {
        production: true,
        limits: Limits::default(),
    });
    let err = driver
        .connect(
            &loopback(qemu.port).await,
            params(
                Some(TargetTrust::Pinned([0; 32])),
                Legacy::default(),
                password(),
            ),
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RFB-E006"), "{err}");
}
