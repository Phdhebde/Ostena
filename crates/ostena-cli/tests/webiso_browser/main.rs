//! A real browser in its sandbox, from the page of an application to the
//! frames of the portal (ADR-0013).
//!
//! Needs `OSTENA_TEST_BROWSER`, the path of a Chromium (the program itself,
//! not a script around it), on a machine where an ordinary account may
//! create user namespaces; skipped without it.

#![cfg(all(target_os = "linux", feature = "web"))]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "test helpers outside #[test] functions"
)]

mod agent;
mod files;
#[path = "../vault_site/netns.rs"]
mod netns;
mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ostena_crypto::tls::target::testing::Versions;
use ostena_frame::payload::{Payload, Size};
use ostena_webproxy::identity::{Asking, Assertion, Identity, Provider};
use ostena_webproxy::isolated::bridge::{Bridge, BridgeEnd, Cause, Functions, Session};
use ostena_webproxy::isolated::control::Rules;
use ostena_webproxy::isolated::link::{self, Answer, Open};
use ostena_webproxy::{AppOrigin, MemoryJournal};
use tokio::net::{TcpListener, UdpSocket, UnixListener, UnixStream};

use crate::support::{
    APP, APP_IP, Asked, Portal, SIZE, Service, application_with, egress, service,
};

struct Opened {
    site: Site,
    portal: Portal,
    asked: Asked,
    journal: Arc<MemoryJournal>,
    running: tokio::task::JoinHandle<BridgeEnd>,
}

/// What the session of a test may do, and where it starts.
struct How {
    read_only: bool,
    versions: Versions,
    tls12: bool,
    functions: Functions,
    path: &'static str,
    identity: Option<Identity>,
}

impl Default for How {
    fn default() -> Self {
        Self {
            read_only: false,
            versions: Versions::Tls13,
            tls12: false,
            functions: Functions::default(),
            path: "/",
            identity: None,
        }
    }
}

/// The service, the application and the way out to it.
struct Site {
    service: Service,
    asked: Asked,
    origin: String,
    pin: String,
    socket: PathBuf,
}

async fn site(name: &str, versions: Versions) -> Option<Site> {
    let service = service(name).await?;
    let asked = Asked::default();
    let (port, pin) = application_with(asked.clone(), APP_IP.into(), versions).await;
    let socket = service.dir.join("egress.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    let egress = egress(port);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let egress = Arc::clone(&egress);
            tokio::spawn(async move { egress.serve(stream).await });
        }
    });
    Some(Site {
        service,
        asked,
        origin: format!("https://{APP}:{port}"),
        pin,
        socket,
    })
}

/// Opens the application in a browser, as the agent does.
async fn open(name: &str, how: How) -> Option<Opened> {
    Some(visit(site(name, how.versions).await?, how).await)
}

async fn visit(site: Site, how: How) -> Opened {
    let How {
        read_only,
        tls12,
        functions,
        path,
        identity,
        ..
    } = how;
    let mut agent = UnixStream::connect(site.service.dir.join("run").join(link::SOCKET))
        .await
        .unwrap();
    let origin = site.origin.clone();
    let open = Open {
        version: link::VERSION,
        origins: vec![origin.clone()],
        pins: vec![site.pin.clone()],
        authorities: Vec::new(),
        tls12,
        egress: site.socket.clone(),
        identity: identity.as_ref().map(|i| i.url.clone()),
        width: SIZE.0,
        height: SIZE.1,
    };
    link::send(&mut agent, &open).await.unwrap();
    let answer: Answer = link::receive(&mut agent).await.unwrap();
    assert!(matches!(answer, Answer::Started { .. }), "{answer:?}");
    let (here, there) = tokio::io::duplex(1 << 20);
    let journal = Arc::new(MemoryJournal::default());
    let written = Arc::clone(&journal);
    let running = tokio::spawn(async move {
        let (reader, writer) = tokio::io::split(there);
        let mut bridge = Bridge::new(reader, writer).with_functions(functions);
        bridge.negotiate().await.unwrap();
        let session = Session {
            rules: Rules {
                session: "s".into(),
                origins: vec![AppOrigin::parse(&origin).unwrap()],
                read_only,
                paths: Vec::new(),
                upload: functions.upload,
                download: functions.download,
                identity,
            },
            start: format!("{origin}{path}"),
            size: SIZE,
        };
        bridge
            .run(agent.into_split(), session, written, || {})
            .await
    });
    Opened {
        portal: Portal::new(here).await,
        asked: site.asked.clone(),
        site,
        journal,
        running,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_uses_an_application() {
    let Some(opened) = open("use", How::default()).await else {
        return;
    };
    let Opened {
        site: Site { service, .. },
        mut portal,
        asked,
        journal,
        running,
    } = opened;
    portal.until(&asked, "ready").await;
    portal.image_after(0).await;
    assert_eq!(portal.size, Some(SIZE));
    portal.until(&asked, "alone").await;
    portal.until(&asked, "post-200").await;

    // Typed one after the other, seen by the page.
    portal.key(0x61).await;
    portal.key(0xe9).await;
    portal.until(&asked, "typed-a%C3%A9").await;
    let before = portal.images;
    portal.key(0x62).await;
    portal.image_after(before).await;

    for buttons in [0, 1, 0, 1, 0] {
        portal.pointer(450, 100, buttons).await;
    }
    portal.until(&asked, "click-450-100").await;
    portal.until(&asked, "double").await;

    // The question of a page is shown, and answered by a key.
    for (answer, said) in [(0xff0d, "confirm-true"), (0xff1b, "confirm-false")] {
        portal.notices.clear();
        portal.key(0xffbf).await;
        while portal.notices.is_empty() {
            assert!(portal.read().await);
        }
        assert!(portal.notices[0].contains("Redémarrer ?"));
        portal.key(answer).await;
        portal.until(&asked, said).await;
    }

    // A window takes the place of the page, then gives it back.
    portal.key(0xffc0).await;
    portal.until(&asked, "popup").await;
    portal.key(0x78).await;
    portal.until(&asked, "popup-x").await;
    // The end of the window is told a little after its last request.
    for tries in 0.. {
        for buttons in [1, 0] {
            portal.pointer(100, 20, buttons).await;
        }
        portal.key(0x63).await;
        let back = tokio::time::timeout(Duration::from_millis(300), async {
            while !asked
                .all()
                .iter()
                .any(|a| a.starts_with("typed-") && a.ends_with('c'))
            {
                assert!(portal.read().await);
            }
        });
        if back.await.is_ok() {
            break;
        }
        assert!(
            tries < 20,
            "the first page does not come back: {:?}",
            asked.all()
        );
    }

    // A file is refused, and never reaches the disk nor the person.
    portal.key(0xffc1).await;
    portal.until(&asked, "GET /file HTTP/1.1").await;
    let refused = |code: &str| {
        let code = format!("\"code\":\"{code}\"");
        journal.lines().iter().any(|line| line.contains(&code))
    };
    while !refused("WPX-E014") {
        assert!(portal.read().await);
    }
    assert!(refused("WPX-E002"), "the foreign origin");
    assert!(!asked.all().iter().any(|a| a == "foreign"));

    // A second session has no place, until this one ends.
    let mut second = UnixStream::connect(service.dir.join("run").join(link::SOCKET))
        .await
        .unwrap();
    let again = Open {
        version: link::VERSION,
        origins: vec![format!("https://{APP}")],
        pins: Vec::new(),
        authorities: Vec::new(),
        egress: service.dir.join("egress.sock"),
        identity: None,
        width: 800,
        height: 600,
        tls12: false,
    };
    link::send(&mut second, &again).await.unwrap();
    let answer: Answer = link::receive(&mut second).await.unwrap();
    assert!(matches!(answer, Answer::Refused { .. }), "{answer:?}");

    portal.send(&Payload::Close { reason: 1 }).await;
    while portal.read().await {}
    assert!(portal.closed.is_some());
    let end = running.await.unwrap();
    assert_eq!(end.cause, Cause::PersonClosed);
    assert!(end.images > 3 && end.inputs > 10, "{end:?}");
}

/// Ostena, that answers with the address of the application.
struct Ostena(std::sync::Mutex<(String, Vec<String>)>);

impl Provider for Ostena {
    fn ask(&self, post: bool, parameters: String) -> Asking<'_> {
        let (origin, asked) = &mut *self.0.lock().unwrap();
        asked.push(format!("{post} {parameters}"));
        let answer = if parameters.contains("saml") {
            Assertion {
                url: format!("{origin}/acs"),
                form: Some("SAMLResponse=PHg%2BPA%3D%3D".into()),
            }
        } else {
            Assertion {
                url: format!("{origin}/cb?code=1"),
                form: None,
            }
        };
        Box::pin(std::future::ready(Ok(answer)))
    }
}

/// The application asks Ostena who is there: the agent answers in the
/// browser, that never reaches Ostena.
#[tokio::test(flavor = "multi_thread")]
async fn an_application_trusts_ostena() {
    for (path, by_script, asked, back) in [
        ("/signin", false, "false x=oidc", "GET /cb?code=1 HTTP/1.1"),
        ("/signin-saml", false, "false x=saml", "POST /acs HTTP/1.1"),
        (
            "/signin-post",
            true,
            "true SAMLRequest=saml",
            "POST /acs HTTP/1.1",
        ),
    ] {
        let Some(site) = site("identity", Versions::Tls13).await else {
            return;
        };
        let ostena = Arc::new(Ostena(std::sync::Mutex::new((
            site.origin.clone(),
            Vec::new(),
        ))));
        let how = How {
            // The form of the assertion is the only one that leaves; a page
            // that posts its request is not read-only.
            read_only: !by_script,
            path,
            identity: Some(Identity {
                url: "https://bastion.example/sso".into(),
                provider: ostena.clone(),
            }),
            ..How::default()
        };
        let mut opened = visit(site, how).await;
        opened.portal.until(&opened.asked, back).await;
        opened.portal.until(&opened.asked, "signed-in").await;
        assert_eq!(ostena.0.lock().unwrap().1, [asked]);
        let lines = opened.journal.lines().concat();
        assert!(lines.contains("\"kind\":\"login\""), "{lines}");
        assert!(!lines.contains("code=1"), "{lines}");
        opened.portal.send(&Payload::Close { reason: 1 }).await;
        while opened.portal.read().await {}
    }
}

/// Nothing moves in the page: its image still takes each size asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_page_follows_its_window() {
    let Some(opened) = open("resize", How::default()).await else {
        return;
    };
    let mut portal = opened.portal;
    portal.until(&opened.asked, "post-200").await;
    for (width, height) in [(900, 536), (640, 400), (1280, 800), (900, 536), (902, 536)] {
        let quiet = async { while portal.read().await {} };
        let _ = tokio::time::timeout(Duration::from_millis(500), quiet).await;
        portal
            .send(&Payload::ResizeRequest(Size {
                width,
                height,
                scale_percent: 100,
            }))
            .await;
        let sized = async {
            while portal.size != Some((width, height)) {
                assert!(portal.read().await, "closed");
            }
        };
        let sized = tokio::time::timeout(Duration::from_secs(5), sized).await;
        assert!(sized.is_ok(), "{width} x {height}: {:?}", portal.size);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_changes_nothing() {
    let Some(opened) = open(
        "read",
        How {
            read_only: true,
            ..How::default()
        },
    )
    .await
    else {
        return;
    };
    let mut portal = opened.portal;
    portal.until(&opened.asked, "post-refused").await;
    portal.until(&opened.asked, "ws-error").await;
    let asked = opened.asked.all();
    assert!(
        !asked
            .iter()
            .any(|a| a.starts_with("POST") || a.contains("/ws")),
        "{asked:?}"
    );
    // The browser dies: the person is told.
    drop(opened.site);
    while portal.read().await {}
    assert!(portal.closed.is_some());
    assert_eq!(opened.running.await.unwrap().cause, Cause::BrowserStopped);
}

/// A page that tries every way out: another address, port or name, a
/// redirection, WebRTC, the files and the settings of the browser.
#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_page_goes_nowhere() {
    // What the page aims at on this machine.
    let tcp = TcpListener::bind((APP_IP, 0)).await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let same = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let path = format!("/hostile#{port},{}", udp.local_addr().unwrap().port());
    let how = How {
        path: path.leak(),
        ..How::default()
    };
    let Some(opened) = open("hostile", how).await else {
        return;
    };
    let mut portal = opened.portal;
    portal.until(&opened.asked, "tried").await;
    let asked = opened.asked.all();
    let held = asked.iter().filter(|a| a.ends_with("-in")).count();
    let out: Vec<_> = asked.iter().filter(|a| a.ends_with("-out")).collect();
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(held, 13, "{asked:?}");
    // The page then goes away itself: the browser stays where it was.
    let more = async { while portal.read().await {} };
    let _ = tokio::time::timeout(Duration::from_secs(1), more).await;
    let nobody = Duration::from_millis(100);
    let mut byte = [0];
    assert!(tokio::time::timeout(nobody, tcp.accept()).await.is_err());
    assert!(tokio::time::timeout(nobody, same.accept()).await.is_err());
    let heard = tokio::time::timeout(nobody, udp.recv(&mut byte)).await;
    assert!(heard.is_err(), "WebRTC goes out");
    let lines = opened.journal.lines();
    for tried in ["169.254.169.254", "127.0.0.1", "secret.other.example"] {
        let told = |line: &&String| line.contains(tried) && line.contains("WPX-E002");
        assert!(lines.iter().find(told).is_some(), "{tried}: {lines:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls12_is_for_the_applications_declared_so() {
    // One session at a time: each has its service.
    let Some(mut admitted) = open(
        "tls12",
        How {
            versions: Versions::Tls12,
            tls12: true,
            ..How::default()
        },
    )
    .await
    else {
        return;
    };
    admitted.portal.until(&admitted.asked, "ready").await;
    let mut refused = open(
        "tls13",
        How {
            versions: Versions::Tls12,
            ..How::default()
        },
    )
    .await
    .unwrap();
    // The page of the browser that says so is an image like another.
    refused.portal.image_after(0).await;
    let more = tokio::time::timeout(Duration::from_secs(2), async {
        while refused.portal.read().await {}
    });
    assert!(more.await.is_err(), "the session goes on");
    assert_eq!(refused.asked.all(), Vec::<String>::new());
}

/// What the application of a person waits for: from a key sent by the page
/// of the portal to the image that shows it, the network apart.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "measure, on demand"]
async fn latency_of_a_key() {
    let Some(opened) = open("latency", How::default()).await else {
        return;
    };
    let mut portal = opened.portal;
    portal.until(&opened.asked, "post-200").await;
    let mut waits = Vec::new();
    for _ in 0..200 {
        // Quiet first: the caret of the field blinks.
        let quiet = async { while portal.read().await {} };
        let _ = tokio::time::timeout(Duration::from_millis(100), quiet).await;
        let (before, start) = (portal.images, std::time::Instant::now());
        portal.key(0x61).await;
        portal.image_after(before).await;
        waits.push(start.elapsed());
    }
    waits.sort();
    println!("key to image: p50 {:?}, p99 {:?}", waits[100], waits[198]);
}
