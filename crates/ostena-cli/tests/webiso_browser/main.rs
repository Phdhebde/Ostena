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
#[path = "../vault_site/netns.rs"]
mod netns;
mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use ostena_crypto::tls::target::testing::Versions;
use ostena_frame::payload::{Payload, Size};
use ostena_webproxy::isolated::bridge::{Bridge, BridgeEnd, Cause, Session};
use ostena_webproxy::isolated::control::Rules;
use ostena_webproxy::isolated::link::{self, Answer, Open};
use ostena_webproxy::{AppOrigin, MemoryJournal};
use tokio::net::{UnixListener, UnixStream};

use crate::support::{
    APP, APP_IP, Asked, Portal, SIZE, Service, application_with, egress, service,
};

struct Opened {
    service: Service,
    portal: Portal,
    asked: Asked,
    journal: Arc<MemoryJournal>,
    running: tokio::task::JoinHandle<BridgeEnd>,
}

/// Opens the application in a browser, as the agent does.
async fn open(name: &str, read_only: bool) -> Option<Opened> {
    open_with(name, read_only, Versions::Tls13, false).await
}

async fn open_with(name: &str, read_only: bool, versions: Versions, tls12: bool) -> Option<Opened> {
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
    let mut agent = UnixStream::connect(service.dir.join("run").join(link::SOCKET))
        .await
        .unwrap();
    let origin = format!("https://{APP}:{port}");
    let open = Open {
        version: link::VERSION,
        origins: vec![origin.clone()],
        pins: vec![pin],
        authorities: Vec::new(),
        tls12,
        egress: socket,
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
        let mut bridge = Bridge::new(reader, writer);
        bridge.negotiate().await.unwrap();
        let session = Session {
            rules: Rules {
                session: "s".into(),
                origins: vec![AppOrigin::parse(&origin).unwrap()],
                read_only,
                paths: Vec::new(),
            },
            start: format!("{origin}/"),
            size: SIZE,
        };
        bridge
            .run(agent.into_split(), session, written, || {})
            .await
    });
    Some(Opened {
        service,
        portal: Portal::new(here).await,
        asked,
        journal,
        running,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_uses_an_application() {
    let Some(opened) = open("use", false).await else {
        return;
    };
    let Opened {
        service,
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

/// Nothing moves in the page: its image still takes each size asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_page_follows_its_window() {
    let Some(opened) = open("resize", false).await else {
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
    let Some(opened) = open("read", true).await else {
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
    drop(opened.service);
    while portal.read().await {}
    assert!(portal.closed.is_some());
    assert_eq!(opened.running.await.unwrap().cause, Cause::BrowserStopped);
}

#[tokio::test(flavor = "multi_thread")]
async fn tls12_is_for_the_applications_declared_so() {
    // One session at a time: each has its service.
    let Some(mut admitted) = open_with("tls12", false, Versions::Tls12, true).await else {
        return;
    };
    admitted.portal.until(&admitted.asked, "ready").await;
    let mut refused = open_with("tls13", false, Versions::Tls12, false)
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
    let Some(opened) = open("latency", false).await else {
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
