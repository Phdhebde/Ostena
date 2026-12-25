//! The clipboard and the files, between the person and a real page.

use std::time::{Duration, Instant};

use ostena_crypto::sha256;
use ostena_crypto::tls::target::testing::Versions;
use ostena_frame::SessionFunctions;
use ostena_frame::payload::{FileName, Opaque, Payload};
use ostena_webproxy::isolated::bridge::Functions;

use crate::support::{Asked, Portal};
use crate::{How, Opened, open, site, visit};

const ALL: Functions = Functions {
    clipboard_to_target: true,
    clipboard_from_target: true,
    upload: true,
    download: true,
    max_file_bytes: Some(1_000_000),
};

fn how(functions: Functions) -> How {
    How {
        functions,
        path: "/files",
        ..How::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

async fn click(portal: &mut Portal, x: u16, y: u16) {
    for buttons in [0, 1, 0] {
        portal.pointer(x, y, buttons).await;
    }
}

/// Answers a page with these files.
async fn give(portal: &mut Portal, files: &[(&str, &[u8])]) {
    let (request, _) = portal.wanted.take().unwrap();
    let count = files.len().try_into().unwrap();
    portal.send(&Payload::FileAnswer { request, count }).await;
    for (transfer, (name, bytes)) in (1..).zip(files) {
        let offer = Payload::FileOffer {
            transfer,
            size: bytes.len() as u64,
            name: FileName::new(name).unwrap(),
        };
        portal.send(&offer).await;
        for (index, data) in bytes.chunks(16 * 1024).enumerate() {
            let chunk = Payload::FileChunk {
                transfer,
                offset: index as u64 * 16 * 1024,
                data: Opaque::new(data),
            };
            portal.send(&chunk).await;
        }
        let digest = sha256::digest(bytes);
        portal.send(&Payload::FileEnd { transfer, digest }).await;
    }
}

/// Waits for the first page to have the keys again: the window opened for
/// a file closes a little after it.
async fn back(portal: &mut Portal, asked: &Asked) {
    let said = || asked.all().iter().filter(|a| *a == "read-refused").count();
    let before = said();
    for _ in 0..50 {
        portal.key(0x72).await;
        let wait = Duration::from_millis(200);
        let _ = tokio::time::timeout(wait, async { while portal.read().await {} }).await;
        if said() > before {
            return;
        }
    }
    panic!("the window stays");
}

/// What the page says of a file.
async fn got(portal: &mut Portal, asked: &Asked, file: (&str, &str, &str, &[u8])) {
    let (field, name, kind, bytes) = file;
    let digest = hex(&sha256::digest(bytes));
    let said = format!("got,{field},{name},{},{kind},{digest}", bytes.len());
    portal.until(asked, &said).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_clipboard_goes_both_ways() {
    let Some(mut opened) = open("clipboard", how(ALL)).await else {
        return;
    };
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal.until(asked, "ready").await;
    portal.image_after(0).await;
    let announced =
        SessionFunctions::CLIPBOARD_TO_TARGET.union(SessionFunctions::CLIPBOARD_FROM_TARGET);
    assert_eq!(portal.functions, announced.bits());

    // Selected and copied by the person, or by a button of the page.
    portal.key(0x73).await;
    portal.control(0x63).await;
    portal
        .reach("copy", |p| p.texts == ["du texte copié"])
        .await;
    portal.key(0x63).await;
    portal
        .reach("text of the page", |p| p.texts.len() == 2)
        .await;
    assert_eq!(portal.texts[1], "écrit par la page");

    // The text is there before the key that pastes it.
    for text in ["un", "deux"] {
        let payload = Payload::ClipboardText(Opaque::new(text.as_bytes()));
        portal.send(&payload).await;
        portal.control(0x76).await;
        portal.until(asked, &format!("pasted-{text}")).await;
    }
    // A page does not read it by itself.
    portal.key(0x72).await;
    portal.until(asked, "read-refused").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_takes_the_files_of_an_application() {
    let Some(mut opened) = open("download", how(ALL)).await else {
        return;
    };
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal.until(asked, "ready").await;
    portal.image_after(0).await;
    // A page that is a file, in a window too, a link, what the page made.
    let made = vec![7; 700_000];
    let files: [(u32, &str, &[u8]); 5] = [
        (0x61, "rapport.txt", b"le rapport"),
        (0x77, "rapport.txt", b"le rapport"),
        (0x6c, "note.txt", b"ok"),
        (0x62, "fait.bin", &made),
        (0x64, "données.txt", "données".as_bytes()),
    ];
    for (count, (key, name, bytes)) in (1..).zip(files) {
        portal.key(key).await;
        portal.reach(name, |p| p.files.len() == count).await;
        let file = portal.files.last().unwrap();
        assert_eq!(file.0, name);
        assert!(file.1 == bytes, "{name}: {} bytes", file.1.len());
        back(portal, asked).await;
    }
    for by_key in [false, true] {
        let count = portal.files.len() + 1;
        if by_key {
            portal.control(0x70).await;
        } else {
            portal.key(0x70).await;
        }
        portal.reach("PDF", |p| p.files.len() == count).await;
        let file = portal.files.last().unwrap();
        assert_eq!(file.0, "Compte rendu.pdf");
        assert!(file.1.starts_with(b"%PDF-"));
    }
    assert_eq!((portal.files.len(), portal.stopped.len()), (7, 0));

    let lines = opened.journal.lines();
    let line = lines
        .iter()
        .find(|line| line.contains("\"path\":\"fait.bin\""))
        .unwrap();
    assert!(line.contains("\"kind\":\"file\""), "{line}");
    assert!(line.contains("\"method\":\"DOWNLOAD\""), "{line}");
    assert!(line.contains(&hex(&sha256::digest(&made))), "{line}");
    assert!(lines.iter().any(|l| l.contains("\"method\":\"PRINT\"")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_gives_files_to_an_application() {
    let Some(mut opened) = open("upload", how(ALL)).await else {
        return;
    };
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal.until(asked, "ready").await;
    portal.image_after(0).await;
    let large: Vec<u8> = (0..700_000_u32).map(|i| i.to_le_bytes()[0]).collect();

    click(portal, 50, 120).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    assert_eq!(portal.wanted.map(|(_, multiple)| multiple), Some(false));
    give(portal, &[("photo.png", &large)]).await;
    got(portal, asked, ("one", "photo.png", "image/png", &large)).await;

    click(portal, 50, 220).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    assert_eq!(portal.wanted.map(|(_, multiple)| multiple), Some(true));
    give(portal, &[("a.txt", b"a"), ("vide.txt", b"")]).await;
    got(portal, asked, ("many", "a.txt", "text/plain", b"a")).await;
    got(portal, asked, ("many", "vide.txt", "text/plain", b"")).await;

    // Too large: refused at once, and the rest of it is dropped.
    click(portal, 50, 120).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    give(portal, &[("trop.bin", &vec![0; 1_000_001])]).await;
    portal.reach("refusal", |p| p.stopped == [2]).await;
    // Nothing chosen, then the field asks again.
    click(portal, 50, 120).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    give(portal, &[]).await;
    click(portal, 50, 120).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    give(portal, &[("b.txt", b"b")]).await;
    got(portal, asked, ("one", "b.txt", "text/plain", b"b")).await;
    assert!(!asked.all().iter().any(|a| a.contains("trop.bin")));
    let lines = opened.journal.lines();
    let uploads = lines.iter().filter(|l| l.contains("\"method\":\"UPLOAD\""));
    assert_eq!(uploads.count(), 5, "{lines:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_passes_without_its_function() {
    let Some(mut opened) = open("none", how(Functions::default())).await else {
        return;
    };
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal.until(asked, "ready").await;
    portal.image_after(0).await;
    assert_eq!(portal.functions, 0);
    portal.key(0x63).await;
    let text = Payload::ClipboardText(Opaque::new(b"du portail"));
    portal.send(&text).await;
    portal.control(0x76).await;
    for (count, key) in (1..).zip([0x61, 0x77, 0x6c, 0x62, 0x64, 0x70]) {
        portal.key(key).await;
        portal
            .reach("refusal", |p| {
                p.notices.iter().filter(|n| n.contains("refusé")).count() >= count
            })
            .await;
        back(portal, asked).await;
    }
    click(portal, 50, 120).await;
    portal
        .reach("refusal of a deposit", |p| {
            p.notices.iter().any(|n| n.starts_with("Envoi refusé"))
        })
        .await;
    assert!(portal.texts.is_empty() && portal.files.is_empty() && portal.wanted.is_none());
    assert!(portal.arriving.is_none());
    assert!(!asked.all().iter().any(|a| a == "pasted-du%20portail"));
    let lines = opened.journal.lines();
    assert!(!lines.iter().any(|l| l.contains("\"kind\":\"file\"")));
    assert!(lines.iter().filter(|l| l.contains("WPX-E014")).count() >= 6);
}

/// The browser of a session ends with it: its programs, what the person and
/// the application left in it, and the next session starts from nothing.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_remains_of_a_session() {
    let Some(site) = site("remains", Versions::Tls13).await else {
        return;
    };
    let before = site.service.written();
    assert_eq!(site.service.programs(), 0);
    let mut opened = visit(site, how(ALL)).await;
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal.until(asked, "found,,,").await;
    portal.image_after(0).await;
    portal.key(0x6b).await;
    // The page finds them again, for as long as the session lives.
    portal.until(asked, "found,kept=yes,yes,kept").await;
    let payload = Payload::ClipboardText(Opaque::new(b"secret"));
    portal.send(&payload).await;
    portal.control(0x76).await;
    portal.until(asked, "pasted-secret").await;
    click(portal, 50, 120).await;
    portal.reach("request", |p| p.wanted.is_some()).await;
    give(portal, &[("photo.png", b"image")]).await;
    got(portal, asked, ("one", "photo.png", "image/png", b"image")).await;
    portal.key(0x62).await;
    portal.reach("file", |p| p.files.len() == 1).await;
    assert_eq!(opened.site.service.programs(), 1);

    let Opened {
        site,
        portal,
        running,
        ..
    } = opened;
    drop(portal);
    running.await.unwrap();
    let since = Instant::now();
    while site.service.programs() > 0 {
        assert!(since.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(site.service.written(), before);

    let seen = site.asked.all().len();
    let mut opened = visit(site, how(ALL)).await;
    let (portal, asked) = (&mut opened.portal, &opened.asked);
    portal
        .reach("page", |_| asked.all()[seen..].iter().any(|a| a == "ready"))
        .await;
    portal.image_after(0).await;
    portal.control(0x76).await;
    portal.until(asked, "pasted-").await;
    let found: Vec<_> = asked.all()[seen..]
        .iter()
        .filter(|line| line.starts_with("found"))
        .cloned()
        .collect();
    assert_eq!(found, ["found,,,"]);
}
