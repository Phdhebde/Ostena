//! A native desktop session across the loss of the active node (ADR-0041,
//! section 8): the link, the pump and the recording of the real agent, two
//! real cores; the screen of the target is played by the test.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ostena_crypto::sha256::{self, Hasher};
use ostena_platform::private_file::{self, Reader};
use ostena_rfb::framebuffer::{Framebuffer, Limits as ScreenLimits, Rect};
use ostena_rfb::recording::{self as screen, FREEZE, INTERVAL, ScreenRecording};
use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, LinkState, SystemClock};
use ostena_tunnel::recording::{
    BUFFER, DESKTOP_BUFFER, DESKTOP_RESERVE, Growth, Options, QUEUE, Reserve, Resume, run,
};
use tokio::sync::mpsc;

use super::*;

const WIDTH: u16 = 640;
const HEIGHT: u16 = 480;
/// A picture of noise: nothing the encoder can shrink.
const PICTURE: u64 = WIDTH as u64 * HEIGHT as u64 * 3 / 2;
const MIB: u64 = 1024 * 1024;

/// The files of an agent, its certificate known to the cores that start
/// afterwards.
fn enrolled(duo: &Duo) -> [u8; 32] {
    let dir = duo.site.dir.join("desktop-agent");
    std::fs::create_dir_all(&dir).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let id = Uuid::random().unwrap().to_string();
    let certificate = duo
        .site
        .pki
        .issuing
        .issue_agent(&key.verifying_key(), GROUP, &id, valid())
        .unwrap();
    std::fs::write(dir.join("agent.crt"), pem_certificate(&certificate)).unwrap();
    // SECRET-EXPOSURE: test only, the file `agent enroll` would write.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(
        dir.join("agent.key"),
        pem_private_key(&pkcs8).expose_secret(),
    )
    .unwrap();
    let print = fingerprint(&certificate);
    register(&duo.site, &print);
    print
}

/// The link of this agent with both cores.
async fn link(duo: &Duo) -> Arc<AgentLink> {
    let dir = duo.site.dir.join("desktop-agent");
    let term = ostena_tunnel::term::KnownTerm::open(dir.join("core.term"), |path, bytes| {
        private_file::create(path, bytes, Reader::CurrentProcess)
    });
    let link = Arc::new(AgentLink::spawn(LinkParams {
        core_addresses: [&duo.site.a, &duo.site.b]
            .map(|node| format!("127.0.0.1:{}", node.tunnel))
            .to_vec(),
        known_term: Arc::new(term.unwrap()),
        certificate: dir.join("agent.crt"),
        private_key: dir.join("agent.key"),
        root: duo.site.pki.root_anchor(),
        hello: Hello {
            agent_version: "test".into(),
            gateway_group: Uuid::parse(GROUP).unwrap(),
            config_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        transport: ostena_tunnel::TransportMode::Auto,
        limits: Limits::default(),
        backoff: Backoff::default(),
        clock: Arc::new(SystemClock),
        write_key: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
    }));
    let start = Instant::now();
    while !matches!(link.status().state, LinkState::Connected { .. }) {
        assert!(start.elapsed() < WAIT, "{:?}", link.status());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    link
}

/// A desktop whose screen changes everywhere, all the time.
struct Desktop {
    place: Place,
    screen: ScreenRecording,
    stop: Arc<AtomicBool>,
    /// `false`: the recording was lost.
    drawing: JoinHandle<bool>,
    /// The digest and the length of everything recorded: the memory of the
    /// test is that of the agent.
    written: JoinHandle<([u8; 32], u64)>,
    pump: JoinHandle<Result<(), ostena_tunnel::TunnelError>>,
}

impl Desktop {
    async fn open(
        duo: &Duo,
        (link, certificate): (&Arc<AgentLink>, &[u8; 32]),
        reserve: &Arc<Reserve>,
        grace: Duration,
    ) -> Self {
        let place = Place::open(duo, &duo.site.a, "vnc", certificate);
        let channel = link
            .open_channel(place.session, StreamClass::Recording)
            .await
            .unwrap();
        let (screen, feed) = ScreenRecording::start(screen::Options {
            session: place.session.to_bytes(),
            started_ms: ostena_audit::unix_now_ms(),
            budget: screen::BUDGET,
            freeze: FREEZE,
        });
        // What goes to the pump.
        let (to_copy, mut pieces) = mpsc::channel::<Vec<u8>>(1);
        let (to_pump, queue) = mpsc::channel(QUEUE);
        tokio::spawn(feed.forward(to_copy));
        let written = tokio::spawn(async move {
            let (mut all, mut len) = (Hasher::new(), 0);
            while let Some(piece) = pieces.recv().await {
                all.update(&piece);
                len += piece.len() as u64;
                if to_pump.send(piece).await.is_err() {
                    break;
                }
            }
            (all.finish(), len)
        });
        let options = Options {
            growth: Some(Growth {
                reserve: reserve.clone(),
                most: DESKTOP_BUFFER - BUFFER,
            }),
            resume: Some(Resume {
                link: link.clone(),
                session: place.session,
                grace,
            }),
            ..Options::default()
        };
        let pump = tokio::spawn(run(queue, channel, options));
        let stop = Arc::new(AtomicBool::new(false));
        let drawing = tokio::spawn(draw(screen.clone(), stop.clone()));
        Self {
            place,
            screen,
            stop,
            drawing,
            written,
            pump,
        }
    }

    /// Bytes shown and recorded.
    fn bytes(&self) -> u64 {
        self.screen.counters().bytes
    }

    fn pictures(&self) -> u64 {
        self.screen.counters().pictures
    }

    /// Waits for `n` pictures more.
    async fn goes_on(&self, n: u64) {
        let (start, before) = (Instant::now(), self.pictures());
        while self.pictures() < before + n {
            assert!(start.elapsed() < WAIT, "frozen at {before} pictures");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until it is frozen; what was shown then.
    async fn frozen(&self) -> u64 {
        let start = Instant::now();
        loop {
            let before = self.bytes();
            tokio::time::sleep(INTERVAL * 8).await;
            if self.bytes() == before {
                return before;
            }
            assert!(start.elapsed() < WAIT, "never frozen");
        }
    }
}

/// What the relay does with a target that always has something new: nothing
/// is taken from it while the session is frozen.
async fn draw(screen: ScreenRecording, stop: Arc<AtomicBool>) -> bool {
    let mut fb = Framebuffer::new(WIDTH, HEIGHT, &ScreenLimits::default()).unwrap();
    let whole = Rect {
        x: 0,
        y: 0,
        width: WIDTH,
        height: HEIGHT,
    };
    let mut noise = 1u32;
    while !stop.load(Ordering::SeqCst) {
        screen.room().await;
        let pixels: Vec<u32> = (0..fb.pixels().len())
            .map(|_| {
                noise ^= noise << 13;
                noise ^= noise >> 17;
                noise ^= noise << 5;
                noise & 0x00ff_ffff
            })
            .collect();
        fb.put(&whole, &pixels).unwrap();
        screen.region(&whole);
        if !screen.picture(&fb) {
            return false;
        }
        tokio::time::sleep(INTERVAL).await;
    }
    true
}

fn resident() -> u64 {
    ostena_platform::memory::resident_bytes().unwrap()
}

/// The active node dies under two desktops that draw without a pause: they
/// freeze once their memory is full, go on when the other core is there, and
/// their recordings hold every picture shown, once. A third one, with a
/// shorter grace, is cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desktop_freezes_then_goes_on_on_the_other_node() {
    let Some(bin) = postgresql() else { return };
    let mut print = [0; 32];
    let (mut duo, core_a, mut core_b) = serving_with(bin, |duo| print = enrolled(duo)).await;
    let link = link(&duo).await;
    let agent = (&link, &print);
    let reserve = Arc::new(Reserve::new(DESKTOP_RESERVE));
    let grace = Duration::from_secs(60);
    let desktops = [
        Desktop::open(&duo, agent, &reserve, grace).await,
        Desktop::open(&duo, agent, &reserve, grace).await,
    ];
    let short = Desktop::open(&duo, agent, &reserve, Duration::from_secs(2)).await;
    for desktop in desktops.iter().chain([&short]) {
        desktop.goes_on(5).await;
    }
    assert_eq!(reserve.left(), DESKTOP_RESERVE, "taken without a loss");
    let resident_before = resident();
    let before = desktops.each_ref().map(Desktop::bytes);
    duo.lose(0, core_a).await;

    // At the end of its grace, the session is cut: its pump says what the
    // core never had, and nothing more is recorded.
    let lost = tokio::time::timeout(WAIT, short.pump).await.unwrap();
    let lost = lost.unwrap().unwrap_err().to_string();
    assert!(lost.contains("non acquitt"), "{lost}");
    assert!(!short.drawing.await.unwrap(), "the recording is lost");

    // The buffer, what waits before it, and the picture above the threshold.
    let bound = (DESKTOP_BUFFER + FREEZE) as u64 + (QUEUE as u64 + 4) * PICTURE;
    for (desktop, before) in desktops.iter().zip(before) {
        let more = desktop.frozen().await - before;
        assert!(more >= 6 * MIB, "{more}: frozen too soon");
        assert!(more <= bound, "{more} bytes shown and not kept by a core");
        assert!(!desktop.pump.is_finished());
        eprintln!("frozen {} KiB after the loss", more / 1024);
    }
    let taken = DESKTOP_RESERVE - reserve.left();
    assert!(taken <= 2 * (DESKTOP_BUFFER - BUFFER), "{taken}");
    eprintln!(
        "resident: {} KiB before the loss, {} KiB with two sessions frozen",
        resident_before / 1024,
        resident() / 1024
    );

    ok(&Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n"));
    core_b.wait("\"core.started\"", 1);
    let start = Instant::now();
    for desktop in desktops {
        desktop.goes_on(5).await;
        eprintln!("image back {:?} after the core", start.elapsed());
        desktop.stop.store(true, Ordering::SeqCst);
        assert!(desktop.drawing.await.unwrap());
        desktop.screen.finish(EndReason::Closed);
        desktop.pump.await.unwrap().unwrap();
        let (written, len) = desktop.written.await.unwrap();
        assert_eq!(len, desktop.screen.counters().bytes);
        let place = &desktop.place;
        let (site, b) = (&duo.site, &duo.site.b);
        wait_for("the seal", || place.row(site, b, "state") == "sealed");
        assert_eq!(place.segments(&duo, b), 2);
        let kept = place.whole(site, b, b);
        assert_eq!((kept.len() as u64, sha256::digest(&kept)), (len, written));
    }
    assert_eq!(reserve.left(), DESKTOP_RESERVE, "given back");
    verified_with_files(&duo, &duo.site.b, &duo.site.b);
    link.stop().await;
    core_b.stop();
}
