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
    reason = "test helpers outside #[test] functions"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{Codec, KeyInput, KeyKind as Symbol, Payload, PointerInput};
use ostena_frame::{Decoded, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender, decode_stream};
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_webproxy::egress::Egress;
use ostena_webproxy::isolated::bridge::{Bridge, BridgeEnd, Cause, Session};
use ostena_webproxy::isolated::control::Rules;
use ostena_webproxy::isolated::link::{self, Answer, Open};
use ostena_webproxy::{AppOrigin, MemoryJournal};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio_rustls::TlsAcceptor;

const APP: &str = "app.lan.example";
/// The only loopback address excepted from the floor.
const APP_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const NOBODY: u32 = 65534;
const SIZE: (u16, u16) = (800, 600);

const PAGE: &str = r"<!doctype html><title>console</title>
<body style='margin:0;font:20px sans-serif'><input id=i autofocus style='width:300px;height:40px'>
<div id=far style='position:absolute;left:400px;top:0;width:200px;height:200px'>zone</div><script>
const say = (what) => fetch('/say/' + what);
i.oninput = () => say('typed-' + i.value);
far.onclick = (e) => say('click-' + e.clientX + '-' + e.clientY);
far.ondblclick = () => say('double');
fetch('https://other.example/x').then(() => say('foreign'), () => say('alone'));
fetch('/post', { method: 'POST', body: 'x' }).then((r) => say('post-' + r.status), () => say('post-refused'));
const ws = new WebSocket('wss://' + location.host + '/ws');
ws.onerror = () => say('ws-error');
document.onkeydown = (e) => {
  if (e.key === 'F2') say('confirm-' + confirm('Redémarrer ?'));
  if (e.key === 'F3') window.open('/popup');
  if (e.key === 'F4') location.href = '/file';
};
say('ready');
</script>";
const POPUP: &str = "<!doctype html><title>popup</title>popup<script>
fetch('/say/popup');
document.onkeydown = (e) => { fetch('/say/popup-' + e.key).then(() => window.close()); };
</script>";

struct Fixed;

impl Resolver for Fixed {
    fn resolve(
        &self,
        _: &Hostname,
    ) -> impl Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send {
        std::future::ready(Ok(vec![APP_IP.into()]))
    }
}

/// What the application was asked, in order.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<String>>>);

impl Asked {
    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    async fn wait(&self, what: &str) {
        let since = Instant::now();
        while !self.all().iter().any(|line| line == what) {
            assert!(
                since.elapsed() < Duration::from_secs(15),
                "no « {what} » in {:?}",
                self.all()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// The application, its port and the pin of its key.
async fn application(asked: Asked) -> (u16, String) {
    let id = self_signed(KeyKind::EcdsaP256, APP).unwrap();
    let pin = STANDARD.encode(spki_sha256(id.certificate.as_ref()).unwrap());
    let acceptor = TlsAcceptor::from(server_config(&id, Versions::Tls13).unwrap());
    let listener = TcpListener::bind((APP_IP, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, asked) = (acceptor.clone(), asked.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                loop {
                    while !buf.ends_with(b"\r\n\r\n") {
                        match tls.read_u8().await {
                            Ok(byte) => buf.push(byte),
                            Err(_) => return,
                        }
                    }
                    let head = String::from_utf8(std::mem::take(&mut buf)).unwrap();
                    let line = head.lines().next().unwrap();
                    let path = line.split(' ').nth(1).unwrap().to_owned();
                    let what = path.strip_prefix("/say/").unwrap_or(line).to_owned();
                    asked.0.lock().unwrap().push(what);
                    if line.starts_with("POST") {
                        let mut body = [0; 1];
                        let _ = tls.read_exact(&mut body).await;
                    }
                    let (extra, body) = match path.as_str() {
                        "/" => ("", PAGE),
                        "/popup" => ("", POPUP),
                        "/file" => ("Content-Disposition: attachment\r\n", "secret"),
                        _ => ("", "ok"),
                    };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{extra}\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if tls.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, pin)
}

fn egress(port: u16) -> Arc<Egress<Scope<Fixed>>> {
    let spec = PolicySpec {
        gateway_group: "web-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec!["1-65535".into()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.2/32".into(),
            reason: "tests: application sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let scope = Scope::new(
        Arc::new(CompiledPolicy::compile(&spec, Mode::Development).unwrap()),
        SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        Fixed,
    );
    let origin = AppOrigin::parse(&format!("https://{APP}:{port}")).unwrap();
    Arc::new(Egress::new(
        Arc::new(scope),
        vec![origin],
        Duration::from_secs(5),
    ))
}

/// The service, killed with its browsers at the end.
struct Service {
    dir: PathBuf,
    process: Child,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts `ostena webiso run`; `None` without a browser to test.
async fn service(name: &str) -> Option<Service> {
    let Some(browser) = std::env::var_os("OSTENA_TEST_BROWSER") else {
        eprintln!("skipped: OSTENA_TEST_BROWSER is not set");
        return None;
    };
    let dir = std::env::temp_dir().join(format!("ostena-browser-{}-{name}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let copied = Command::new("cp")
        .arg(env!("CARGO_BIN_EXE_ostena"))
        .arg(dir.join("ostena"))
        .status();
    assert!(copied.unwrap().success());
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    // The service serves the account of the test, which stands for the
    // agent, and never runs as root.
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap();
    let agent = passwd
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields[2] == uid.to_string())
        .map(|fields| fields[0].to_owned())
        .unwrap();
    let sockets = dir.join("run");
    std::fs::create_dir(&sockets).unwrap();
    std::fs::set_permissions(&sockets, std::fs::Permissions::from_mode(0o711)).unwrap();
    let config = dir.join("webiso.toml");
    std::fs::write(
        &config,
        format!(
            "mode = \"development\"\n[webiso]\nsocket_dir = {sockets:?}\n\
             agent_account = {agent:?}\nbrowser_path = {browser:?}\nmax_sessions = 1\n"
        ),
    )
    .unwrap();
    let mut command = Command::new(dir.join("ostena"));
    command.args(["webiso", "run", "--config"]).arg(&config);
    if uid == 0 {
        std::os::unix::fs::chown(&sockets, Some(NOBODY), Some(NOBODY)).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
        command.uid(NOBODY).gid(NOBODY);
    }
    let service = Service {
        process: command.spawn().unwrap(),
        dir,
    };
    let socket = service.dir.join("run").join(link::SOCKET);
    for _ in 0..500 {
        if UnixStream::connect(&socket).await.is_ok() {
            return Some(service);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the service does not listen");
}

/// The page of the portal: it reads the frames and keeps what they show.
struct Portal {
    stream: DuplexStream,
    buf: Vec<u8>,
    receiver: Receiver,
    sender: Sender,
    size: Option<(u16, u16)>,
    images: u32,
    notices: Vec<String>,
    closed: Option<u16>,
}

impl Portal {
    async fn new(stream: DuplexStream) -> Self {
        let mut portal = Self {
            stream,
            buf: Vec::new(),
            receiver: Receiver::new(),
            sender: Sender::new(Direction::ToGateway),
            size: None,
            images: 0,
            notices: Vec::new(),
            closed: None,
        };
        portal
            .send(&Payload::Hello {
                versions: SUPPORTED_VERSIONS,
                capabilities: 0,
            })
            .await;
        portal
    }

    async fn send(&mut self, payload: &Payload<'_>) {
        let mut out = Vec::new();
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    /// Reads one frame; `false` at the end.
    async fn read(&mut self) -> bool {
        loop {
            if let Decoded::Frame(frame, used) =
                decode_stream(&self.buf, Direction::ToBrowser).unwrap()
            {
                self.receiver.accept(&frame).unwrap();
                let more = frame.header.flags.more();
                let mut version = None;
                match frame.payload {
                    Payload::HelloAck { version: v, .. } => version = Some(v),
                    Payload::DisplaySize(size) => self.size = Some((size.width, size.height)),
                    Payload::DisplayUpdate { codec, .. } => {
                        assert_eq!(codec, Codec::Jpeg);
                        assert!(self.size.is_some());
                        self.images += u32::from(!more);
                    }
                    Payload::Notice(text) => self.notices.push(text.as_str().to_owned()),
                    Payload::Close { reason } => self.closed = Some(reason),
                    _ => {}
                }
                self.buf.drain(..used);
                if let Some(version) = version {
                    self.receiver.set_version(version);
                    self.sender.set_version(version);
                }
                return true;
            }
            if self.stream.read_buf(&mut self.buf).await.unwrap() == 0 {
                return false;
            }
        }
    }

    /// Reads while `asked` waits for `what`: the images must flow.
    async fn until(&mut self, asked: &Asked, what: &str) {
        tokio::select! {
            () = asked.wait(what) => {}
            () = async { while self.read().await {} } => panic!("closed before {what}"),
        }
    }

    async fn image_after(&mut self, count: u32) {
        while self.images <= count {
            assert!(self.read().await);
        }
    }

    async fn key(&mut self, code: u32) {
        for pressed in [true, false] {
            self.send(&Payload::Key(KeyInput {
                code,
                kind: Symbol::Keysym,
                pressed,
                modifiers: 0,
            }))
            .await;
        }
    }

    async fn pointer(&mut self, x: u16, y: u16, buttons: u8) {
        self.send(&Payload::Pointer(PointerInput {
            x,
            y,
            buttons,
            wheel_x: 0,
            wheel_y: 0,
        }))
        .await;
    }
}

struct Opened {
    service: Service,
    portal: Portal,
    asked: Asked,
    journal: Arc<MemoryJournal>,
    running: tokio::task::JoinHandle<BridgeEnd>,
}

/// Opens the application in a browser, as the agent does.
async fn open(name: &str, read_only: bool) -> Option<Opened> {
    let service = service(name).await?;
    let asked = Asked::default();
    let (port, pin) = application(asked.clone()).await;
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
