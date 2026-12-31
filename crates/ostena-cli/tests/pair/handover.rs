//! The sessions of the portal across the loss and the planned handover of
//! the active node (ADR-0041, section 9): two real cores with their portal,
//! the real agent, a real OpenSSH server, a scripted VNC server and a small
//! web application. The test plays the pages, with the protocol core of the
//! portal itself (`ostena-web-client`).
//!
//! The scope control refuses the addresses of the host of the agent as
//! targets: the agent is in a network namespace of its own. The tests need
//! root, `ip netns` and `sshd`, and say so when they are skipped.

use std::convert::Infallible;

use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::TokioIo;
use ostena_common::api::portal::{
    ResourceVnc, ResourceWeb, VncCredentials, VncLegacy, VncSecurity, WebAuth, WebMode,
};
use ostena_core::functions::Functions;
use ostena_core::inventory::{
    self, Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, VncSettings, WebSettings,
};
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_frame::FrameType;
use ostena_rfb::server::{ClientMessage, ClientProgress, parse_client_message};
use ostena_web_client::Session;
use ostena_ws::Opcode;
use tokio_rustls::rustls::pki_types::ServerName;

use super::*;

const PORTAL: &str = "portal.lab";
const APPS: &str = "apps.lab";
/// Lines the shell of the target writes, across the switch.
const LINES: usize = 300;
/// Close codes of the gateway (`ostena_core::web::gateway`).
const REFUSED: u16 = 4004;
const RETRY: u16 = 4005;

// ------------------------------------------------------------ the network

/// The namespace of the agent, and the wire to it: this host is `.1` for the
/// cores and `.3` for the targets, which may not have the address of a core.
struct Net {
    name: String,
    prefix: String,
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Net {
    fn new() -> Option<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let (pid, n) = (std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let name = format!("op{n}-{pid}");
        if !ip(&["netns", "add", &name]) {
            return None;
        }
        let net = Self {
            prefix: format!("10.{}.{}", 217 + n % 8, pid % 250),
            name,
        };
        let (here, there) = (format!("op{n}h{pid}"), format!("op{n}t{pid}"));
        let (one, two) = (
            format!("{}.1/24", net.prefix),
            format!("{}.2/24", net.prefix),
        );
        let three = format!("{}.3/24", net.prefix);
        let link = ["link", "add", &here, "type", "veth", "peer", "name", &there];
        let done = ip(&[&link[..], &["netns", &net.name]].concat())
            && ip(&["addr", "add", &one, "dev", &here])
            && ip(&["addr", "add", &three, "dev", &here])
            && ip(&["link", "set", &here, "up"])
            && ip(&["-n", &net.name, "addr", "add", &two, "dev", &there])
            && ip(&["-n", &net.name, "link", "set", &there, "up"])
            && ip(&["-n", &net.name, "link", "set", "lo", "up"]);
        done.then_some(net)
    }

    fn host(&self) -> String {
        format!("{}.1", self.prefix)
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        ip(&["netns", "del", &self.name]);
    }
}

// ------------------------------------------------------------ the targets

fn sshd(dir: &Path, host: &str) -> (Running, u16) {
    std::fs::create_dir_all(dir).unwrap();
    // As the packages of the distribution do for root.
    let _ = std::fs::create_dir_all("/run/sshd");
    let port = free_port();
    let at = dir.display();
    ok(&Command::new("ssh-keygen")
        .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f"])
        .arg(dir.join("host"))
        .output()
        .unwrap());
    std::fs::write(dir.join("authorized"), "").unwrap();
    std::fs::write(
        dir.join("sshd.conf"),
        format!(
            "Port {port}\nListenAddress {host}\nHostKey {at}/host\nPidFile none\nUsePAM no\n\
             StrictModes no\nPermitRootLogin prohibit-password\nPasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nAuthorizedKeysFile {at}/authorized\n"
        ),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("sshd.log")).unwrap();
    let child = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f"])
        .arg(dir.join("sshd.conf"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let running = Running(child);
    wait_for("sshd", || {
        std::net::TcpStream::connect((host, port)).is_ok()
    });
    (running, port)
}

const WIDTH: u16 = 64;
const HEIGHT: u16 = 16;
/// The keys a VNC target was sent: pressed or not, keysym.
type Keys = Arc<Mutex<Vec<(bool, u32)>>>;

/// A VNC server in RFB 3.8 without authentication: a key pressed paints a
/// column.
async fn vnc_target(host: &str) -> (u16, Keys) {
    let listener = TcpListener::bind((host, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let keys = Keys::default();
    let seen = keys.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(vnc_serve(stream, seen.clone()));
        }
    });
    (port, keys)
}

async fn vnc_serve(mut s: TcpStream, keys: Keys) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n").await?;
    let mut version = [0u8; 12];
    s.read_exact(&mut version).await?;
    s.write_all(&[1, 1]).await?;
    let mut one = [0u8; 1];
    s.read_exact(&mut one).await?;
    s.write_all(&[0; 4]).await?;
    s.read_exact(&mut one).await?;
    let mut init = Vec::new();
    init.extend(WIDTH.to_be_bytes());
    init.extend(HEIGHT.to_be_bytes());
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend([0, 0, 0, 3]);
    init.extend(b"kvm");
    s.write_all(&init).await?;
    let paint = |x: u16, w: u16, h: u16, colour: u32| {
        let mut update = vec![0, 0, 0, 1];
        for v in [x, 0, w, h] {
            update.extend(v.to_be_bytes());
        }
        update.extend(0i32.to_be_bytes());
        for _ in 0..u32::from(w) * u32::from(h) {
            update.extend(colour.to_le_bytes());
        }
        update
    };
    let mut buf = Vec::new();
    loop {
        let message = match parse_client_message(&buf) {
            Ok(ClientProgress::Message(n, message)) => {
                buf.drain(..n);
                message
            }
            Ok(ClientProgress::More(_)) => {
                if s.read_buf(&mut buf).await? == 0 {
                    return Ok(());
                }
                continue;
            }
            Err(e) => panic!("{e}"),
        };
        match message {
            ClientMessage::UpdateRequest {
                incremental: false,
                rect,
            } => {
                let whole = rect.width > 1;
                let (w, h) = if whole { (WIDTH, HEIGHT) } else { (1, 1) };
                s.write_all(&paint(0, w, h, 0x0011_2233)).await?;
            }
            ClientMessage::Key { down, keysym } => {
                keys.lock().unwrap().push((down, keysym));
                if down {
                    let x = u16::try_from(keysym % u32::from(WIDTH)).unwrap();
                    s.write_all(&paint(x, 1, HEIGHT, keysym.wrapping_mul(0x0101)))
                        .await?;
                }
            }
            _ => {}
        }
    }
}

/// The requests an application was sent: their targets.
type Asked = Arc<Mutex<Vec<String>>>;

/// A web application, its key and what it was asked.
async fn web_target(host: &str) -> (u16, String, Asked) {
    let identity = self_signed(KeyKind::EcdsaP256, "app.lab").unwrap();
    let pin = hex(&spki_sha256(identity.certificate.as_ref()).unwrap());
    let tls = server_config(&identity, Versions::Tls13).unwrap();
    let listener = TcpListener::bind((host, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Asked::default();
    let seen = asked.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (tls, seen) = (tls.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(tls) = tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |request: Request<_>| {
                    let _: &hyper::body::Incoming = request.body();
                    let path = request.uri().path().to_owned();
                    // The application knows its user by its own cookie,
                    // which stays on the agent.
                    let known = request.headers().get("cookie").is_some();
                    seen.lock().unwrap().push(path.clone());
                    let answer = Response::builder()
                        .header("content-type", "text/plain")
                        .header("set-cookie", "app=1; Path=/")
                        .body(Full::new(Bytes::from(format!("{path} known={known}"))))
                        .unwrap();
                    async move { Ok::<_, Infallible>(answer) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (port, pin, asked)
}

// ----------------------------------------------------------- the browsers

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// How a browser reaches the portal: one of the two nodes answers.
#[derive(Clone)]
struct Browser {
    ports: [u16; 2],
    config: Arc<tokio_rustls::rustls::ClientConfig>,
    /// The cookie of the login session.
    cookie: String,
    /// The address it comes from.
    from: std::net::Ipv4Addr,
}

impl Browser {
    /// A connection to node `i`, if it listens.
    async fn connect(&self, i: usize, name: &str) -> Option<Tls> {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((self.from, 0).into()).unwrap();
        let to = ([127, 0, 0, 1], self.ports[i]).into();
        let tcp = socket.connect(to).await.ok()?;
        tcp.set_nodelay(true).unwrap();
        let name = ServerName::try_from(name.to_owned()).unwrap();
        tokio_rustls::TlsConnector::from(self.config.clone())
            .connect(name, tcp)
            .await
            .ok()
    }

    /// One request to node `i`: status, headers, body.
    async fn send(
        &self,
        i: usize,
        host: &str,
        request: Request<Full<Bytes>>,
    ) -> Option<(u16, HeaderMap, String)> {
        let tls = self.connect(i, host).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .ok()?;
        tokio::spawn(connection);
        let answer = sender.send_request(request).await.ok()?;
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        let body = answer.into_body().collect().await.ok()?.to_bytes();
        Some((status, headers, String::from_utf8_lossy(&body).into_owned()))
    }

    /// `POST /api/v1/access` on node `i`.
    async fn access(&self, i: usize, body: &str) -> serde_json::Value {
        let request = Request::post("/api/v1/access")
            .header("host", PORTAL)
            .header("origin", format!("https://{PORTAL}"))
            .header("sec-fetch-site", "same-origin")
            .header("cookie", &self.cookie)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap();
        let (status, _, body) = self.send(i, PORTAL, request).await.unwrap();
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// A page of the application of `host`, with the cookie of that host.
    async fn page(
        &self,
        i: usize,
        (host, cookie): (&str, &str),
        path: &str,
    ) -> Option<(u16, HeaderMap, String)> {
        let request = Request::get(path)
            .header("host", host)
            .header("cookie", cookie)
            .body(Full::default())
            .unwrap();
        self.send(i, host, request).await
    }

    /// The WebSocket of the gateway of node `i`, with these sub-protocols.
    async fn socket(&self, i: usize, protocols: &str) -> Option<Socket> {
        let mut tls = self.connect(i, PORTAL).await?;
        let head = format!(
            "GET /api/v1/gateway HTTP/1.1\r\nhost: {PORTAL}\r\norigin: https://{PORTAL}\r\n\
             cookie: {}\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
             sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             sec-websocket-protocol: ostena-frame.v1, {protocols}\r\n\r\n",
            self.cookie
        );
        tls.write_all(head.as_bytes()).await.ok()?;
        let mut raw = Vec::new();
        loop {
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let rest = raw.split_off(at + 4);
                let head = String::from_utf8(raw).unwrap();
                assert!(head.starts_with("HTTP/1.1 101"), "{head}");
                return Some(Socket { tls, raw: rest });
            }
            if tls.read_buf(&mut raw).await.unwrap_or(0) == 0 {
                return None;
            }
        }
    }
}

/// What a WebSocket gives.
enum Got {
    Frame(Vec<u8>),
    /// Its close code, 1006 without a word, and its reason.
    Closed(u16, String),
}

struct Socket {
    tls: Tls,
    raw: Vec<u8>,
}

impl Socket {
    /// `false`: the connection is lost.
    async fn send(&mut self, frame: &[u8]) -> bool {
        let mut out = Vec::new();
        ostena_ws::client::encode(Opcode::Binary, true, frame, [7, 1, 9, 3], &mut out);
        self.tls.write_all(&out).await.is_ok()
    }

    async fn next(&mut self) -> Got {
        loop {
            if let Some((used, frame)) = ostena_ws::client::decode(&self.raw) {
                let (opcode, payload) = (frame.opcode, frame.payload.to_vec());
                self.raw.drain(..used);
                if opcode == Opcode::Close as u8 {
                    let code = payload
                        .first_chunk()
                        .map_or(1005, |c| u16::from_be_bytes(*c));
                    let reason = String::from_utf8_lossy(payload.get(2..).unwrap_or(&[]));
                    return Got::Closed(code, reason.into_owned());
                }
                if opcode == Opcode::Binary as u8 {
                    return Got::Frame(payload);
                }
                continue;
            }
            if self.tls.read_buf(&mut self.raw).await.unwrap_or(0) == 0 {
                return Got::Closed(1006, String::new());
            }
        }
    }
}

fn ticket() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(ostena_crypto::rand::array::<32>().unwrap())
}

/// The page of a terminal or of a desktop.
struct Page {
    browser: Browser,
    client: Session,
    socket: Option<Socket>,
    ticket: String,
    /// What the terminal showed.
    shown: String,
    /// The pictures a desktop received.
    pictures: usize,
    /// The reason of the Close frame.
    closed: Option<u16>,
}

impl Page {
    async fn open(browser: &Browser, i: usize, ask: &str) -> Self {
        let grant = browser.access(i, ask).await;
        let ticket = ticket();
        let protocols = format!(
            "ostena-grant.{}, ostena-ticket.{ticket}",
            grant["grant"].as_str().unwrap()
        );
        let mut client = Session::new();
        if ask.contains("vnc") {
            client.hello_graphics(4).unwrap();
        } else {
            client.hello().unwrap();
        }
        let mut page = Self {
            browser: browser.clone(),
            client,
            socket: browser.socket(i, &protocols).await,
            ticket,
            shown: String::new(),
            pictures: 0,
            closed: None,
        };
        page.until("a session to resume", |p| p.client.resumable())
            .await;
        page
    }

    /// Sends what waits; a failure shows at the next read.
    async fn flush(&mut self) {
        while let Some(frame) = self.client.next_frame().unwrap() {
            if let Some(socket) = &mut self.socket {
                socket.send(&frame).await;
            }
        }
    }

    fn take(&mut self, frame: &[u8]) -> u8 {
        let received = self.client.receive(frame).unwrap();
        self.shown
            .push_str(&String::from_utf8_lossy(&received.data));
        if self.client.take_graphics().is_some() {
            self.pictures += 1;
        }
        if received.frame_type == FrameType::Close as u8 {
            self.closed = Some(received.code);
        }
        received.frame_type
    }

    /// Lives until `done`, or fails with `what`.
    async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let limit = tokio::time::Instant::now() + WAIT;
        while !done(self) {
            self.flush().await;
            let socket = self.socket.as_mut().expect(what);
            let wait = Duration::from_millis(100);
            match tokio::time::timeout(wait, socket.next()).await {
                Ok(Got::Frame(frame)) => {
                    self.take(&frame);
                }
                Ok(Got::Closed(code, reason)) => {
                    self.socket = None;
                    assert!(done(self), "{what}: closed {code} {reason}: {}", self.shown);
                }
                // The timer of the page.
                Err(_) => self.client.acknowledge().unwrap(),
            }
            assert!(
                tokio::time::Instant::now() < limit,
                "{what}: {}",
                self.shown
            );
        }
        self.flush().await;
    }

    /// Reads until the connection is lost.
    async fn lost(&mut self) {
        let mut socket = self.socket.take().unwrap();
        loop {
            match tokio::time::timeout(WAIT, socket.next()).await.unwrap() {
                Got::Frame(frame) => {
                    self.take(&frame);
                }
                Got::Closed(code, reason) => {
                    assert!([1001, 1006, RETRY].contains(&code), "{code} {reason}");
                    assert_eq!(self.closed, None);
                    return;
                }
            }
        }
    }

    /// What `browser` gets for the resumption of this page, if a node
    /// answers.
    async fn try_as(&self, browser: &Browser, shown: &str, next: &str) -> Option<(Socket, Got)> {
        let protocols = format!("ostena-resume.{shown}, ostena-ticket.{next}");
        for i in [0, 1] {
            if let Some(mut socket) = browser.socket(i, &protocols).await {
                let got = tokio::time::timeout(WAIT, socket.next()).await.unwrap();
                return Some((socket, got));
            }
        }
        None
    }

    /// Tries, as the page does, until the session is back.
    async fn resume(&mut self) {
        let start = Instant::now();
        // Nobody resumes it: the agent says first where it is.
        let next = ticket();
        loop {
            assert!(start.elapsed() < WAIT, "never resumed");
            match self.try_as(&self.browser, &self.ticket, &next).await {
                Some((mut socket, Got::Frame(frame))) => {
                    let resume = self.client.resume().unwrap();
                    assert!(socket.send(&resume).await);
                    assert_eq!(self.take(&frame), FrameType::Resume as u8);
                    self.socket = Some(socket);
                    self.ticket = next;
                    self.flush().await;
                    return;
                }
                Some((_, Got::Closed(code, reason))) => {
                    assert!([RETRY, 1006].contains(&code), "{code} {reason}");
                }
                None => {}
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The refusal of a resumption that must not succeed.
    async fn refused(&self, browser: &Browser, shown: &str) -> String {
        match self.try_as(browser, shown, &ticket()).await {
            Some((_, Got::Closed(REFUSED, reason))) => reason,
            Some((_, Got::Closed(code, reason))) => panic!("{code} {reason}"),
            Some((_, Got::Frame(_))) => panic!("a stolen session"),
            None => panic!("no node answers"),
        }
    }

    fn key(&mut self, keysym: u32) {
        self.client.keysym(keysym, true).unwrap();
        self.client.keysym(keysym, false).unwrap();
    }
}

// --------------------------------------------------------------- the site

/// The portal of both nodes, and their addresses for the agent.
fn with_portal(site: &Site, net: &Net, ports: [u16; 2]) {
    use ostena_common::secret::SecretBytes;
    let host = net.host();
    let totp = SecretBytes::from(ostena_crypto::rand::array::<32>().unwrap().to_vec());
    for (node, port) in [&site.a, &site.b].into_iter().zip(ports) {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let names = [&host, "127.0.0.1", PORTAL, &format!("*.{APPS}")];
        let certificate = site
            .pki
            .root
            .sign_server(&key.verifying_key(), &names, valid())
            .unwrap();
        std::fs::write(node.dir.join("server.pem"), pem_certificate(&certificate)).unwrap();
        for (name, bytes) in [("server", &pem_private_key(&pkcs8)), ("totp", &totp)] {
            let path = node.dir.join("credentials").join(format!("{name}.key"));
            // SECRET-EXPOSURE: test key, as systemd hands it over.
            #[expect(clippy::disallowed_methods)]
            std::fs::write(&path, bytes.expose_secret()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let tunnel = format!("tunnel_listen = \"127.0.0.1:{}\"", node.tunnel);
        let mut config = std::fs::read_to_string(node.config()).unwrap();
        assert!(config.contains(&tunnel));
        config = config.replace(
            &tunnel,
            &format!("tunnel_listen = \"{host}:{}\"", node.tunnel),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut config,
            format_args!(
                "[core.login]\nlisten = \"127.0.0.1:{}\"\n\
                 totp_key = {{ credential = \"totp.key\" }}\nssh_hosts = [\"bastion.lab\"]\n\
                 [core.web]\nlisten = \"127.0.0.1:{port}\"\norigin = \"https://{PORTAL}\"\n\
                 apps_domain = \"{APPS}\"\n",
                free_port()
            ),
        );
        std::fs::write(node.config(), config).unwrap();
    }
}

fn agent(site: &Site, net: &Net) -> Agent {
    let dir = site.dir.join("agent");
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let id = Uuid::random().unwrap().to_string();
    let certificate = site
        .pki
        .issuing
        .issue_agent(&key.verifying_key(), GROUP, &id, valid())
        .unwrap();
    register(site, &fingerprint(&certificate));
    std::fs::write(dir.join("agent.crt"), pem_certificate(&certificate)).unwrap();
    // SECRET-EXPOSURE: test only, the file `agent enroll` would write.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(
        dir.join("agent.key"),
        pem_private_key(&pkcs8).expose_secret(),
    )
    .unwrap();
    let path = |name: &str| dir.join(name).display().to_string();
    let (host, prefix) = (net.host(), &net.prefix);
    std::fs::write(
        dir.join("agent.toml"),
        format!(
            "mode = \"development\"\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_addresses = [\"{host}:{}\", \"{host}:{}\"]\n\
             tls_certificate = \"{}\"\ntls_private_key = \"{}\"\ntls_core_ca = \"{}\"\n\
             replay_journal = \"{}\"\ncontrol_endpoint = \"{}\"\n\
             [[agent.scope.allow]]\nnetworks = [\"{prefix}.0/24\"]\nports = [\"1-65535\"]\n\
             [agent.sessions]\ndesktop_grace_secs = 60\n\
             [agent.ssh]\nlisten = [\"127.0.0.1:2222\"]\nreconnect_grace_secs = 60\n\
             [agent.vnc]\n[agent.web]\n",
            site.a.tunnel,
            site.b.tunnel,
            path("agent.crt"),
            path("agent.key"),
            site.a.path("root.pem"),
            path("state/replay.journal"),
            path("run/agent.sock"),
        ),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("agent.log")).unwrap();
    let child = Command::new("ip")
        .args(["netns", "exec", &net.name, OSTENA, "agent", "run"])
        .args(["--config", &path("agent.toml")])
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    Agent {
        running: Running(child),
        dir,
    }
}

impl Agent {
    fn wait(&self, needle: &str) {
        let start = Instant::now();
        while !self.log().contains(needle) {
            assert!(start.elapsed() < WAIT, "no {needle} in: {}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn count(&self, needle: &str) -> usize {
        self.log().matches(needle).count()
    }
}

/// The three targets in the inventory, alice allowed on each.
async fn targets(pool: &Pool, host: &str, ports: [u16; 3], dir: &Path, pin: &str) {
    let line = std::fs::read_to_string(dir.join("host.pub")).unwrap();
    let key = ostena_ssh::keys::parse_public_line(&line).unwrap();
    inventory::add_resource(pool, "srv", host, ports[0], "lab", &key)
        .await
        .unwrap();
    let vnc = VncSettings::of(&ResourceVnc {
        port: ports[1],
        security: VncSecurity::Legacy,
        target_name: None,
        certificate_sha256: None,
        legacy: vec![VncLegacy::None],
        credentials: VncCredentials::None,
    })
    .unwrap();
    let web = WebSettings::of(&ResourceWeb {
        origins: vec![format!("https://{host}:{}", ports[2])],
        spki_sha256: vec![pin.to_owned()],
        mode: WebMode::default(),
        tls12: false,
        paths: vec![],
        auth: WebAuth::default(),
    })
    .unwrap();
    for (name, port, vnc, web) in [
        ("kvm", 22, Some(&vnc), None),
        ("app", ports[2], None, Some(&web)),
    ] {
        let target = NewTarget {
            name,
            host,
            port,
            group: "lab",
            ssh_host_key: None,
            rdp: None,
            web,
            vnc,
        };
        inventory::add_resource_by(pool, Admin::Database, &target)
            .await
            .unwrap();
    }
    for (resource, protocol) in [
        ("srv", ostena_policy::Protocol::Ssh),
        ("kvm", ostena_policy::Protocol::Vnc),
        ("app", ostena_policy::Protocol::Web),
    ] {
        inventory::add_account(pool, resource, "root")
            .await
            .unwrap();
        let rule = NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource,
                account: "root",
            },
            protocols: vec![protocol],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(ostena_grant::unix_now() + 86_400),
            schedule: None,
            network: None,
            on_request: false,
        };
        inventory::create_rule(pool, &rule).await.unwrap();
    }
}

/// A login session of `user`: its cookie.
async fn logged_in(pool: &Pool, user: Uuid) -> String {
    let now = ostena_grant::unix_now();
    let (cookie, digest) = ostena_core::web::session::new_cookie().unwrap();
    let session = ostena_core::login::new_session_id().unwrap();
    let mut tx = pool.begin().await.unwrap();
    ostena_core::login::open_web_session(&mut tx, session, user, now, now + 3600)
        .await
        .unwrap();
    let digest: &[u8] = digest.as_ref();
    ostena_core::testing::add_browser_cookie(&mut tx, &session.to_string(), digest, now).await;
    tx.commit().await.unwrap();
    format!("__Host-ostena_session={}", cookie.as_str())
}

/// How the service goes from a to b.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    /// Every process of a dies, b is promoted by hand.
    Loss,
    /// `ostena update pair cede`, then `take`.
    Planned,
}

/// The numbers of `<mark>-<n>-` in `text`, in order.
fn numbers(text: &str, mark: &str) -> Vec<usize> {
    text.split(&format!("{mark}-"))
        .skip(1)
        .filter_map(|rest| rest.split_once('-')?.0.parse().ok())
        .collect()
}

#[expect(clippy::too_many_lines, reason = "one switch, what follows in order")]
async fn sessions_go_on(bin: PathBuf, switch: Switch) {
    let Some(net) = Net::new() else {
        eprintln!("skipped: no network namespace (root and `ip netns` needed)");
        return;
    };
    if !Path::new("/usr/sbin/sshd").exists() {
        eprintln!("skipped: no sshd");
        return;
    }
    let host = format!("{}.3", net.prefix);
    let ports = [free_port(), free_port()];
    let mut duo = Duo::with(bin, |site| {
        with_recordings(site);
        with_portal(site, &net, ports);
    })
    .await;
    let target = duo.site.dir.join("target");
    let (_sshd, ssh) = sshd(&target, &host);
    let (vnc, keys) = vnc_target(&host).await;
    let (web, pin, asked) = web_target(&host).await;

    // The inventory, and the login sessions of two persons.
    let pool = Site::pool(&duo.site.a).await;
    let group = Uuid::parse(GROUP).unwrap();
    let names = ["bastion.lab".to_owned()];
    inventory::create_group(&pool, Some(group), "lab", &names)
        .await
        .unwrap();
    let policy = duo.site.dir.join("policy.toml");
    let allow = format!(
        "[[allow]]\nnetworks = [\"{}.0/24\"]\nports = [\"1-65535\"]\n",
        net.prefix
    );
    std::fs::write(&policy, allow).unwrap();
    let config = duo.site.a.config();
    let set = ["core", "group", "policy", "lab", policy.to_str().unwrap()];
    ok(&ostena(
        &[&set[..], &["--config", &config]].concat(),
        "",
        &[],
    ));
    let alice = inventory::add_user(&pool, "alice", "Alice").await.unwrap();
    let bob = inventory::add_user(&pool, "bob", "Bob").await.unwrap();
    targets(&pool, &host, [ssh, vnc, web], &target, &pin).await;
    let offer = browser_client_config(Offer::X25519MlKem768, &duo.site.pki.root_anchor());
    let page = Browser {
        ports,
        config: offer.unwrap(),
        cookie: logged_in(&pool, alice).await,
        from: std::net::Ipv4Addr::LOCALHOST,
    };
    let as_cookie = |cookie: String| Browser {
        cookie,
        ..page.clone()
    };
    let elsewhere = as_cookie(logged_in(&pool, alice).await);
    let thief = as_cookie(logged_in(&pool, bob).await);
    pool.close().await;

    let agent = agent(&duo.site, &net);
    let mut core_a = Core::start(&duo.site.a);
    core_a.wait("\"core.started\"", 1);
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait(PASSIVE, 1);
    core_a.wait(LINKED, 1);
    for event in [
        "agent.policy_applied",
        "agent.keyset_applied",
        "agent.ssh_identity_ready",
    ] {
        agent.wait(event);
    }
    let config = agent.dir.join("agent.toml");
    let line = Command::new(OSTENA)
        .args(["agent", "ssh-key", "--config", config.to_str().unwrap()])
        .args(["--from", &format!("{}.2", net.prefix), "--pty", "--line"])
        .output()
        .unwrap();
    assert!(line.status.success(), "{}", text(&line));
    std::fs::write(target.join("authorized"), line.stdout).unwrap();

    // The three sessions.
    let ask = |resource: &str, protocol: &str| {
        format!(r#"{{"resource":"{resource}","account":"root","protocol":"{protocol}"}}"#)
    };
    let mut terminal = Page::open(&page, 0, &ask("srv", "ssh")).await;
    terminal.client.resize(100, 30).unwrap();
    let typed =
        format!("stty -echo; for i in $(seq 1 {LINES}); do echo line-$i-; sleep 0.05; done\r");
    terminal.client.input(typed.as_bytes()).unwrap();
    terminal
        .until("the first lines", |p| numbers(&p.shown, "line").len() > 5)
        .await;
    let mut desktop = Page::open(&page, 0, &ask("kvm", "vnc")).await;
    desktop.until("a picture", |p| p.pictures > 0).await;
    let launch = page.access(0, &ask("app", "web")).await;
    let launch = launch["launch"].as_str().unwrap().to_owned();
    let (app, code) = launch
        .strip_prefix("https://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let (status, headers, body) = page.page(0, (app, ""), &format!("/{code}")).await.unwrap();
    assert_eq!(status, 200, "{body}");
    let cookie = headers["set-cookie"].to_str().unwrap();
    let app = (app, cookie.split(';').next().unwrap());
    for (path, known) in [("/1", false), ("/2", true)] {
        let (status, _, body) = page.page(0, app, path).await.unwrap();
        assert_eq!((status, body), (200, format!("{path} known={known}")));
    }

    // Typed before, and while the core dies: some of it is only in the
    // window of the page.
    let command = |n: usize| format!("echo typed-$(({n}+0))-\r");
    let type_in = |terminal: &mut Page, n: std::ops::Range<usize>| {
        for n in n {
            terminal.client.input(command(n).as_bytes()).unwrap();
        }
    };
    type_in(&mut terminal, 0..5);
    terminal.flush().await;
    for n in 1..=20 {
        desktop.key(n);
    }
    // Held down when the connection is lost.
    desktop.client.keysym(99, true).unwrap();
    desktop.flush().await;
    wait_for("the keys", || keys.lock().unwrap().len() == 41);
    let begun = Instant::now();
    match switch {
        Switch::Loss => duo.lose(0, core_a).await,
        Switch::Planned => core_a.stop(),
    }
    type_in(&mut terminal, 5..10);
    for n in 21..=30 {
        desktop.key(n);
    }
    terminal.flush().await;
    desktop.flush().await;
    terminal.lost().await;
    desktop.lost().await;
    wait_for("the key released", || {
        keys.lock().unwrap().last() == Some(&(false, 99))
    });
    match switch {
        Switch::Loss => {
            ok(&Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n"));
        }
        Switch::Planned => {
            let voucher = duo.cede(0);
            ok(&duo.take(1, &voucher));
        }
    }
    core_b.wait("\"core.started\"", 1);
    let served = begun.elapsed();

    // Somebody else, and the same person in another browser, with the very
    // ticket of the page; then an invented one.
    for page in [&terminal, &desktop] {
        for browser in [&thief, &elsewhere] {
            assert_eq!(page.refused(browser, &page.ticket).await, "GTW-E008");
        }
        assert_eq!(page.refused(&page.browser, &ticket()).await, "GTW-E008");
    }
    let nobody = page
        .page(1, (app.0, "__Host-ostena_app=AAAA"), "/stolen")
        .await;
    assert!(![200, 503].contains(&nobody.unwrap().0));
    let from_elsewhere = Browser {
        from: std::net::Ipv4Addr::new(127, 0, 0, 2),
        ..page.clone()
    };
    let moved = from_elsewhere.page(1, app, "/stolen").await.unwrap();
    assert!(![200, 503].contains(&moved.0), "{moved:?}");

    // The pages come back by themselves.
    let old = terminal.ticket.clone();
    terminal.resume().await;
    let resumed = begun.elapsed();
    desktop.resume().await;
    assert_eq!(terminal.refused(&page, &old).await, "GTW-E008", "used once");
    let limit = Instant::now();
    let (status, body) = loop {
        let (status, headers, body) = page.page(1, app, "/3").await.unwrap();
        if status != 503 {
            break (status, body);
        }
        assert!(body.contains("APP-E006"), "{body}");
        assert_eq!(headers["retry-after"], "2");
        assert!(limit.elapsed() < WAIT, "{body}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // The same session of the application: its cookie never left the agent.
    assert_eq!((status, body.as_str()), (200, "/3 known=true"));
    assert_eq!(*asked.lock().unwrap(), ["/1", "/2", "/3"]);
    eprintln!("b serves after {served:?}, the terminal is back after {resumed:?}");

    // Nothing typed is lost nor played twice, and nothing shown either.
    type_in(&mut terminal, 10..15);
    let seen = |p: &Page| numbers(&p.shown, "typed").len() == 15;
    terminal.until("what was typed", seen).await;
    let lines: Vec<usize> = (1..=LINES).collect();
    assert_eq!(numbers(&terminal.shown, "line"), lines);
    let typed: Vec<usize> = (0..15).collect();
    assert_eq!(numbers(&terminal.shown, "typed"), typed);
    let before = desktop.pictures;
    desktop.key(31);
    desktop
        .until("a picture after", |p| p.pictures > before)
        .await;
    wait_for("the last key", || {
        keys.lock().unwrap().last() == Some(&(false, 31))
    });
    let pressed: Vec<u32> = {
        let keys = keys.lock().unwrap();
        keys.iter().filter(|k| k.0).map(|k| k.1).collect()
    };
    let expected: Vec<u32> = (1..=20).chain([99]).chain(21..=31).collect();
    assert_eq!(pressed, expected);

    // Their ends, their recordings, and the chain.
    terminal.client.input(b"exit\r").unwrap();
    terminal
        .until("the end of the shell", |p| p.closed.is_some())
        .await;
    desktop.client.close(1).unwrap();
    desktop.flush().await;
    let (site, b) = (&duo.site, &duo.site.b);
    let place = |protocol: &'static str| Place {
        session: Uuid::parse(&sql(
            site,
            b,
            &format!(
                "SELECT s.id FROM access_session s JOIN access_grant g USING (jti)
                 WHERE g.protocol = '{protocol}'"
            ),
        ))
        .unwrap(),
        protocol,
    };
    for protocol in ["ssh", "vnc"] {
        let place = place(protocol);
        wait_for("the seal", || place.row(site, b, "state") == "sealed");
        assert_eq!(place.segments(&duo, b), 2);
        let kept = place.whole(site, b, b);
        if protocol == "ssh" {
            let kept = String::from_utf8_lossy(&kept);
            assert_eq!(numbers(&kept, "line"), lines, "shown, so recorded");
            assert_eq!(numbers(&kept, "typed"), typed);
        }
    }
    let records = duo.verified(b);
    let count = |event: &str| records.iter().filter(|r| r.event == event).count();
    assert_eq!(count("gateway.resumed"), 3);
    assert!(count("gateway.refused") >= 7);
    assert_eq!(agent.count("\"agent.browser_resumed\""), 3);
    assert_eq!(agent.count("\"agent.browser_lost\""), 0);
    // No ticket in a log.
    let logs = [core_b.text(), agent.log()].concat();
    for page in [&terminal, &desktop] {
        assert!(!logs.contains(&page.ticket) && !logs.contains(&old));
    }
    core_b.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sessions_of_the_portal_survive_the_loss_of_the_active_node() {
    let Some(bin) = postgresql() else { return };
    sessions_go_on(bin, Switch::Loss).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sessions_of_the_portal_survive_a_planned_handover() {
    let Some(bin) = postgresql() else { return };
    sessions_go_on(bin, Switch::Planned).await;
}
