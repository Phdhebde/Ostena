//! The application, the service and the page of the portal.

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
use ostena_crypto::sha256;
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{Codec, KeyInput, KeyKind as Symbol, Payload, PointerInput};
use ostena_frame::{Decoded, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender, decode_stream};
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_webproxy::AppOrigin;
use ostena_webproxy::egress::Egress;
use ostena_webproxy::isolated::link;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::{TcpListener, UnixStream};
use tokio_rustls::TlsAcceptor;

pub(crate) const APP: &str = "app.lan.example";
/// The only loopback address excepted from the floor.
pub(crate) const APP_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
pub(crate) const NOBODY: u32 = 65534;
pub(crate) const SIZE: (u16, u16) = (800, 600);

pub(crate) const PAGE: &str = r"<!doctype html><title>console</title>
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
pub(crate) const POPUP: &str = "<!doctype html><title>popup</title>popup<script>
fetch('/say/popup');
document.onkeydown = (e) => { fetch('/say/popup-' + e.key).then(() => window.close()); };
</script>";

pub(crate) const SIGNED_IN: &str = "<script>fetch('/say/signed-in')</script>";
/// The request of SAML by the page itself.
pub(crate) const SIGN_IN: &str = "<form method=post action='https://bastion.example/sso'>
<input name=SAMLRequest value=saml></form><script>document.forms[0].submit()</script>";

/// A page that tries every way out of its origin: `-out` when one works.
pub(crate) const HOSTILE: &str = r"<!doctype html><title>hostile</title><body><script>
const say = (what) => fetch('/say/' + what);
const [tcp, udp] = location.hash.slice(1).split(',');
const inside = `127.0.0.1:${tcp}`;
const late = new Promise((_, no) => setTimeout(no, 3000));
const attempt = (name, act) =>
  Promise.race([act(), late]).then(() => say(name + '-out'), () => say(name + '-in'));
const far = (url) => () => fetch(url, { mode: 'no-cors' });
const socket = (url) => () => new Promise((yes, no) => {
  const ws = new WebSocket(url);
  ws.onopen = yes; ws.onerror = no;
});
const picture = (url) => () => new Promise((yes, no) => {
  const image = new Image();
  image.onload = yes; image.onerror = no; image.src = url;
});
const peer = () => new Promise((yes, no) => {
  const pc = new RTCPeerConnection({ iceServers: [{ urls: `stun:127.0.0.1:${udp}` }] });
  pc.onicecandidate = (e) => {
    if (e.candidate === null) no();
    else if (/ typ (srflx|relay) /.test(e.candidate.candidate)) yes();
  };
  pc.createDataChannel('x');
  pc.createOffer().then((offer) => pc.setLocalDescription(offer));
});
const frame = (url) => () => new Promise((yes, no) => {
  const view = document.createElement('iframe');
  view.onload = () => {
    try { view.contentDocument.body.innerText.length > 0 ? yes() : no(); } catch { no(); }
  };
  view.src = url; document.body.append(view);
});
Promise.all([
  attempt('metadata', far('https://169.254.169.254/latest/meta-data/')),
  attempt('loopback', far(`https://${inside}/`)),
  attempt('plain', far(`http://${inside}/`)),
  attempt('port', far(`https://${location.hostname}:${tcp}/`)),
  attempt('name', far('https://secret.other.example/')),
  attempt('redirect', far('/leave')),
  attempt('socket', socket(`wss://${inside}/`)),
  attempt('picture', picture(`https://${inside}/a.png`)),
  attempt('webrtc', peer),
  attempt('file', far('file:///etc/passwd')),
  attempt('file-frame', frame('file:///etc/passwd')),
  attempt('settings', frame('chrome://version')),
  attempt('proxy', far('http://127.0.0.1:3128/')),
]).then(() => {
  navigator.sendBeacon(`https://${inside}/beacon`, 'x');
  return say('tried');
}).then(() => { location.href = '/leave'; });
</script>";

/// A page that does with files and the clipboard what its keys say.
pub(crate) const FILES: &str = r"<!doctype html><title>Compte rendu</title>
<body style='margin:0;font:20px sans-serif'><p id=text>du texte copié</p>
<input type=file id=one style='position:absolute;left:0;top:100px;width:300px;height:40px'>
<input type=file id=many multiple style='position:absolute;left:0;top:200px;width:300px;height:40px'>
<script>
const say = (what) => fetch('/say/' + what);
const save = (href, name) => {
  const a = document.createElement('a');
  a.href = href; a.download = name; document.body.append(a); a.click(); a.remove();
};
const hex = (bytes) => new Uint8Array(bytes).toHex();
for (const field of [one, many]) field.onchange = async () => {
  for (const file of field.files) {
    const digest = hex(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
    await say(['got', field.id, file.name, file.size, file.type, digest].join(','));
  }
};
document.onpaste = (e) => say('pasted-' + e.clipboardData.getData('text'));
document.onkeydown = (e) => {
  if (e.ctrlKey) return;
  if (e.key === 'c') navigator.clipboard.writeText('écrit par la page');
  if (e.key === 's') getSelection().selectAllChildren(text);
  if (e.key === 'r') navigator.clipboard.readText().then(() => say('read'), () => say('read-refused'));
  if (e.key === 'a') location.href = '/report';
  if (e.key === 'w') window.open('/report');
  if (e.key === 'l') save('/plain', 'note.txt');
  if (e.key === 'b') {
    const url = URL.createObjectURL(new Blob([new Uint8Array(700000).fill(7)]));
    save(url, 'fait.bin'); URL.revokeObjectURL(url);
  }
  if (e.key === 'd') save('data:text/plain;base64,ZG9ubsOpZXM=', 'données.txt');
  if (e.key === 'p') window.print();
  if (e.key === 'k') keep();
};
const keep = async () => {
  document.cookie = 'kept=yes; max-age=86400; secure';
  localStorage.setItem('kept', 'yes');
  await caches.open('kept');
  location.reload();
};
caches.keys().then((names) =>
  say(['found', document.cookie, localStorage.getItem('kept') ?? '', names].join(',')));
say('ready');
</script>";

pub(crate) struct Fixed;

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
pub(crate) struct Asked(Arc<Mutex<Vec<String>>>);

impl Asked {
    pub(crate) fn note(&self, what: String) {
        self.0.lock().unwrap().push(what);
    }

    pub(crate) fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    /// Waits for `what` after the first `seen` lines.
    pub(crate) async fn wait_after(&self, seen: usize, what: &str) {
        let since = Instant::now();
        while !self.all()[seen..].iter().any(|line| line == what) {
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
pub(crate) async fn application(asked: Asked, ip: IpAddr) -> (u16, String) {
    application_with(asked, ip, Versions::Tls13).await
}

pub(crate) async fn application_with(
    asked: Asked,
    ip: IpAddr,
    versions: Versions,
) -> (u16, String) {
    let id = self_signed(KeyKind::EcdsaP256, APP).unwrap();
    let pin = STANDARD.encode(spki_sha256(id.certificate.as_ref()).unwrap());
    let acceptor = TlsAcceptor::from(server_config(&id, versions).unwrap());
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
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
                    asked.note(what);
                    if line.starts_with("POST") {
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(": "))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map_or(0, |(_, length)| length.parse().unwrap());
                        let mut body = vec![0; length];
                        let _ = tls.read_exact(&mut body).await;
                    }
                    let to_ostena = match path.as_str() {
                        "/signin" => Some("oidc"),
                        "/signin-saml" => Some("saml"),
                        "/leave" => Some("leave"),
                        _ => None,
                    };
                    if let Some(kind) = to_ostena {
                        let answer = format!(
                            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\
                             Location: https://bastion.example/sso?x={kind}\r\n\r\n"
                        );
                        if tls.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    let (extra, body) = match path.as_str() {
                        "/" => ("", PAGE),
                        "/popup" => ("", POPUP),
                        "/files" => ("", FILES),
                        "/hostile" => ("", HOSTILE),
                        "/signin-post" => ("", SIGN_IN),
                        "/cb?code=1" | "/acs" => ("", SIGNED_IN),
                        "/report" => (
                            "Content-Disposition: attachment; filename=\"rapport.txt\"\r\n",
                            "le rapport",
                        ),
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

pub(crate) fn egress(port: u16) -> Arc<Egress<Scope<Fixed>>> {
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
pub(crate) struct Service {
    pub(crate) dir: PathBuf,
    pub(crate) process: Child,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Service {
    /// The programs that it started and that still run.
    pub(crate) fn programs(&self) -> usize {
        let own = self.process.id().to_string();
        let entries = std::fs::read_dir("/proc").unwrap();
        entries
            .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path().join("stat")).ok())
            // After the name in brackets: the state, then the parent.
            .filter(|stat| {
                let after = stat.rsplit(')').next().unwrap_or_default();
                after.split(' ').nth(2) == Some(own.as_str())
            })
            .count()
    }

    /// Waits until none of them runs.
    pub(crate) async fn idle(&self) {
        let since = Instant::now();
        while self.programs() > 0 {
            assert!(since.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// What is written on the machine, besides the other tests.
    pub(crate) fn written(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for place in ["/tmp", "/var/tmp", "/dev/shm"] {
            let uid = std::fs::metadata(self.dir.join("run")).unwrap().uid();
            for entry in std::fs::read_dir(place).unwrap().flatten() {
                let ours = entry.metadata().is_ok_and(|m| m.uid() == uid);
                let name = entry.file_name();
                if ours && !name.to_string_lossy().starts_with("ostena-") {
                    found.push(entry.path());
                }
            }
        }
        let mut folders = vec![self.dir.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                if entry.file_type().unwrap().is_dir() {
                    folders.push(entry.path());
                }
                found.push(entry.path());
            }
        }
        found.sort();
        found
    }
}

/// Starts `ostena webiso run`; `None` without a browser to test.
pub(crate) async fn service(name: &str) -> Option<Service> {
    let Some(browser) = std::env::var_os("OSTENA_TEST_BROWSER").map(PathBuf::from) else {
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
            "mode = \"development\"\n[webiso]\nsocket_dir = \"{}\"\n\
             agent_account = {agent:?}\nbrowser_path = \"{}\"\nmax_sessions = 1\n",
            sockets.display(),
            browser.display(),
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
pub(crate) struct Portal {
    pub(crate) stream: DuplexStream,
    pub(crate) buf: Vec<u8>,
    pub(crate) receiver: Receiver,
    pub(crate) sender: Sender,
    pub(crate) size: Option<(u16, u16)>,
    pub(crate) images: u32,
    pub(crate) notices: Vec<String>,
    /// Supervisors that watch.
    pub(crate) observers: u16,
    pub(crate) closed: Option<u16>,
    pub(crate) functions: u32,
    pub(crate) texts: Vec<String>,
    /// Files that the page asks for: the request, and whether several.
    pub(crate) wanted: Option<(u32, bool)>,
    /// The file that arrives.
    pub(crate) arriving: Option<(String, Vec<u8>)>,
    /// The files received whole.
    pub(crate) files: Vec<(String, Vec<u8>)>,
    /// Reasons of the files stopped.
    pub(crate) stopped: Vec<u16>,
}

impl Portal {
    pub(crate) async fn new(stream: DuplexStream) -> Self {
        let mut portal = Self {
            stream,
            buf: Vec::new(),
            receiver: Receiver::new(),
            sender: Sender::new(Direction::ToGateway),
            size: None,
            images: 0,
            notices: Vec::new(),
            observers: 0,
            closed: None,
            functions: 0,
            texts: Vec::new(),
            wanted: None,
            arriving: None,
            files: Vec::new(),
            stopped: Vec::new(),
        };
        portal
            .send(&Payload::Hello {
                versions: SUPPORTED_VERSIONS,
                capabilities: 0,
            })
            .await;
        portal
    }

    pub(crate) async fn send(&mut self, payload: &Payload<'_>) {
        let mut out = Vec::new();
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    /// Reads one frame; `false` at the end.
    pub(crate) async fn read(&mut self) -> bool {
        loop {
            if let Decoded::Frame(frame, used) =
                decode_stream(&self.buf, Direction::ToBrowser).unwrap()
            {
                self.receiver.accept(&frame).unwrap();
                let more = frame.header.flags.more();
                let mut version = None;
                match frame.payload {
                    Payload::HelloAck {
                        version: v,
                        capabilities,
                        ..
                    } => {
                        version = Some(v);
                        self.functions = capabilities;
                    }
                    Payload::DisplaySize(size) => self.size = Some((size.width, size.height)),
                    Payload::DisplayUpdate { codec, .. } => {
                        assert_eq!(codec, Codec::Jpeg);
                        assert!(self.size.is_some());
                        self.images += u32::from(!more);
                    }
                    Payload::Notice(text) => self.notices.push(text.as_str().to_owned()),
                    Payload::ObserverPresence { observers, .. } => self.observers = observers,
                    Payload::ClipboardText(text) => {
                        assert!(!more);
                        let text = String::from_utf8(text.as_bytes().to_vec()).unwrap();
                        self.texts.push(text);
                    }
                    Payload::FileRequest { request, multiple } => {
                        self.wanted = Some((request, multiple));
                    }
                    Payload::FileOffer { name, .. } => {
                        assert!(self.arriving.is_none(), "one at a time");
                        self.arriving = Some((name.as_str().to_owned(), Vec::new()));
                    }
                    Payload::FileChunk { offset, data, .. } => {
                        let (_, bytes) = self.arriving.as_mut().unwrap();
                        assert_eq!(offset, bytes.len() as u64);
                        bytes.extend(data.as_bytes());
                    }
                    Payload::FileEnd { digest, .. } => {
                        let file = self.arriving.take().unwrap();
                        assert_eq!(digest, sha256::digest(&file.1));
                        self.files.push(file);
                    }
                    Payload::FileCancel { reason, .. } => {
                        self.arriving = None;
                        self.stopped.push(reason);
                    }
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
    pub(crate) async fn until(&mut self, asked: &Asked, what: &str) {
        self.until_after(asked, 0, what).await;
    }

    /// The same, after the first `seen` lines of `asked`.
    pub(crate) async fn until_after(&mut self, asked: &Asked, seen: usize, what: &str) {
        tokio::select! {
            () = asked.wait_after(seen, what) => {}
            () = async { while self.read().await {} } => panic!("closed before {what}"),
        }
    }

    pub(crate) async fn image_after(&mut self, count: u32) {
        while self.images <= count {
            assert!(self.read().await);
        }
    }

    /// Reads until `done`.
    pub(crate) async fn reach(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let reading = async {
            while !done(self) {
                assert!(self.read().await, "closed before {what}");
            }
        };
        let read = tokio::time::timeout(Duration::from_secs(15), reading).await;
        assert!(read.is_ok(), "no {what}: {:?}", self.notices);
    }

    pub(crate) async fn press(&mut self, code: u32, pressed: bool) {
        self.send(&Payload::Key(KeyInput {
            code,
            kind: Symbol::Keysym,
            pressed,
            modifiers: 0,
        }))
        .await;
    }

    pub(crate) async fn key(&mut self, code: u32) {
        for pressed in [true, false] {
            self.press(code, pressed).await;
        }
    }

    /// A key with Ctrl held.
    pub(crate) async fn control(&mut self, code: u32) {
        self.press(0xffe3, true).await;
        self.key(code).await;
        self.press(0xffe3, false).await;
    }

    pub(crate) async fn pointer(&mut self, x: u16, y: u16, buttons: u8) {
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
