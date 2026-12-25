//! The perimeter proxy of the isolated browser: what it lets out, and what
//! never leaves the agent.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_webproxy::egress::{
    Egress, MAX_CONNECTIONS, MAX_REQUEST, Refused, Relayed, parse_connect,
};
use ostena_webproxy::{AppOrigin, Code};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const APP: &str = "app.lan.example";
/// The only loopback address excepted from the floor.
const APP_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// A resolver whose answer changes (DNS rebinding) and that counts.
#[derive(Clone)]
struct Moving(Arc<Mutex<IpAddr>>, Arc<AtomicUsize>);

impl Resolver for Moving {
    fn resolve(
        &self,
        _name: &Hostname,
    ) -> impl Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send {
        self.1.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(vec![*self.0.lock().unwrap()]))
    }
}

struct Setup {
    egress: Arc<Egress<Scope<Moving>>>,
    resolver: Moving,
    port: u16,
}

/// An application that echoes, and the way out of a session towards it.
async fn setup(ip: impl Into<IpAddr>) -> Setup {
    let listener = TcpListener::bind((APP_IP, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    let spec = PolicySpec {
        gateway_group: "web-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into(), "169.254.0.0/16".into()],
            ports: vec!["1-65535".into()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.2/32".into(),
            reason: "tests: application sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let resolver = Moving(Arc::new(Mutex::new(ip.into())), Arc::default());
    let scope = Scope::new(
        Arc::new(CompiledPolicy::compile(&spec, Mode::Development).unwrap()),
        SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        resolver.clone(),
    );
    let origins = vec![
        AppOrigin::parse(&format!("https://{APP}:{port}")).unwrap(),
        AppOrigin::parse("https://169.254.169.254").unwrap(),
    ];
    Setup {
        egress: Arc::new(Egress::new(
            Arc::new(scope),
            origins,
            Duration::from_secs(5),
        )),
        resolver,
        port,
    }
}

/// Sends `request`, then `data` once accepted; gives the first line of the
/// answer, the echo and the end of the connection.
async fn ask(
    egress: &Arc<Egress<Scope<Moving>>>,
    request: &str,
    data: &[u8],
) -> (String, Vec<u8>, Result<Relayed, Refused>) {
    let (mut browser, stream) = tokio::io::duplex(64 * 1024);
    let egress = Arc::clone(egress);
    let served = tokio::spawn(async move { egress.serve(stream).await });
    browser.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        answer.push(browser.read_u8().await.unwrap());
    }
    // Refused, the browser is already alone.
    let _ = browser.write_all(data).await;
    let _ = browser.shutdown().await;
    let mut echo = Vec::new();
    let _ = browser.read_to_end(&mut echo).await;
    let answer = String::from_utf8(answer).unwrap();
    let line = answer.lines().next().unwrap().to_owned();
    (line, echo, served.await.unwrap())
}

fn connect(host: &str, port: u16) -> String {
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")
}

#[tokio::test]
async fn an_allowed_origin_is_relayed_and_resolved_once() {
    let s = setup(APP_IP).await;
    let (line, echo, end) = ask(&s.egress, &connect(APP, s.port), b"client hello").await;
    assert_eq!(line, "HTTP/1.1 200 OK");
    assert_eq!(echo, b"client hello");
    assert_eq!(
        end,
        Ok(Relayed {
            sent: 12,
            received: 12
        })
    );
    // The name now leads elsewhere: the session keeps the address checked.
    *s.resolver.0.lock().unwrap() = Ipv4Addr::LOCALHOST.into();
    let (line, echo, _) = ask(&s.egress, &connect(APP, s.port), b"again").await;
    assert_eq!(
        (line.as_str(), echo.as_slice()),
        ("HTTP/1.1 200 OK", &b"again"[..])
    );
    assert_eq!(s.resolver.1.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn nothing_else_leaves_the_agent() {
    let s = setup(APP_IP).await;
    let other = if s.port == 65535 { 1 } else { s.port + 1 };
    for (host, port) in [
        ("update.example", 443),
        ("127.0.0.1", s.port),
        ("[::1]", s.port),
        ("127.0.0.2", s.port),
        (APP, other),
    ] {
        let (line, _, end) = ask(&s.egress, &connect(host, port), b"").await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden", "{host}:{port}");
        let refused = end.unwrap_err();
        assert_eq!(refused.denial.code, Code::ForeignOrigin);
        let (asked, asked_port) = refused.destination.unwrap();
        assert_eq!((asked.to_string().as_str(), asked_port), (host, port));
    }
    // Declared by mistake: the floor of the scope control still holds.
    let (line, _, end) = ask(&s.egress, &connect("169.254.169.254", 443), b"").await;
    assert_eq!(line, "HTTP/1.1 502 Bad Gateway");
    let denial = end.unwrap_err().denial;
    assert_eq!(denial.code, Code::Scope);
    assert!(denial.scope_code.is_some());
    assert_eq!(s.resolver.1.load(Ordering::SeqCst), 0, "never resolved");

    // A name that leads to the agent itself.
    let s = setup(Ipv4Addr::LOCALHOST).await;
    let (_, _, end) = ask(&s.egress, &connect(APP, s.port), b"").await;
    assert_eq!(end.unwrap_err().denial.code, Code::Scope);
}

#[tokio::test]
async fn a_request_is_only_connect_and_bounded() {
    let s = setup(APP_IP).await;
    let long = format!(
        "CONNECT {APP}:443 HTTP/1.1\r\nA: {}",
        "a".repeat(MAX_REQUEST)
    );
    let early = format!("{}early", connect(APP, s.port));
    for request in [
        "GET http://app.lan.example/ HTTP/1.1\r\n\r\n",
        long.as_str(),
        early.as_str(),
    ] {
        let (line, _, end) = ask(&s.egress, request, b"").await;
        assert_eq!(line, "HTTP/1.1 400 Bad Request");
        let refused = end.unwrap_err();
        assert_eq!(refused.denial.code, Code::BadRequest);
        // A request in clear says where it wanted to go.
        let asked = refused
            .destination
            .map(|(host, port)| (host.to_string(), port));
        let clear = request.starts_with("GET").then(|| (APP.to_owned(), 80));
        assert_eq!(asked, clear);
    }
}

#[tokio::test]
async fn the_connections_of_a_session_are_bounded() {
    let s = setup(APP_IP).await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let (mut browser, stream) = tokio::io::duplex(1024);
        let egress = Arc::clone(&s.egress);
        tokio::spawn(async move { egress.serve(stream).await });
        browser
            .write_all(connect(APP, s.port).as_bytes())
            .await
            .unwrap();
        assert_eq!(browser.read_u8().await.unwrap(), b'H');
        held.push(browser);
    }
    let (line, _, end) = ask(&s.egress, &connect(APP, s.port), b"").await;
    assert_eq!(line, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(end.unwrap_err().denial.code, Code::Connect);
    // One leaves: its place serves again.
    drop(held.pop());
    for _ in 0..100 {
        if ask(&s.egress, &connect(APP, s.port), b"").await.2.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the place of a closed connection is not given back");
}

#[test]
fn a_request_is_parsed_strictly() {
    let ok = |r: &str| parse_connect(r.as_bytes()).map(|(h, p)| format!("{h}:{p}"));
    assert_eq!(
        ok("CONNECT APP.lan.example:443 HTTP/1.1\r\nHost: x\r\nA:\tb c\r\n\r\n").unwrap(),
        "app.lan.example:443"
    );
    assert_eq!(
        ok("CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n").unwrap(),
        "[2001:db8::1]:8443"
    );
    for refused in [
        "",
        "\r\n\r\n",
        "CONNECT app.lan.example:443 HTTP/1.1\r\n",
        "CONNECT app.lan.example:443 HTTP/1.0\r\n\r\n",
        "connect app.lan.example:443 HTTP/1.1\r\n\r\n",
        "CONNECT app.lan.example HTTP/1.1\r\n\r\n",
        "CONNECT app.lan.example:0 HTTP/1.1\r\n\r\n",
        "CONNECT  app.lan.example:443 HTTP/1.1\r\n\r\n",
        "CONNECT a@app.lan.example:443 HTTP/1.1\r\n\r\n",
        "CONNECT 0x7f.1:443 HTTP/1.1\r\n\r\n",
        "CONNECT app.lan.example:443 HTTP/1.1\r\nA b: c\r\n\r\n",
        "CONNECT app.lan.example:443 HTTP/1.1\r\nno colon\r\n\r\n",
        "CONNECT app.lan.example:443 HTTP/1.1\r\nA: b\nC: d\r\n\r\n",
        "CONNECT app.lan.example:443 HTTP/1.1\r\nA: é\r\n\r\n",
    ] {
        assert_eq!(
            ok(refused).unwrap_err().code,
            Code::BadRequest,
            "{refused:?}"
        );
    }
}
