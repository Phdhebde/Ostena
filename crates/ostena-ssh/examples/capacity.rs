//! What `tests/bench/capacity.sh` needs to load a gateway (NF-05,
//! docs/bancs.md): a target that echoes, and thousands of SSH clients that
//! type. One process each: an OpenSSH client and a session of sshd for
//! every one of 5,000 sessions would measure those instead. Never part of
//! `ostena`.
//!
//! ```text
//! capacity target <ip:port> <host key file>
//! capacity load --agent <ip:port> --target <ip:port> --users <directory>
//!               --resources <count> --account <name> --sessions <count>
//!               --seconds <duration> [--period-ms 5000] [--per-second 8]
//! ```
//!
//! `load` opens the sessions, spread over the users (one directory each, as
//! `ostena login --dir` fills it) and the resources `load-ssh-<n>`, then
//! types in each: a key every period, and one time in 25 a paste of 2,000
//! bytes. As many again, up to 20, go straight to the target. It prints a
//! line of JSON a minute and one for the whole run, and fails if a session
//! was lost.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::panic,
    clippy::unused_async_trait_impl,
    reason = "test helper: fixed inputs, prints its results; the SSH handler methods are async by trait"
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ostena_ssh::config;
use russh::keys::{Certificate, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg};
use tokio::net::{TcpListener, TcpStream};

const PASTE: usize = 2_000;
const PASTE_EVERY: u64 = 25;
/// A key without an answer for this long: the session is lost.
const LOST: Duration = Duration::from_secs(20);
const DIRECT: usize = 20;

/// The target: takes any key, echoes the data of a shell.
#[derive(Clone)]
struct Echo;

impl russh::server::Handler for Echo {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }
}

async fn target(addr: SocketAddr, key: PathBuf) {
    let key = russh::keys::load_secret_key(key, None).expect("host key");
    let config = config::server(vec![key]);
    let listener = TcpListener::bind(addr).await.expect("listen");
    println!("listening on {addr}");
    while let Ok((tcp, _)) = listener.accept().await {
        tcp.set_nodelay(true).unwrap();
        let config = config.clone();
        tokio::spawn(async move {
            if let Ok(session) = russh::server::run_stream(config, tcp, Echo).await {
                let _ = session.await;
            }
        });
    }
}

struct AnyHost;

impl russh::client::Handler for AnyHost {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

type Client = (russh::client::Handle<AnyHost>, Channel<russh::client::Msg>);

struct User {
    key: Arc<PrivateKey>,
    certificate: Certificate,
}

async fn open(addr: SocketAddr, name: &str, user: &User, direct: bool) -> Result<Client, String> {
    let error = |e: russh::Error| e.to_string();
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let mut handle = russh::client::connect_stream(config::client(), tcp, AnyHost)
        .await
        .map_err(error)?;
    let auth = if direct {
        let key = PrivateKeyWithHashAlg::new(user.key.clone(), None);
        handle.authenticate_publickey(name, key).await
    } else {
        handle
            .authenticate_openssh_cert(name, user.key.clone(), user.certificate.clone())
            .await
    };
    if !auth.map_err(|e| e.to_string())?.success() {
        return Err("authentification refusée".into());
    }
    let mut channel = handle.channel_open_session().await.map_err(error)?;
    channel.request_shell(true).await.map_err(error)?;
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok((handle, channel)),
            Some(ChannelMsg::Failure | ChannelMsg::Close) | None => {
                return Err("shell refusé".into());
            }
            Some(_) => {}
        }
    }
}

/// Durations, in buckets that grow by a sixteenth: no sample is kept.
struct Histogram(Vec<AtomicU64>);

impl Histogram {
    const FINE: u32 = 16;

    fn new() -> Self {
        Self((0..Self::FINE * 32).map(|_| AtomicU64::new(0)).collect())
    }

    fn bucket(micros: u32) -> usize {
        let power = micros.max(Self::FINE).ilog2() - 4;
        (power * Self::FINE + (micros >> power)) as usize
    }

    fn add(&self, d: Duration) {
        let micros = u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
        self.0[Self::bucket(micros).min(self.0.len() - 1)].fetch_add(1, Ordering::Relaxed);
    }

    /// Empties it into `total`.
    fn take(&self, total: &mut [u64]) -> Vec<u64> {
        let taken: Vec<u64> = self
            .0
            .iter()
            .map(|b| b.swap(0, Ordering::Relaxed))
            .collect();
        for (sum, n) in total.iter_mut().zip(&taken) {
            *sum += n;
        }
        taken
    }

    /// The top of the bucket that holds the quantile `per_mille`.
    fn quantile(counts: &[u64], per_mille: u64) -> u64 {
        let all: u64 = counts.iter().sum();
        let mut left = (all * per_mille).div_ceil(1_000);
        for (i, n) in counts.iter().enumerate() {
            if left <= *n {
                let i = u32::try_from(i).unwrap_or(0);
                let power = (i / Self::FINE).saturating_sub(1);
                return u64::from(i + 1 - power * Self::FINE) << power;
            }
            left -= n;
        }
        0
    }
}

struct Run {
    period: Duration,
    through: Histogram,
    direct: Histogram,
    lost: AtomicU64,
    open: AtomicU64,
}

/// Types until the session is lost or the process ends.
async fn session(run: Arc<Run>, (handle, mut channel): Client, direct: bool, seed: u64) {
    let _handle = handle;
    // Each at its own moment of the period.
    let phase = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    let period = u64::try_from(run.period.as_millis()).unwrap_or(1).max(1);
    let start = tokio::time::Instant::now() + Duration::from_millis(phase % period);
    let mut ticks = tokio::time::interval_at(start, run.period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let histogram = if direct { &run.direct } else { &run.through };
    let mut keys = seed;
    loop {
        ticks.tick().await;
        keys += 1;
        let size = if keys.is_multiple_of(PASTE_EVERY) {
            PASTE
        } else {
            1
        };
        let sent = Instant::now();
        let answered = tokio::time::timeout(LOST, async {
            channel
                .data_bytes(vec![b'x'; size])
                .await
                .map_err(|e| e.to_string())?;
            let mut got = 0;
            while got < size {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data }) => got += data.len(),
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        return Err(String::from_utf8_lossy(&data).trim().to_owned());
                    }
                    Some(ChannelMsg::Close | ChannelMsg::Eof) | None => {
                        return Err("session fermée".to_owned());
                    }
                    Some(_) => {}
                }
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err("frappe sans réponse".to_owned()));
        if let Err(why) = answered {
            // The first ones tell enough.
            if run.lost.fetch_add(1, Ordering::Relaxed) < 20 {
                eprintln!("session {seed} perdue : {why}");
            }
            run.open.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        histogram.add(sent.elapsed());
    }
}

struct Load {
    agent: SocketAddr,
    target: SocketAddr,
    users: PathBuf,
    resources: usize,
    account: String,
    sessions: usize,
    seconds: u64,
    period: Duration,
    per_second: u32,
}

impl Load {
    fn parse(args: &[String]) -> Self {
        let get = |name: &str| {
            args.iter()
                .position(|a| a == name)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };
        let need = |name: &str| get(name).unwrap_or_else(|| panic!("{name} attendu"));
        let number = |name: &str, default: &str| {
            get(name)
                .unwrap_or_else(|| default.into())
                .parse()
                .expect(name)
        };
        Self {
            agent: need("--agent").parse().expect("--agent"),
            target: need("--target").parse().expect("--target"),
            users: need("--users").into(),
            resources: need("--resources").parse().expect("--resources"),
            account: need("--account"),
            sessions: need("--sessions").parse().expect("--sessions"),
            seconds: need("--seconds").parse().expect("--seconds"),
            period: Duration::from_millis(number("--period-ms", "5000")),
            per_second: u32::try_from(number("--per-second", "8")).expect("--per-second"),
        }
    }
}

fn users(dir: &PathBuf) -> Vec<Arc<User>> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("--users")
        .map(|e| e.unwrap().path())
        .collect();
    dirs.sort();
    dirs.iter()
        .map(|d| {
            let certificate = std::fs::read_to_string(d.join("id_ecdsa-cert.pub")).unwrap();
            Arc::new(User {
                key: Arc::new(russh::keys::load_secret_key(d.join("id_ecdsa"), None).unwrap()),
                certificate: Certificate::from_openssh(certificate.trim()).unwrap(),
            })
        })
        .collect()
}

/// One line of figures, in microseconds.
fn line(what: &str, seconds: u64, run: &Run, through: &[u64], direct: &[u64]) {
    let q = Histogram::quantile;
    println!(
        "{{\"what\":\"{what}\",\"seconds\":{seconds},\"open\":{},\"lost\":{},\"keys\":{},\
         \"p50_us\":{},\"p99_us\":{},\"p999_us\":{},\"direct_p50_us\":{},\"direct_p99_us\":{}}}",
        run.open.load(Ordering::Relaxed),
        run.lost.load(Ordering::Relaxed),
        through.iter().sum::<u64>(),
        q(through, 500),
        q(through, 990),
        q(through, 999),
        q(direct, 500),
        q(direct, 990),
    );
}

async fn load(load: Load) -> bool {
    let users = users(&load.users);
    let run = Arc::new(Run {
        period: load.period,
        through: Histogram::new(),
        direct: Histogram::new(),
        lost: AtomicU64::new(0),
        open: AtomicU64::new(0),
    });
    let started = Instant::now();
    let mut pace = tokio::time::interval(Duration::from_secs(1) / load.per_second);
    // Fewer than the agent lets authenticate at once from one address (4).
    let slots = Arc::new(tokio::sync::Semaphore::new(3));
    let mut opening = tokio::task::JoinSet::new();
    for i in 0..load.sessions {
        pace.tick().await;
        let permit = slots.clone().acquire_owned().await.unwrap();
        let user = users[i % users.len()].clone();
        let name = format!(
            "{}@load-ssh-{}",
            load.account,
            i / users.len() % load.resources + 1
        );
        let (run, addr) = (run.clone(), load.agent);
        opening.spawn(async move {
            let client = open(addr, &name, &user, false).await;
            drop(permit);
            match client {
                Ok(client) => {
                    run.open.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(session(run, client, false, i as u64));
                    true
                }
                Err(why) => {
                    eprintln!("session {i} ({name}) non ouverte : {why}");
                    false
                }
            }
        });
        while let Some(opened) = opening.try_join_next() {
            if !opened.unwrap() {
                return false;
            }
        }
        if (i + 1) % 500 == 0 {
            eprintln!(
                "{} sessions demandées en {} s",
                i + 1,
                started.elapsed().as_secs()
            );
        }
    }
    while let Some(opened) = opening.join_next().await {
        if !opened.unwrap() {
            return false;
        }
    }
    for i in 0..load.sessions.min(DIRECT) {
        let client = open(load.target, &load.account, &users[0], true)
            .await
            .unwrap();
        tokio::spawn(session(
            run.clone(),
            client,
            true,
            (load.sessions + i) as u64,
        ));
    }
    let (mut total, mut straight) = (vec![0; run.through.0.len()], vec![0; run.direct.0.len()]);
    // What was typed while opening is not the load asked for.
    let mut ignored = total.clone();
    run.through.take(&mut ignored);
    println!(
        "{{\"what\":\"ready\",\"seconds\":{},\"open\":{}}}",
        started.elapsed().as_secs(),
        load.sessions
    );
    let start = Instant::now();
    let mut minutes = tokio::time::interval(Duration::from_secs(60.min(load.seconds.max(1))));
    minutes.tick().await;
    while start.elapsed().as_secs() < load.seconds {
        minutes.tick().await;
        let (t, d) = (run.through.take(&mut total), run.direct.take(&mut straight));
        line("minute", start.elapsed().as_secs(), &run, &t, &d);
    }
    line("total", start.elapsed().as_secs(), &run, &total, &straight);
    run.lost.load(Ordering::Relaxed) == 0
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let held = match args.first().map(String::as_str) {
        Some("target") => {
            runtime.block_on(target(
                args[1].parse().expect("ip:port"),
                args[2].clone().into(),
            ));
            true
        }
        Some("load") => runtime.block_on(load(Load::parse(&args))),
        _ => panic!("target ou load attendu"),
    };
    std::process::ExitCode::from(u8::from(!held))
}
