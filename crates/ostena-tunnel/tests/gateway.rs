//! What the core pushes and the session requests, against the in-process
//! test core: policy intersection, key set versions kept across a restart,
//! jti consumed by the agent then by the core, a grant replayed after a
//! restart (REG-SEC-05).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::api::portal::RdpMode;
use ostena_common::config::Mode;
use ostena_grant::{FileReplayStore, MemoryReplayStore, Protocol};
use ostena_platform::private_file::{self, Reader};
use ostena_scope::{AllowRuleSpec, LocalAddresses, PolicySpec, SharedLocalAddresses};
use ostena_tunnel::control::{CoreMessage, RdpTargetParams};
use ostena_tunnel::gateway::{Gateway, GatewayParams, GatewayState};
use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, LinkState, SystemClock};
use ostena_tunnel::testing::{Behaviour, TestCore, valid};
use ostena_tunnel::{Hello, Limits, TunnelError, Uuid};

fn group() -> Uuid {
    Uuid::parse("2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6").unwrap()
}

fn run<F: Future<Output = ()>>(test: F) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(test);
}

/// A policy allowing `networks` on port 22, for the agent group (the core
/// always names the group of the policy it pushes).
fn allow(networks: &[&str]) -> PolicySpec {
    PolicySpec {
        gateway_group: group().to_string(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: networks.iter().map(|n| (*n).to_owned()).collect(),
            ports: vec!["22".into()],
        }],
        ..PolicySpec::default()
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let dir = std::env::temp_dir().join(format!("ostena-gateway-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

fn state(dir: &Dir, file: &str, local: PolicySpec) -> Arc<GatewayState> {
    Arc::new(
        GatewayState::open(GatewayParams {
            gateway_group: group(),
            mode: Mode::Production,
            local_policy: local,
            infrastructure: Arc::new(Mutex::new(Vec::new())),
            local_addresses: SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
            keyset_state: dir.0.join(file),
            write_private: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
            grant_policy: ostena_grant::Policy::default(),
        })
        .unwrap(),
    )
}

/// An agent connected to `core`, with its own files in `dir` and the key
/// set state `state_file`.
async fn agent(
    core: &TestCore,
    dir: &Dir,
    name: &str,
    state_file: &str,
    local: PolicySpec,
) -> Gateway {
    let (cert, key) = core.agent_files(group(), valid()).unwrap();
    let certificate = dir.0.join(format!("{name}.crt"));
    let private_key = dir.0.join(format!("{name}.key"));
    std::fs::write(&certificate, cert).unwrap();
    // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(&private_key, key.expose_secret()).unwrap();
    let link = Arc::new(AgentLink::spawn(LinkParams {
        core_addresses: vec![core.addr().to_string()],
        known_term: Arc::new(
            ostena_tunnel::term::KnownTerm::open(
                dir.0.join(format!("{name}.term")),
                |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
            )
            .unwrap(),
        ),
        certificate,
        private_key,
        root: ostena_crypto::tls::TrustAnchor::from_der(core.trust_anchor().certificate().clone()),
        hello: Hello {
            agent_version: "test".into(),
            gateway_group: group(),
            config_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        transport: ostena_tunnel::TransportMode::Auto,
        limits: Limits::default(),
        backoff: Backoff::default(),
        clock: Arc::new(SystemClock),
        write_key: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
    }));
    for _ in 0..100 {
        if matches!(link.status().state, LinkState::Connected { .. }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Gateway::start(state(dir, state_file, local), link).unwrap()
}

/// Waits until `check` holds on the gateway versions.
async fn until(gateway: &Gateway, check: impl Fn(&Gateway) -> bool) -> bool {
    for _ in 0..100 {
        if check(gateway) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

async fn push_all(core: &TestCore, gateway: &Gateway, policy: PolicySpec) {
    core.push(&CoreMessage::KeySet {
        version: 1,
        keys: vec![core.grant_key()],
    })
    .await;
    core.push(&CoreMessage::Policy { version: 1, policy }).await;
    assert!(
        until(gateway, |g| {
            let v = g.state().versions();
            v.policy == Some(1) && v.keyset == Some(1)
        })
        .await
    );
}

/// Pushes a policy of `version` and waits for it: the pushes are applied in
/// order, so everything pushed before has been processed. No fixed delay.
async fn processed(core: &TestCore, gateway: &Gateway, version: u64) {
    core.push(&CoreMessage::Policy {
        version,
        policy: allow(&["10.0.0.0/8"]),
    })
    .await;
    assert!(until(gateway, |g| g.state().versions().policy == Some(version)).await);
}

fn now() -> u64 {
    ostena_grant::unix_now()
}

#[test]
fn nothing_passes_before_the_core_pushes() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("before");
        let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        let store = MemoryReplayStore::new();
        let refused = gateway
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "TUN-E026");
    });
}

#[test]
fn session_opens_through_the_intersection() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("open");
        let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        push_all(&core, &gateway, allow(&["10.20.0.0/16", "192.168.0.0/16"])).await;
        let store = MemoryReplayStore::new();

        // Allowed by both.
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        let session = gateway.open_session(&grant, now(), &store).await.unwrap();
        assert_eq!(
            session.target.addrs(),
            &["10.20.0.5:22".parse::<SocketAddr>().unwrap()]
        );
        // The same grant again: refused by the agent's own store.
        let again = gateway
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert_eq!(again.code(), "GRT-E010");

        // Allowed locally, not by the core.
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.30.0.5", 22)
            .unwrap();
        let refused = gateway
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert!(refused.code().starts_with("SCP-E"), "{refused}");
        assert!(
            refused.to_string().contains("politique du core"),
            "{refused}"
        );

        // Allowed by the core, not locally: the core cannot widen.
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "192.168.1.5", 22)
            .unwrap();
        let refused = gateway
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert!(refused.code().starts_with("SCP-E"), "{refused}");
    });
}

/// An RDP resource of the test core answers its session parameters, as the
/// core takes them from its inventory; without them, an empty object.
#[test]
fn rdp_sessions_carry_the_parameters_of_their_resource() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("rdp");
        let rdp = |networks: &[&str]| PolicySpec {
            gateway_group: group().to_string(),
            allow: vec![AllowRuleSpec {
                label: None,
                networks: networks.iter().map(|n| (*n).to_owned()).collect(),
                ports: vec!["3389".into()],
            }],
            ..PolicySpec::default()
        };
        let gateway = agent(&core, &dir, "a", "a.version", rdp(&["10.0.0.0/8"])).await;
        push_all(&core, &gateway, rdp(&["10.20.0.0/16"])).await;
        let store = MemoryReplayStore::new();
        let params = RdpTargetParams {
            account: r"CORP\adm".into(),
            target_name: Some("win01.corp.example".into()),
            certificate_sha256: Some("ab".repeat(32)),
            mode: RdpMode::RestrictedAdmin,
            width: 1280,
            height: 720,
            farm: None,
        };
        let grant = core
            .issue_rdp_grant(group(), "10.20.0.7", 3389, &params)
            .unwrap();
        let session = gateway.open_session(&grant, now(), &store).await.unwrap();
        assert_eq!(session.rdp, Some(params.to_value()));
        assert_eq!(session.grant.claims.protocol, Protocol::Rdp);

        let grant = core
            .issue_grant(group(), Protocol::Rdp, "10.20.0.8", 3389)
            .unwrap();
        let session = gateway.open_session(&grant, now(), &store).await.unwrap();
        assert_eq!(session.rdp, Some(serde_json::json!({})));
    });
}

/// The recording stream of an RDP session reaches the test core as sent,
/// finished; a test core that refuses recordings stops the stream and the
/// pump reports the loss (the agent cuts the session, `RDP-E026`).
#[test]
fn rdp_recordings_are_kept_or_refused_by_the_test_core() {
    use ostena_tunnel::recording;
    for refuse in [false, true] {
        run(async move {
            let core = TestCore::start(
                Limits::default(),
                Behaviour {
                    refuse_recordings: refuse,
                    ..Behaviour::default()
                },
            )
            .unwrap();
            let dir = dir(&format!("rdp-recording-{refuse}"));
            let rdp = PolicySpec {
                gateway_group: group().to_string(),
                allow: vec![AllowRuleSpec {
                    label: None,
                    networks: vec!["10.0.0.0/8".into()],
                    ports: vec!["3389".into()],
                }],
                ..PolicySpec::default()
            };
            let gateway = agent(&core, &dir, "a", "a.version", rdp.clone()).await;
            push_all(&core, &gateway, rdp).await;
            let grant = core
                .issue_grant(group(), Protocol::Rdp, "10.20.0.9", 3389)
                .unwrap();
            let store = MemoryReplayStore::new();
            let session = gateway.open_session(&grant, now(), &store).await.unwrap();
            let channel = gateway.open_recording(session.session_id).await.unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel(recording::QUEUE);
            let pumped = tokio::spawn(recording::pump(rx, channel));
            let sent = tx.send(b"matroska".to_vec()).await;
            drop(tx);
            let pumped = tokio::time::timeout(Duration::from_secs(10), pumped)
                .await
                .unwrap()
                .unwrap();
            if refuse {
                let _ = sent;
                assert!(pumped.is_err());
                assert_eq!(core.refused_recordings(), [session.session_id]);
                assert!(core.recording(session.session_id).is_none());
            } else {
                sent.unwrap();
                pumped.unwrap();
                let (bytes, finished) = core
                    .finished_recording(session.session_id, Duration::from_secs(5))
                    .await
                    .unwrap();
                assert_eq!((bytes.as_slice(), finished), (&b"matroska"[..], true));
                assert_eq!(core.refused_recordings(), Vec::<Uuid>::new());
            }
        });
    }
}

/// A window smaller than what the pump writes at once: the core acknowledges
/// the start of a piece whose end is still held back, and the recording goes
/// on.
#[test]
fn a_piece_acknowledged_before_its_end_is_written_is_no_refusal() {
    use ostena_tunnel::recording;
    run(async {
        let limits = Limits {
            stream_window: 16 * 1024,
            ..Limits::default()
        };
        let core = TestCore::start(limits, Behaviour::default()).unwrap();
        let dir = dir("held-back");
        let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        push_all(&core, &gateway, allow(&["10.0.0.0/8"])).await;
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.9", 22)
            .unwrap();
        let store = MemoryReplayStore::new();
        let session = gateway.open_session(&grant, now(), &store).await.unwrap();
        let channel = gateway.open_recording(session.session_id).await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(recording::QUEUE);
        let pumped = tokio::spawn(recording::pump(rx, channel));
        let mut sent: Vec<u8> = Vec::new();
        for n in 0..16u8 {
            let piece = vec![n; 64 * 1024];
            sent.extend(&piece);
            if tx.send(piece).await.is_err() {
                break;
            }
        }
        drop(tx);
        tokio::time::timeout(Duration::from_secs(20), pumped)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let (bytes, finished) = core
            .finished_recording(session.session_id, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(finished && bytes == sent, "{} bytes kept", bytes.len());
    });
}

#[test]
fn empty_local_policy_lets_nothing_pass() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("empty");
        let gateway = agent(&core, &dir, "a", "a.version", PolicySpec::default()).await;
        push_all(&core, &gateway, allow(&["10.0.0.0/8"])).await;
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        let store = MemoryReplayStore::new();
        let refused = gateway
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert!(refused.code().starts_with("SCP-E"), "{refused}");
    });
}

/// Two agents of the same group, each with its own store: the second use of
/// a grant passes the second agent's store, the core refuses it.
#[test]
fn the_core_consumes_the_jti() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("jti");
        let a = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        let b = agent(&core, &dir, "b", "b.version", allow(&["10.0.0.0/8"])).await;
        push_all(&core, &a, allow(&["10.0.0.0/8"])).await;
        assert!(
            until(&b, |g| g.state().versions().keyset == Some(1)).await,
            "pushed to every agent"
        );
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        a.open_session(&grant, now(), &MemoryReplayStore::new())
            .await
            .unwrap();
        let refused = b
            .open_session(&grant, now(), &MemoryReplayStore::new())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "GRT-E010");
        assert!(
            refused.to_string().contains("refusé par le core"),
            "{refused}"
        );
    });
}

/// REG-SEC-05: a grant used once is refused when presented again after a
/// restart of the agent. The agent's own journal (kept on disk) refuses it
/// before the core is asked; the core refuses it too, whatever the agent
/// remembers (`the_core_consumes_the_jti`).
#[test]
fn reg_sec_05_grant_replayed_after_an_agent_restart_is_refused() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("replay-restart");
        let journal = dir.0.join("replay.journal");
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        {
            let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
            push_all(&core, &gateway, allow(&["10.0.0.0/8"])).await;
            let store = FileReplayStore::open(&journal).unwrap();
            gateway.open_session(&grant, now(), &store).await.unwrap();
        }
        // Restart: a new agent, the same state and journal files.
        let restarted = agent(&core, &dir, "b", "a.version", allow(&["10.0.0.0/8"])).await;
        push_all(&core, &restarted, allow(&["10.0.0.0/8"])).await;
        let store = FileReplayStore::open(&journal).unwrap();
        let refused = restarted
            .open_session(&grant, now(), &store)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "GRT-E010");
        assert!(
            !refused.to_string().contains("refusé par le core"),
            "refused by the journal of the agent: {refused}"
        );
        // Even with its journal lost, the agent gets the core's refusal.
        let refused = restarted
            .open_session(&grant, now(), &MemoryReplayStore::new())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "GRT-E010");
        assert!(
            refused.to_string().contains("refusé par le core"),
            "{refused}"
        );
    });
}

#[test]
fn lower_policy_version_is_refused() {
    let dir = dir("policy");
    let state = state(&dir, "keyset.version", allow(&["10.0.0.0/8"]));
    state.apply_policy(2, &allow(&["10.20.0.0/16"])).unwrap();
    let refused = state.apply_policy(1, &allow(&["10.0.0.0/8"])).unwrap_err();
    assert_eq!(refused, TunnelError::PolicyRollback { got: 1, current: 2 });
    assert_eq!(state.versions().policy, Some(2));
}

/// The key set version never goes back, even across a restart of the agent:
/// first through the state API, then with pushes from the core to a new
/// agent reading the same state file.
#[test]
fn keyset_version_never_goes_back_across_a_restart() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("keyset");
        let keys = vec![core.grant_key()];
        {
            let gateway = agent(&core, &dir, "a", "keyset.version", allow(&["10.0.0.0/8"])).await;
            core.push(&CoreMessage::KeySet {
                version: 5,
                keys: keys.clone(),
            })
            .await;
            assert!(until(&gateway, |g| g.state().versions().keyset == Some(5)).await);
            core.push(&CoreMessage::KeySet {
                version: 3,
                keys: keys.clone(),
            })
            .await;
            processed(&core, &gateway, 1).await;
            assert_eq!(gateway.state().versions().keyset, Some(5));
        }
        assert_eq!(
            std::fs::read_to_string(dir.0.join("keyset.version")).unwrap(),
            "5\n"
        );

        // Restart: a new agent reads the state file.
        let restarted = agent(&core, &dir, "b", "keyset.version", allow(&["10.0.0.0/8"])).await;
        let versions = restarted.state().versions();
        assert_eq!(versions.keyset, None, "no keys before the core pushes");
        assert_eq!(versions.keyset_floor, Some(5));
        core.push(&CoreMessage::KeySet {
            version: 3,
            keys: keys.clone(),
        })
        .await;
        processed(&core, &restarted, 1).await;
        assert_eq!(
            restarted.state().versions().keyset,
            None,
            "version 3 refused"
        );
        assert_eq!(
            restarted.state().apply_keyset(4, &keys).unwrap_err(),
            TunnelError::KeySetRollback { got: 4, current: 5 }
        );
        // The same version as before the restart is accepted again.
        core.push(&CoreMessage::KeySet { version: 5, keys }).await;
        assert!(until(&restarted, |g| g.state().versions().keyset == Some(5)).await);
    });
}

#[test]
fn unreadable_keyset_state_refuses_to_open() {
    let dir = dir("unreadable");
    std::fs::write(dir.0.join("keyset.version"), "not a version").unwrap();
    let opened = GatewayState::open(GatewayParams {
        gateway_group: group(),
        mode: Mode::Production,
        local_policy: PolicySpec::default(),
        infrastructure: Arc::new(Mutex::new(Vec::new())),
        local_addresses: SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        keyset_state: dir.0.join("keyset.version"),
        write_private: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
        grant_policy: ostena_grant::Policy::default(),
    });
    assert_eq!(opened.unwrap_err().code(), "TUN-E015");
}

#[test]
fn policy_of_another_group_is_refused() {
    let dir = dir("other");
    let state = state(&dir, "keyset.version", allow(&["10.0.0.0/8"]));
    let mut other = allow(&["10.0.0.0/8"]);
    other.gateway_group = "00000000-0000-0000-0000-000000000001".into();
    assert_eq!(
        state.apply_policy(1, &other).unwrap_err().code(),
        "TUN-E028"
    );
    assert_eq!(state.versions().policy, None);
}

/// Echoes the browser stream: what the core sends comes back, counted as
/// sent to and received from the target.
struct Echo;

impl ostena_tunnel::browser::BrowserDriver for Echo {
    fn serves(&self, protocol: Protocol) -> bool {
        protocol == Protocol::Ssh
    }

    async fn run(
        &self,
        _: ostena_tunnel::gateway::Session,
        mut channel: ostena_tunnel::Channel,
    ) -> ostena_tunnel::browser::Ended {
        let mut buf = vec![0u8; 4096];
        let mut bytes = 0u64;
        while let Ok(Some(n)) = channel.recv.read(&mut buf).await {
            bytes += n as u64;
            if channel.send.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = channel.send.finish();
        ostena_tunnel::browser::Ended {
            reason: "fin du flux navigateur".into(),
            bytes_to_target: bytes,
            bytes_from_target: bytes,
            redirected_to: None,
        }
    }
}

/// Serves the browser streams the core opens towards `gateway` with
/// `driver`, each with the replay store `store`.
fn serve_browsers<D: ostena_tunnel::browser::BrowserDriver>(
    gateway: &Arc<Gateway>,
    driver: D,
    store: Arc<MemoryReplayStore>,
) {
    let mut incoming = gateway.link().take_incoming().unwrap();
    let gateway = gateway.clone();
    let driver = Arc::new(driver);
    tokio::spawn(async move {
        while let Some((_, class, channel)) = incoming.recv().await {
            assert_eq!(class, ostena_tunnel::StreamClass::Interactive);
            let (gateway, driver, store) = (gateway.clone(), driver.clone(), store.clone());
            tokio::spawn(async move {
                ostena_tunnel::browser::serve(&gateway, channel, &*store, &*driver, now()).await;
            });
        }
    });
}

#[test]
fn a_browser_stream_opens_a_session_and_relays() {
    use ostena_tunnel::browser::Answer;
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("browser");
        let gateway = Arc::new(agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await);
        push_all(&core, &gateway, allow(&["10.0.0.0/8"])).await;
        let store = Arc::new(MemoryReplayStore::new());
        serve_browsers(&gateway, Echo, store.clone());

        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        let (answer, mut channel) = core.open_browser(&grant).await.unwrap();
        let Answer::Opened { session } = answer else {
            panic!("{answer:?}");
        };
        // Frames go through in both directions, in order.
        let sent: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        channel.send.write_all(&sent).await.unwrap();
        let mut back = vec![0u8; sent.len()];
        channel.recv.read_exact(&mut back).await.unwrap();
        assert_eq!(back, sent);
        // Round trips on the stream alone (core → agent → core), the part
        // of the tunnel in the gateway latency.
        let mut rtts = Vec::with_capacity(500);
        let mut small = [0u8; 24];
        for i in 0..500u32 {
            let started = std::time::Instant::now();
            let sent = [(i % 251) as u8; 24];
            channel.send.write_all(&sent).await.unwrap();
            channel.recv.read_exact(&mut small).await.unwrap();
            rtts.push(started.elapsed());
            assert_eq!(small, sent);
        }
        rtts.sort();
        eprintln!(
            "browser_stream.rtt: 500 allers-retours core → agent → core, p50 {} µs, p99 {} µs",
            rtts[250].as_micros(),
            rtts[495].as_micros()
        );
        // The core finishes its half: the session ends and is reported.
        channel.send.finish().unwrap();
        let mut rest = [0u8; 1];
        assert!(matches!(channel.recv.read(&mut rest).await, Ok(None)));
        let reported = until(&gateway, |_| {
            core.sessions_closed()
                .iter()
                .any(|(s, r)| *s == session.to_string() && r == "fin du flux navigateur")
        })
        .await;
        assert!(reported, "{:?}", core.sessions_closed());

        // The same grant again: refused by the store, with its code.
        let (answer, _) = core.open_browser(&grant).await.unwrap();
        assert_eq!(
            answer,
            Answer::Refused {
                code: "GRT-E010".into()
            }
        );
        // A protocol the agent does not serve: GTW-E006.
        let grant = core
            .issue_grant(group(), Protocol::Rdp, "10.20.0.6", 3389)
            .unwrap();
        let (answer, _) = core.open_browser(&grant).await.unwrap();
        assert_eq!(
            answer,
            Answer::Refused {
                code: "GTW-E006".into()
            }
        );
    });
}

#[test]
fn an_agent_without_browser_driver_refuses_and_burns_the_grant() {
    use ostena_tunnel::browser::{Answer, NoDriver};
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("nodriver");
        let gateway = Arc::new(agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await);
        push_all(&core, &gateway, allow(&["10.0.0.0/8"])).await;
        let store = Arc::new(MemoryReplayStore::new());
        serve_browsers(&gateway, NoDriver, store.clone());
        let grant = core
            .issue_grant(group(), Protocol::Ssh, "10.20.0.5", 22)
            .unwrap();
        let (answer, _) = core.open_browser(&grant).await.unwrap();
        assert_eq!(
            answer,
            Answer::Refused {
                code: "GTW-E006".into()
            }
        );
        // Consumed by the agent, never sent to the core.
        let again = gateway
            .open_session(&grant, now(), &*store)
            .await
            .unwrap_err();
        assert_eq!(again.code(), "GRT-E010");
        assert_eq!(core.sessions_closed(), Vec::new());
    });
}

#[test]
fn session_deadlines_reach_the_subscribers() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("deadline");
        let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        let mut deadlines = gateway.subscribe_session_deadlines();
        let session = Uuid::random().unwrap();
        let before = tokio::time::Instant::now();
        assert_eq!(core.session_deadline(session, 0, "POL-E002").await, 1);
        assert_eq!(core.session_deadline(session, 120, "POL-E007").await, 1);
        let refused = tokio::time::timeout(Duration::from_secs(5), deadlines.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refused.session_id, session);
        assert_eq!(refused.after, None);
        assert_eq!(refused.code, "POL-E002");
        assert!(refused.received >= before);
        let shortened = deadlines.recv().await.unwrap();
        assert_eq!(shortened.after, Some(Duration::from_secs(120)));
        assert_eq!(shortened.code, "POL-E007");
    });
}

#[test]
fn notice_is_applied_and_followed() {
    run(async {
        let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
        let dir = dir("notice");
        let gateway = agent(&core, &dir, "a", "a.version", allow(&["10.0.0.0/8"])).await;
        let mut notice = gateway.state().subscribe_notice();
        assert!(notice.borrow().is_none());
        core.push(&CoreMessage::Notice {
            banner: "Mention\nNotice".into(),
        })
        .await;
        processed(&core, &gateway, 1).await;
        assert!(notice.has_changed().unwrap());
        assert_eq!(
            notice.borrow_and_update().as_deref(),
            Some("Mention\nNotice")
        );
        // The same text again changes nothing; another one replaces it.
        core.push(&CoreMessage::Notice {
            banner: "Mention\nNotice".into(),
        })
        .await;
        processed(&core, &gateway, 2).await;
        assert!(!notice.has_changed().unwrap());
        core.push(&CoreMessage::Notice {
            banner: "Autre".into(),
        })
        .await;
        processed(&core, &gateway, 3).await;
        assert_eq!(notice.borrow_and_update().as_deref(), Some("Autre"));
    });
}
