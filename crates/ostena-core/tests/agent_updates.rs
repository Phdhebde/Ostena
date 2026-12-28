//! The updates of the agents (ADR-0063) against PostgreSQL: the deposit of
//! a signed file, whose turn it is, and what the machines report (see
//! `common/mod.rs` for the environment).

#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TestDb, block_on};
use ostena_common::api::gateways::{
    MachineUpdate, NewAgentRelease, RELEASE_PIECE, ReleasePiece, UpdateReadiness, UpdateRequest,
    UpdateState,
};
use ostena_core::agent_updates::{self, NO_NEWS, SILENCE};
use ostena_core::audit;
use ostena_core::cache::AgentCache;
use ostena_core::gateways::GatewayError;
use ostena_core::inventory::{self, Admin};
use ostena_core::store::PgStore;
use ostena_crypto::agent_release::{Description, Head, Package, Platform};
use ostena_crypto::hybrid::signature::SigningKey;
use ostena_crypto::sha256;
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{
    CoreMessage, UPDATE_CHUNK, UpdateOutcome, UpdateStatus, UpdateStep, chunk_data,
};
use ostena_tunnel::enroll::AgentRegistry;
use sqlx::PgPool;

const PARIS: Uuid = Uuid::from_bytes([0x71; 16]);
const LYON: Uuid = Uuid::from_bytes([0x72; 16]);
/// Two machines in Paris, one in Lyon.
const A: Uuid = Uuid::from_bytes([0xa1; 16]);
const B: Uuid = Uuid::from_bytes([0xa2; 16]);
const C: Uuid = Uuid::from_bytes([0xa3; 16]);

const ME: Admin = Admin::Database;

/// A signed file and its packages, whose sizes fall on no boundary.
struct File {
    head: Head,
    packages: Vec<(String, Vec<u8>)>,
}

fn file(serial: u64) -> File {
    let bytes = |len: usize, salt: u8| -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i ^ (i / 253)) % 251).unwrap() ^ salt)
            .collect()
    };
    let mut packages = vec![
        ("ostena-agent_1.1.0_amd64.deb".to_owned(), bytes(40_001, 1)),
        (
            "ostena_1.1.0_amd64.deb".to_owned(),
            bytes(RELEASE_PIECE + 99_999, 2),
        ),
        ("ostena-agent-1.1.0-x64.msi".to_owned(), bytes(1, 3)),
    ];
    let described = packages
        .iter()
        .map(|(name, data)| Package {
            platform: Platform::of_package(name).unwrap(),
            name: name.clone(),
            size: data.len() as u64,
        })
        .collect();
    let description = Description::new("1.1.0", serial, described).unwrap();
    let order = |name: &str| description.packages().iter().position(|p| p.name == name);
    packages.sort_by_key(|(name, _)| order(name));
    let digests: Vec<[u8; 32]> = packages.iter().map(|(_, d)| sha256::digest(d)).collect();
    let (key, _) = SigningKey::generate().unwrap();
    File {
        head: Head::sign(&description, &digests, &key).unwrap(),
        packages,
    }
}

impl File {
    fn payload(&self) -> Vec<u8> {
        self.packages.iter().flat_map(|(_, d)| d.clone()).collect()
    }
}

async fn send(pool: &PgPool, head: &Head, payload: &[u8]) -> Result<(), GatewayError> {
    let mut start = head.encode();
    start.extend_from_slice(&payload[..100]);
    let deposit = agent_updates::deposit(
        pool,
        ME,
        &NewAgentRelease {
            head: URL_SAFE_NO_PAD.encode(&start),
        },
    )
    .await?;
    assert_eq!(deposit.start as usize, head.encode().len());
    assert_eq!(deposit.size, payload.len() as u64);
    let id = Uuid::parse(&deposit.id).unwrap();
    // The last first: the order does not matter.
    for (i, data) in payload.chunks(RELEASE_PIECE).enumerate().rev() {
        let piece = ReleasePiece {
            offset: (i * RELEASE_PIECE) as u64,
            data: URL_SAFE_NO_PAD.encode(data),
        };
        agent_updates::add_piece(pool, ME, id, &piece).await?;
    }
    agent_updates::complete(pool, ME, id).await
}

fn field<T: std::fmt::Debug>(r: Result<T, GatewayError>) -> &'static str {
    match r {
        Err(GatewayError::Field(f, _) | GatewayError::Conflict(f, _)) => f,
        other => panic!("{other:?}"),
    }
}

fn status(serial: u64) -> UpdateStatus {
    UpdateStatus {
        version: Some("1.0.0".into()),
        serial: Some(serial),
        platform: Some("debian-amd64".into()),
        code: None,
        detail: String::new(),
        last: None,
    }
}

/// The same after a run of the installer.
fn after(serial: u64, offered: u64, code: Option<&str>, at: u64) -> UpdateStatus {
    UpdateStatus {
        last: Some(UpdateOutcome {
            serial: Some(offered),
            code: code.map(Into::into),
            detail: String::new(),
            finished_at: at,
        }),
        ..status(serial)
    }
}

async fn fixture(test: &str) -> Option<(TestDb, PgPool)> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let store = PgStore::new(pool.clone(), Arc::new(AgentCache::default()));
    for (id, name) in [(PARIS, "paris"), (LYON, "lyon")] {
        inventory::create_group(&pool, Some(id), name, &[])
            .await
            .unwrap();
    }
    for (print, group, agent) in [(1, PARIS, A), (2, PARIS, B), (3, LYON, C)] {
        store.register([print; 32], group, agent).await.unwrap();
    }
    Some((db, pool))
}

async fn update_of(pool: &PgPool, agent: Uuid) -> MachineUpdate {
    let offered = agent_updates::offered(pool).await.unwrap();
    agent_updates::of_machines(pool, offered.as_ref())
        .await
        .unwrap()
        .remove(&agent.to_string())
        .unwrap()
}

async fn state(pool: &PgPool, agent: Uuid) -> UpdateState {
    update_of(pool, agent).await.order.unwrap().state
}

async fn order(pool: &PgPool, serial: u64, machines: &[Uuid]) -> Result<(), GatewayError> {
    let asked = UpdateRequest {
        serial,
        machines: machines.iter().map(Uuid::to_string).collect(),
        when_idle: true,
    };
    agent_updates::order(pool, ME, &asked).await
}

/// One look at the orders, every machine connected and idle: who is told.
async fn pass(pool: &PgPool) -> Vec<Uuid> {
    let (_, offers) = agent_updates::pass(pool, |_| Some(0)).await.unwrap();
    offers.into_iter().map(|(agent, _)| agent).collect()
}

async fn records(pool: &PgPool, event: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
        .bind(event)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn a_signed_file_is_deposited_whole_or_not_at_all() {
    block_on(async {
        let Some((db, pool)) = fixture("updates_deposit").await else {
            return;
        };
        let junk = NewAgentRelease {
            head: URL_SAFE_NO_PAD.encode("MZ"),
        };
        assert_eq!(
            field(agent_updates::deposit(&pool, ME, &junk).await),
            "head"
        );
        let good = file(200);
        let mut altered = good.payload();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(field(send(&pool, &good.head, &altered).await), "file");
        altered = good.payload();
        altered[UPDATE_CHUNK] ^= 1;
        assert_eq!(field(send(&pool, &good.head, &altered).await), "file");
        assert!(agent_updates::offered(&pool).await.unwrap().is_none());

        send(&pool, &good.head, &good.payload()).await.unwrap();
        let offered = agent_updates::offered(&pool).await.unwrap().unwrap();
        assert_eq!((offered.version.as_str(), offered.serial), ("1.1.0", 200));
        assert_eq!(offered.platforms, ["debian-amd64", "windows-x64"]);
        // Its key is not one of the binary: said, not refused.
        assert!(!offered.signature_checked);
        // A second one replaces it.
        let next = file(300);
        send(&pool, &next.head, &next.payload()).await.unwrap();
        let offered = agent_updates::offered(&pool).await.unwrap().unwrap();
        assert_eq!(offered.serial, 300);
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_release")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, 1);
        assert_eq!(records(&pool, "agent.release_added").await, 2);
        db.drop_database().await;
    });
}

#[test]
fn a_machine_only_receives_what_it_was_ordered() {
    block_on(async {
        let Some((db, pool)) = fixture("updates_download").await else {
            return;
        };
        let signed = file(200);
        send(&pool, &signed.head, &signed.payload()).await.unwrap();
        assert_eq!(update_of(&pool, A).await.readiness, UpdateReadiness::TooOld);
        assert_eq!(field(order(&pool, 200, &[A]).await), "machines");
        for agent in [A, B] {
            agent_updates::told(&pool, agent, &status(100))
                .await
                .unwrap();
        }
        assert_eq!(update_of(&pool, A).await.readiness, UpdateReadiness::Ready);
        assert_eq!(field(order(&pool, 100, &[A]).await), "serial");
        order(&pool, 200, &[A]).await.unwrap();
        assert_eq!(field(order(&pool, 200, &[A]).await), "machines");

        // Not before its turn.
        let get = async |agent, name: &str, offset| {
            let answer = agent_updates::chunk(&pool, agent, 200, name, offset)
                .await
                .unwrap();
            let CoreMessage::UpdateChunk { data, .. } = answer else {
                panic!("{answer:?}")
            };
            chunk_data(&data).unwrap()
        };
        let name = signed.packages[0].0.clone();
        assert_eq!(get(A, &name, 0).await, b"");
        let (_, offers) = agent_updates::pass(&pool, |_| Some(0)).await.unwrap();
        let [
            (
                agent,
                CoreMessage::UpdateOffer {
                    serial, manifest, ..
                },
            ),
        ] = offers.as_slice()
        else {
            panic!("{offers:?}")
        };
        assert_eq!((*agent, *serial), (A, 200));
        assert_eq!(manifest.as_bytes(), signed.head.manifest);
        for (name, data) in &signed.packages {
            let mut received = Vec::new();
            while received.len() < data.len() {
                let piece = get(A, name, received.len() as u64).await;
                assert_ne!(piece, b"");
                received.extend(piece);
            }
            assert!(received == *data, "{name}");
            // Neither past its end, nor for another machine.
            let end = data.len().next_multiple_of(UPDATE_CHUNK) as u64;
            assert_eq!(get(A, name, end).await, b"");
            assert_eq!(get(B, name, 0).await, b"");
        }
        assert_eq!(get(A, "autre.deb", 0).await, b"");
        // The file does not change under a machine.
        let next = file(300);
        assert_eq!(
            field(send(&pool, &next.head, &next.payload()).await),
            "orders"
        );
        db.drop_database().await;
    });
}

#[test]
fn machines_go_one_at_a_time_and_a_failure_stops_the_rest() {
    block_on(async {
        let Some((db, pool)) = fixture("updates_turns").await else {
            return;
        };
        let signed = file(200);
        send(&pool, &signed.head, &signed.payload()).await.unwrap();
        for agent in [A, B, C] {
            agent_updates::told(&pool, agent, &after(100, 200, None, 7))
                .await
                .unwrap();
        }
        order(&pool, 200, &[A, B, C]).await.unwrap();
        assert_eq!(records(&pool, "agent.update_ordered").await, 3);

        // Busy or off: it waits, and the next one of its group goes.
        let (_, offers) = agent_updates::pass(&pool, |a| (a != C).then_some(usize::from(a == A)))
            .await
            .unwrap();
        assert_eq!(offers.iter().map(|(a, _)| *a).collect::<Vec<_>>(), [B]);
        assert_eq!(pass(&pool).await, [C]);
        assert_eq!(pass(&pool).await, []);
        assert_eq!(state(&pool, A).await, UpdateState::Waiting);

        // The run it already told of is not this one's.
        let step = async |agent, step| {
            agent_updates::progress(&pool, agent, 200, step, None)
                .await
                .unwrap()
        };
        step(B, UpdateStep::Downloading).await;
        step(B, UpdateStep::Installing).await;
        agent_updates::told(&pool, B, &after(200, 200, None, 7))
            .await
            .unwrap();
        assert_eq!(state(&pool, B).await, UpdateState::Installing);
        assert_eq!(pass(&pool).await, []);
        let told = agent_updates::told(&pool, B, &after(200, 200, None, 8))
            .await
            .unwrap();
        assert_eq!(told.events.len(), 1);
        assert_eq!(state(&pool, B).await, UpdateState::Done);
        assert_eq!(
            update_of(&pool, B).await.readiness,
            UpdateReadiness::Current
        );

        // Lyon fails: Paris goes no further.
        let told = agent_updates::told(&pool, C, &after(100, 200, Some("AGU-E010"), 8))
            .await
            .unwrap();
        assert_eq!(told.events.len(), 2);
        let failed = update_of(&pool, C).await.order.unwrap();
        assert_eq!(failed.state, UpdateState::Failed);
        assert_eq!(failed.code.as_deref(), Some("AGU-E010"));
        let stopped = update_of(&pool, A).await.order.unwrap();
        assert_eq!(stopped.state, UpdateState::Cancelled);
        assert_eq!(stopped.code.as_deref(), Some("AGU-E010"));
        assert_eq!(pass(&pool).await, []);

        // Ordered again, withdrawn, then ordered and refused by the machine.
        let a = [A.to_string()];
        order(&pool, 200, &[A]).await.unwrap();
        agent_updates::cancel(&pool, ME, &a).await.unwrap();
        assert_eq!(field(agent_updates::cancel(&pool, ME, &a).await), "started");
        assert_eq!(records(&pool, "agent.update_cancelled").await, 1);
        order(&pool, 200, &[A]).await.unwrap();
        assert_eq!(pass(&pool).await, [A]);
        let refusal = Some(("AGU-E003", "signature"));
        agent_updates::progress(&pool, A, 200, UpdateStep::Refused, refusal)
            .await
            .unwrap();
        let order = update_of(&pool, A).await.order.unwrap();
        assert_eq!(order.code.as_deref(), Some("AGU-E003"));
        db.drop_database().await;
    });
}

#[test]
fn a_silent_machine_fails_until_it_speaks_again() {
    block_on(async {
        let Some((db, pool)) = fixture("updates_silence").await else {
            return;
        };
        let signed = file(200);
        send(&pool, &signed.head, &signed.payload()).await.unwrap();
        let age = async |seconds: u64| {
            sqlx::query("UPDATE agent_update SET news_at = news_at - $1")
                .bind(i64::try_from(seconds).unwrap())
                .execute(&pool)
                .await
                .unwrap();
        };
        let code = async || update_of(&pool, A).await.order.unwrap().code;
        agent_updates::told(&pool, A, &status(100)).await.unwrap();
        order(&pool, 200, &[A]).await.unwrap();
        assert_eq!(pass(&pool).await, [A]);

        // It restarts before the installer had anything: told again, but not
        // twice at once.
        let offer = async || {
            agent_updates::told(&pool, A, &status(100))
                .await
                .unwrap()
                .offer
        };
        assert!(offer().await.is_none());
        age(60).await;
        assert!(offer().await.is_some());
        assert!(offer().await.is_none());

        age(SILENCE + 1).await;
        assert_eq!(pass(&pool).await, []);
        assert_eq!(code().await.as_deref(), Some(NO_NEWS));
        // It comes back and says what happened: that is what counts.
        agent_updates::told(&pool, A, &after(200, 200, None, 9))
            .await
            .unwrap();
        assert_eq!(state(&pool, A).await, UpdateState::Done);
        assert_eq!(code().await, None);
        db.drop_database().await;
    });
}
