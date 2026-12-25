//! The clients of the vault through its listener, on real sockets: pairing,
//! renewal, revocation, and what strangers cannot do.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers"
)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{ROOT, TestDb, block_on, give, open, refused, typed, unseal, with_options};
use ostena_audit::{Outcome, Record};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::tls::{self, Identity};
use ostena_platform::private_file::Reader;
use ostena_vault::Id;
use ostena_vault::net::{Limits, Network};
use ostena_vault::peers::{Invitation, Invited, PeerSummary};
use ostena_vault::vault::{Options, Purpose, Vault};
use ostena_vault_proto::LinkError;
use ostena_vault_proto::client::{Endpoint, Issued, Session, pair};
use ostena_vault_proto::frame;
use ostena_vault_proto::message::{
    Answer, Claim, EnvelopeKey, GrantKey, GrantKeys, PeerRequest, PublicKey, decode, encode,
};
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use ostena_vault_proto::upkeep::{Duties, pass};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const AGENT: Id = Id::from_bytes([0xa1; 16]);
const GROUP: Id = Id::from_bytes([0xb2; 16]);
const INVITED_AGENT: Invited = Invited::Agent {
    agent: AGENT,
    group: GROUP,
};
/// Far enough for a certificate of 90 days to be renewed.
const DAYS_70: u64 = 70 * 86_400;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A vault that listens.
struct Net {
    db: TestDb,
    vault: Arc<Vault>,
    shares: Vec<String>,
    endpoint: Endpoint,
    dir: PathBuf,
    task: JoinHandle<()>,
}

impl Net {
    async fn start(test: &str, limits: Limits) -> Option<Self> {
        let db = TestDb::create(test).await?;
        let (vault, shares) = open(&db).await;
        let dir = std::env::temp_dir().join(format!("ostena-vn-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let vault = Arc::new(vault);
        let (endpoint, task) = listen(&vault, &dir, limits).await;
        Some(Self {
            db,
            vault,
            shares,
            endpoint,
            dir,
            task,
        })
    }

    async fn end(self) {
        self.task.abort();
        self.vault.stop().await;
        drop(self.vault);
        std::fs::remove_dir_all(&self.dir).unwrap();
        self.db.drop_database().await;
    }

    fn store(&self, name: &str) -> IdentityStore {
        IdentityStore::new(self.dir.join(name), Reader::CurrentProcess)
    }

    async fn invite(&self, whom: Invited) -> (Invitation, PairingToken) {
        let made = self
            .vault
            .peer_invite(ROOT, whom, "label".into())
            .await
            .unwrap();
        let token = PairingToken::parse(&made.token).unwrap();
        (made, token)
    }

    /// Pairs `claim` with a new token; its identity is stored.
    async fn paired(&self, name: &str, whom: Invited, claim: Claim) -> (Id, IdentityStore) {
        let (_, token) = self.invite(whom).await;
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let (id, issued) = pair(&self.endpoint, &token, claim, &key).await.unwrap();
        let store = self.store(name);
        store.save(&issued.certificate, &pkcs8, None).unwrap();
        (id, store)
    }

    async fn core(&self) -> (Id, IdentityStore, GrantKeys) {
        let keys = grant_keys(1, 1);
        let claim = Claim::Core {
            grant_keys: keys.clone(),
        };
        let (id, store) = self.paired("core.pem", Invited::Core {}, claim).await;
        (id, store, keys)
    }

    async fn agent(&self) -> IdentityStore {
        self.paired("agent.pem", INVITED_AGENT, agent_claim())
            .await
            .1
    }

    async fn session(&self, store: &IdentityStore) -> Result<Session, LinkError> {
        Session::open(&self.endpoint, &store.load().unwrap().identity).await
    }

    async fn listed(&self, id: Id) -> PeerSummary {
        let list = self.vault.peer_list(None).await.unwrap();
        list.into_iter().find(|p| p.id == id).unwrap()
    }

    async fn records(&self, kind: &str) -> Vec<Record> {
        let pool = self.db.owner_pool().await;
        let bodies: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = $1 ORDER BY seq")
                .bind(kind)
                .fetch_all(&pool)
                .await
                .unwrap();
        pool.close().await;
        bodies.iter().map(|b| Record::decode(b).unwrap()).collect()
    }

    /// A TLS connection by hand.
    async fn raw(&self, identity: Option<&Identity>) -> std::io::Result<TlsStream<TcpStream>> {
        let config = tls::vault::client_config(self.endpoint.authority, identity).unwrap();
        let tcp = TcpStream::connect(&self.endpoint.address).await?;
        TlsConnector::from(config)
            .connect(tls::vault::server_name().unwrap(), tcp)
            .await
    }
}

async fn listen(
    vault: &Arc<Vault>,
    dir: &std::path::Path,
    limits: Limits,
) -> (Endpoint, JoinHandle<()>) {
    let address = "127.0.0.1:0".parse().unwrap();
    let network = Network::bind(address, dir, Arc::clone(vault), limits)
        .await
        .unwrap();
    let authority = vault.status().await.unwrap().authority.unwrap();
    let endpoint = Endpoint {
        address: network.local_addr().unwrap().to_string(),
        authority: ostena_common::config::pair::parse_fingerprint(&authority).unwrap(),
        timeout: Duration::from_secs(5),
    };
    let task = tokio::spawn(network.run());
    // Its certificate is issued by the task.
    for _ in 0..500 {
        if dir.join("server.pem").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    (endpoint, task)
}

fn grant_keys(version: u64, keys: usize) -> GrantKeys {
    let key = || SigningKey::generate().unwrap().0.verifying_key();
    GrantKeys {
        version,
        keys: (0..keys)
            .map(|_| GrantKey {
                public_key: PublicKey(key()),
                retire_at: None,
            })
            .collect(),
        hybrid_keys: vec![],
    }
}

fn agent_claim() -> Claim {
    let (envelope, _) = RecipientKey::generate().unwrap();
    Claim::Agent {
        agent: AGENT,
        group: GROUP,
        envelope_key: EnvelopeKey(envelope.public_key().clone()),
    }
}

async fn try_pair(
    endpoint: &Endpoint,
    token: &PairingToken,
    claim: Claim,
) -> Result<(Id, Issued), LinkError> {
    let (key, _) = SigningKey::generate().unwrap();
    pair(endpoint, token, claim, &key).await
}

#[track_caller]
fn link_refused<T>(result: Result<T, LinkError>, code: &str) {
    match result {
        Ok(_) => panic!("accepted instead of {code}"),
        Err(e) => assert_eq!(e.code(), code, "{e}"),
    }
}

/// Waits for the vault to close `stream`; how long it took.
async fn closed(stream: &mut (impl AsyncReadExt + Unpin)) -> Duration {
    let start = Instant::now();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(10), async {
        while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    })
    .await
    .expect("still open");
    start.elapsed()
}

#[test]
fn a_core_is_paired_confirmed_and_renewed() {
    block_on(async {
        let Some(net) = Net::start("core_paired", Limits::default()).await else {
            return;
        };
        let (id, store, keys) = net.core().await;
        let mut session = net.session(&store).await.unwrap();
        let state = session.status().await.unwrap();
        assert_eq!((state.id, state.confirmed), (id, false));
        assert_eq!(state.grant_keys, Some((1, keys.fingerprint())));
        assert_eq!(net.listed(id).await.state, "unconfirmed");
        // Not validated: it revokes no one.
        link_refused(session.revoke_agents(vec![AGENT]).await, "VLT-E021");

        refused(net.vault.peer_confirm(ROOT, id, [0; 32]).await, "VLT-E021");
        let fingerprint = keys.fingerprint();
        net.vault.peer_confirm(ROOT, id, fingerprint).await.unwrap();
        assert!(session.status().await.unwrap().confirmed);
        assert_eq!(net.listed(id).await.state, "active");

        // Another set: accepted alone, recorded; an older one is refused.
        let rotated = grant_keys(2, 2);
        session.announce(rotated.clone()).await.unwrap();
        session.announce(rotated.clone()).await.unwrap();
        link_refused(session.announce(keys).await, "VLT-E021");
        link_refused(session.announce(grant_keys(2, 1)).await, "VLT-E021");
        assert_eq!(net.records("vault.grant_keys_changed").await.len(), 1);

        // Nothing due yet, then a renewal; the former certificate serves
        // until the new one is used, not after.
        let duties = Duties {
            grant_keys: Some(rotated),
            revoked_agents: vec![],
            ended_sessions: vec![],
        };
        let report = pass(&net.endpoint, &store, now(), &duties).await.unwrap();
        assert!(report.renewed.is_none() && !report.announced);
        let former = store.load().unwrap().identity;
        let report = pass(&net.endpoint, &store, now() + DAYS_70, &duties)
            .await
            .unwrap();
        assert!(report.renewed.is_some() && report.state.confirmed);
        assert_ne!(
            store.load().unwrap().identity.certificate(),
            former.certificate()
        );
        link_refused(Session::open(&net.endpoint, &former).await, "VLT-E002");
        assert_eq!(net.records("vault.peer_certificate_retired").await.len(), 1);
        // The connection opened with the former one was closed.
        link_refused(session.status().await, "VLT-E002");
        net.end().await;
    });
}

#[test]
fn a_certificate_renewed_but_never_used_changes_nothing() {
    block_on(async {
        let Some(net) = Net::start("renewed_not_used", Limits::default()).await else {
            return;
        };
        let store = net.agent().await;
        let mut session = net.session(&store).await.unwrap();
        // The answers are lost: the agent goes on, and asks again.
        for _ in 0..3 {
            let (key, _) = SigningKey::generate().unwrap();
            session.renew(&key).await.unwrap();
        }
        assert!(net.session(&store).await.unwrap().status().await.is_ok());
        net.end().await;
    });
}

#[test]
fn an_agent_gives_its_envelope_key_once_with_its_token() {
    block_on(async {
        let Some(net) = Net::start("agent_paired", Limits::default()).await else {
            return;
        };
        let claim = agent_claim();
        let Claim::Agent { envelope_key, .. } = &claim else {
            unreachable!()
        };
        let sha256: String = envelope_key.sha256().map(|b| format!("{b:02x}")).concat();
        let (id, store) = net.paired("agent.pem", INVITED_AGENT, claim.clone()).await;
        assert_eq!(id, AGENT);
        let listed = net.listed(AGENT).await;
        assert_eq!(listed.state, "active");
        assert_eq!(listed.group, Some(GROUP));
        assert_eq!(listed.envelope_sha256.as_deref(), Some(sha256.as_str()));
        // What is reserved to a core, and what is not in the protocol: the
        // core has no message to give the key of an agent.
        let mut session = net.session(&store).await.unwrap();
        link_refused(session.announce(grant_keys(9, 1)).await, "VLT-E021");
        link_refused(session.revoke_agents(vec![AGENT]).await, "VLT-E021");
        // Renewed: the same envelope key.
        pass(&net.endpoint, &store, now() + DAYS_70, &Duties::default())
            .await
            .unwrap();
        assert_eq!(
            net.listed(AGENT).await.envelope_sha256.as_deref(),
            Some(sha256.as_str())
        );
        // Enrolled again: the former certificate is refused at once.
        net.paired("again.pem", INVITED_AGENT, agent_claim()).await;
        link_refused(net.session(&store).await, "VLT-E002");
        assert_ne!(
            net.listed(AGENT).await.envelope_sha256.as_deref(),
            Some(sha256.as_str())
        );
        net.end().await;
    });
}

#[test]
fn a_token_serves_once_whoever_comes_first() {
    block_on(async {
        let Some(net) = Net::start("token_once", Limits::default()).await else {
            return;
        };
        // Stolen and used first: its owner is refused, and it is recorded.
        let (made, token) = net.invite(Invited::Core {}).await;
        let claim = || Claim::Core {
            grant_keys: grant_keys(1, 1),
        };
        let (thief, _) = try_pair(&net.endpoint, &token, claim()).await.unwrap();
        assert_eq!(thief, made.peer);
        for _ in 0..3 {
            link_refused(try_pair(&net.endpoint, &token, claim()).await, "VLT-E011");
        }
        let refusals = net.records("vault.peer_refused").await;
        assert_eq!(refusals.len(), 1, "the first reuse only");
        assert_eq!(refusals[0].outcome, Outcome::Refused);
        // The thief is not validated: its keys are not the ones of the core.
        assert_eq!(net.listed(thief).await.state, "unconfirmed");
        net.end().await;
    });
}

#[test]
fn a_token_is_burnt_at_the_third_failure() {
    block_on(async {
        let Some(net) = Net::start("token_burnt", Limits::default()).await else {
            return;
        };
        let (_, token) = net.invite(INVITED_AGENT).await;
        let agent = |agent, group| {
            let (envelope, _) = RecipientKey::generate().unwrap();
            Claim::Agent {
                agent,
                group,
                envelope_key: EnvelopeKey(envelope.public_key().clone()),
            }
        };
        // Another agent, another group, another role: a stolen token gives
        // nothing else than what it was made for.
        for claim in [
            agent(Id::from_bytes([9; 16]), GROUP),
            agent(AGENT, Id::from_bytes([9; 16])),
            Claim::Core {
                grant_keys: grant_keys(1, 1),
            },
        ] {
            link_refused(try_pair(&net.endpoint, &token, claim).await, "VLT-E011");
        }
        link_refused(
            try_pair(&net.endpoint, &token, agent(AGENT, GROUP)).await,
            "VLT-E011",
        );
        assert_eq!(net.vault.peer_list(None).await.unwrap().len(), 0);
        assert_eq!(net.records("vault.peer_refused").await.len(), 4);
        // The secret of another token, under the identifier of this one.
        let (_, first) = net.invite(INVITED_AGENT).await;
        let (_, second) = net.invite(INVITED_AGENT).await;
        link_refused(
            try_pair(&net.endpoint, &first, agent(AGENT, GROUP)).await,
            "VLT-E011",
        );
        assert!(
            try_pair(&net.endpoint, &second, agent(AGENT, GROUP))
                .await
                .is_ok(),
            "only the last token of an agent serves"
        );
        net.end().await;
    });
}

#[test]
fn a_wrong_fingerprint_stops_the_client_before_its_token() {
    block_on(async {
        let Some(net) = Net::start("wrong_fingerprint", Limits::default()).await else {
            return;
        };
        let (_, token) = net.invite(INVITED_AGENT).await;
        let wrong = Endpoint {
            authority: [7; 32],
            ..net.endpoint.clone()
        };
        let e = try_pair(&wrong, &token, agent_claim()).await.unwrap_err();
        assert!(
            e.code() == "VLT-E012" && e.to_string().contains("empreinte"),
            "{e}"
        );
        assert!(try_pair(&net.endpoint, &token, agent_claim()).await.is_ok());
        net.end().await;
    });
}

#[test]
fn an_expired_token_is_refused_and_the_exchange_closes() {
    block_on(async {
        let Some(db) = TestDb::create("token_expired").await else {
            return;
        };
        let options = Options {
            token_ttl: Duration::from_millis(400),
            ..Options::default()
        };
        let vault = Arc::new(with_options(&db, options).await);
        let shares = common::init(&vault).await;
        unseal(&vault, &shares).await;
        let dir = std::env::temp_dir().join(format!("ostena-vn-{}-ttl", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (endpoint, task) = listen(&vault, &dir, Limits::default()).await;
        // No token: the exchange is closed.
        let unknown = PairingToken::generate().unwrap();
        link_refused(
            try_pair(&endpoint, &unknown, agent_claim()).await,
            "VLT-E012",
        );
        let made = vault
            .peer_invite(ROOT, INVITED_AGENT, String::new())
            .await
            .unwrap();
        link_refused(
            try_pair(&endpoint, &unknown, agent_claim()).await,
            "VLT-E011",
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let token = PairingToken::parse(&made.token).unwrap();
        link_refused(try_pair(&endpoint, &token, agent_claim()).await, "VLT-E012");
        task.abort();
        vault.stop().await;
        drop(vault);
        std::fs::remove_dir_all(dir).unwrap();
        db.drop_database().await;
    });
}

#[test]
fn a_revocation_closes_the_connection_and_outlives_a_restart() {
    block_on(async {
        let Some(net) = Net::start("revoked", Limits::default()).await else {
            return;
        };
        let agent = net.agent().await;
        let identity = agent.load().unwrap().identity;
        let mut open = net.raw(Some(&identity)).await.unwrap();
        // Said hello, idle.
        let limit = Duration::from_secs(5);
        assert!(
            frame::read(&mut open, limit, limit)
                .await
                .unwrap()
                .is_some()
        );
        // Even sealed.
        assert!(net.vault.seal(ROOT).await);
        assert!(net.vault.peer_revoke(ROOT, AGENT).await.unwrap());
        assert!(closed(&mut open).await < Duration::from_secs(2));
        link_refused(net.session(&agent).await, "VLT-E002");
        assert!(!net.vault.peer_revoke(ROOT, AGENT).await.unwrap());
        refused(net.vault.peer_revoke(ROOT, GROUP).await, "VLT-E031");
        unseal(&net.vault, &net.shares).await;
        assert_eq!(net.listed(AGENT).await.state, "revoked");
        assert_eq!(net.records("vault.peer_revoked").await.len(), 1);

        // Another process, same database: still refused. Erasing the date
        // by hand gives nothing back.
        net.task.abort();
        net.vault.stop().await;
        net.db
            .execute("UPDATE peer SET revoked_at = NULL, tag = '\\x00'")
            .await;
        let vault = Arc::new(common::vault(&net.db).await);
        unseal(&vault, &net.shares).await;
        let (endpoint, task) = listen(&vault, &net.dir, Limits::default()).await;
        let mut session = Session::open(&endpoint, &identity).await.unwrap();
        link_refused(session.status().await, "VLT-E009");
        task.abort();
        vault.stop().await;
        drop(vault);
        net.end().await;
    });
}

#[test]
fn a_core_passes_on_its_revocations_to_agents_only() {
    block_on(async {
        let Some(net) = Net::start("core_revokes", Limits::default()).await else {
            return;
        };
        let agent = net.agent().await;
        let (id, store, keys) = net.core().await;
        let (other, _) = net
            .paired(
                "other.pem",
                Invited::Core {},
                Claim::Core {
                    grant_keys: grant_keys(1, 1),
                },
            )
            .await;
        net.vault
            .peer_confirm(ROOT, id, keys.fingerprint())
            .await
            .unwrap();
        let duties = Duties {
            grant_keys: None,
            revoked_agents: vec![AGENT, GROUP, other],
            ended_sessions: vec![],
        };
        let report = pass(&net.endpoint, &store, now(), &duties).await.unwrap();
        assert!(report.revocations_sent);
        assert_eq!(net.listed(AGENT).await.state, "revoked");
        assert_eq!(net.listed(other).await.state, "unconfirmed");
        link_refused(net.session(&agent).await, "VLT-E002");
        net.end().await;
    });
}

#[test]
fn a_sealed_vault_says_so_and_voids_its_tokens() {
    block_on(async {
        let Some(net) = Net::start("sealed", Limits::default()).await else {
            return;
        };
        let store = net.agent().await;
        let mut session = net.session(&store).await.unwrap();
        let (_, token) = net.invite(INVITED_AGENT).await;
        net.vault.seal(ROOT).await;
        link_refused(session.status().await, "VLT-E001");
        link_refused(net.session(&store).await, "VLT-E001");
        link_refused(
            try_pair(&net.endpoint, &token, agent_claim()).await,
            "VLT-E001",
        );
        refused(
            net.vault
                .peer_invite(ROOT, INVITED_AGENT, String::new())
                .await,
            "VLT-E001",
        );
        assert_eq!(
            net.vault.peer_list(None).await.unwrap()[0].state,
            "unverified"
        );
        unseal(&net.vault, &net.shares).await;
        assert!(net.session(&store).await.unwrap().status().await.is_ok());
        let e = try_pair(&net.endpoint, &token, agent_claim()).await;
        link_refused(e, "VLT-E012");
        net.end().await;
    });
}

#[test]
fn slow_oversized_and_senseless_clients_are_dropped() {
    block_on(async {
        let short = Duration::from_millis(300);
        let limits = Limits {
            handshake: short,
            request: short,
            idle: Duration::from_millis(900),
            per_address: 4,
            ..Limits::default()
        };
        let Some(net) = Net::start("bad_clients", limits).await else {
            return;
        };
        let store = net.agent().await;
        let identity = store.load().unwrap().identity;
        let limit = Duration::from_secs(5);

        // Says nothing at all.
        let mut silent = TcpStream::connect(&net.endpoint.address).await.unwrap();
        assert!(closed(&mut silent).await < Duration::from_secs(3));
        // Begins a message and never ends it.
        let mut slow = net.raw(Some(&identity)).await.unwrap();
        frame::read(&mut slow, limit, limit).await.unwrap();
        slow.write_all(&[0, 0, 1, 0, b'{']).await.unwrap();
        slow.flush().await.unwrap();
        assert!(
            closed(&mut slow).await < Duration::from_millis(850),
            "before the idle time"
        );
        // Idle.
        let mut idle = net.raw(Some(&identity)).await.unwrap();
        frame::read(&mut idle, limit, limit).await.unwrap();
        assert!(closed(&mut idle).await < Duration::from_secs(4));

        // Too long, not JSON, not a message: told why, then closed.
        let release = br#"{"type":"release"}"#;
        let framed =
            |body: &[u8]| [&u32::try_from(body.len()).unwrap().to_be_bytes(), body].concat();
        for bytes in [
            [&(32 * 1024 + 1u32).to_be_bytes()[..], &[b' '; 4096]].concat(),
            u32::MAX.to_be_bytes().to_vec(),
            framed(b"\x00\xff"),
            framed(release),
        ] {
            let mut stream = net.raw(Some(&identity)).await.unwrap();
            frame::read(&mut stream, limit, limit).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
            let answer = frame::read(&mut stream, limit, limit).await.unwrap();
            let answer: Answer = decode(&answer.unwrap()).unwrap();
            assert!(
                matches!(&answer, Answer::Refused { code, .. } if code == "VLT-E021"),
                "{answer:?}"
            );
            closed(&mut stream).await;
        }

        // Too many from one address: the fifth is closed at once.
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(TcpStream::connect(&net.endpoint.address).await.unwrap());
        }
        let mut fifth = TcpStream::connect(&net.endpoint.address).await.unwrap();
        assert!(closed(&mut fifth).await < Duration::from_millis(200));
        drop(held);
        tokio::time::sleep(short).await;
        assert!(net.session(&store).await.unwrap().status().await.is_ok());
        net.end().await;
    });
}

#[test]
fn only_a_certificate_of_this_vault_is_accepted() {
    block_on(async {
        let Some(net) = Net::start("strange_certificate", Limits::default()).await else {
            return;
        };
        let store = net.agent().await;
        // Issued by another authority with the same names.
        let validity = ostena_crypto::pki::Validity {
            not_before: now() - 60,
            not_after: now() + 3600,
        };
        let (other, _) =
            ostena_crypto::pki::vault::VaultAuthority::generate("x", validity).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let der = other
            .issue_client(
                &key.verifying_key(),
                ostena_crypto::pki::vault::VaultClient::Agent,
                &AGENT.to_string(),
                validity,
            )
            .unwrap();
        let stranger = Identity::new(vec![der], pkcs8).unwrap();
        link_refused(Session::open(&net.endpoint, &stranger).await, "VLT-E002");
        // The paired client cannot use the pairing exchange to talk.
        let (_, _token) = net.invite(INVITED_AGENT).await;
        let mut stream = net.raw(None).await.unwrap();
        let limit = Duration::from_secs(5);
        frame::read(&mut stream, limit, limit).await.unwrap();
        let status = encode(&PeerRequest::Status {}).unwrap();
        frame::write(&mut stream, &status, limit).await.unwrap();
        let answer = frame::read(&mut stream, limit, limit).await.unwrap();
        let answer: Answer = decode(&answer.unwrap()).unwrap();
        assert!(matches!(answer, Answer::Refused { .. }));
        assert!(net.session(&store).await.unwrap().status().await.is_ok());
        net.end().await;
    });
}

#[test]
fn a_new_master_key_keeps_the_clients_and_an_altered_one_stays_out() {
    block_on(async {
        let Some(net) = Net::start("rotation", Limits::default()).await else {
            return;
        };
        let agent = net.agent().await;
        let (core, store, _) = net.core().await;
        // A database administrator moves the agent to another group.
        net.db
            .execute(&format!(
                "UPDATE peer SET body = convert_to(replace(convert_from(body, 'UTF8'), \
                 '{GROUP}', '{AGENT}'), 'UTF8') WHERE id = '{AGENT}'"
            ))
            .await;
        assert_eq!(net.listed(AGENT).await.state, "altered");
        let mut session = net.session(&agent).await.unwrap();
        link_refused(session.status().await, "VLT-E009");
        give(&net.vault, Purpose::RotateKey {}, &net.shares[..3])
            .await
            .unwrap();
        net.vault.rewrap_all().await.unwrap();
        assert_eq!(net.vault.status().await.unwrap().retiring_keys, 0);
        assert_eq!(net.listed(AGENT).await.state, "altered");
        assert_eq!(net.listed(core).await.state, "unconfirmed");
        // The authority still issues, after a restart too.
        net.vault.seal(ROOT).await;
        unseal(&net.vault, &net.shares).await;
        let report = pass(&net.endpoint, &store, now() + DAYS_70, &Duties::default())
            .await
            .unwrap();
        assert!(report.renewed.is_some());
        net.end().await;
    });
}

#[test]
fn nothing_is_issued_without_its_record() {
    block_on(async {
        let Some(net) = Net::start("no_record", Limits::default()).await else {
            return;
        };
        let (_, token) = net.invite(INVITED_AGENT).await;
        let core = net.core().await.0;
        net.db
            .execute(
                "CREATE FUNCTION no_record() RETURNS trigger LANGUAGE plpgsql AS
                   $$ BEGIN RAISE EXCEPTION 'disk full'; END; $$;
                 CREATE TRIGGER no_record BEFORE INSERT ON audit_record
                   FOR EACH ROW EXECUTE FUNCTION no_record()",
            )
            .await;
        let e = try_pair(&net.endpoint, &token, agent_claim())
            .await
            .unwrap_err();
        assert_eq!(e.code(), "VLT-E028");
        assert!(!e.to_string().contains("disk full"), "{e}");
        refused(
            net.vault
                .peer_invite(ROOT, INVITED_AGENT, String::new())
                .await,
            "VLT-E028",
        );
        // What protects is done anyway.
        assert!(net.vault.peer_revoke(ROOT, core).await.unwrap());
        net.db
            .execute("DROP TRIGGER no_record ON audit_record")
            .await;
        assert_eq!(net.listed(core).await.state, "revoked");
        assert_eq!(net.vault.peer_list(None).await.unwrap().len(), 1);
        // Spent before the failure: used once, whatever happened.
        link_refused(
            try_pair(&net.endpoint, &token, agent_claim()).await,
            "VLT-E011",
        );
        net.end().await;
    });
}

#[test]
fn no_token_reaches_the_journal() {
    block_on(async {
        let Some(net) = Net::start("token_not_recorded", Limits::default()).await else {
            return;
        };
        let (made, _) = net.invite(INVITED_AGENT).await;
        let text = typed(&[text(&made.token)]).remove(0);
        let secret = text.rsplit('.').next().unwrap().to_owned();
        let records = net.records("vault.peer_invited").await;
        assert_eq!(records.len(), 1);
        let body = records[0].encode().unwrap();
        assert!(!body.windows(secret.len()).any(|w| w == secret.as_bytes()));
        net.end().await;
    });
}

/// A token as a text, for [`typed`].
fn text(token: &SecretBytes) -> ostena_common::secret::SecretString {
    // SECRET-EXPOSURE: throwaway token of a test vault.
    #[expect(clippy::disallowed_methods)]
    let bytes = token.expose_secret().to_vec();
    String::from_utf8(bytes).unwrap().into()
}
