//! The release of secrets on real sockets (ADR-0038, sections 5, 6 and 16):
//! what leaves, to whom, and everything that is refused, by the direct path
//! and through a core.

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

use common::targets::{Fake, Fate, linux};
use common::{ROOT, TestDb, block_on, refused, scope, secret, ssh_scope, unseal, with_options};
use ostena_audit::{ActorKind, Outcome, Record, Value};
use ostena_common::config::VaultLimitsConfig;
use ostena_crypto::browser_envelope::testing::Page;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::tls::Identity;
use ostena_grant::{
    Binding, Checkout, Claims, GatewayGroupId, Issuer, Protocol, ResourceId, Rights, SubjectId,
};
use ostena_platform::private_file::Reader;
use ostena_ssh::keys;
use ostena_ssh::target_cert;
use ostena_vault::Id;
use ostena_vault::net::{Limits, Network};
use ostena_vault::peers::Invited;
use ostena_vault::rotation::Order;
use ostena_vault::sheet::Scope;
use ostena_vault::vault::{Options, RotationOptions, Vault};
use ostena_vault_proto::checkout::{AccountRef, CheckoutOrder};
use ostena_vault_proto::client::{Endpoint, Session, pair, paired, renewed};
use ostena_vault_proto::line::Line;
use ostena_vault_proto::message::{
    Answer, Blob, Bytes, Claim, EnvelopeKey, GrantKey, GrantKeys, HybridGrantKey, HybridPublicKey,
    PeerRequest, PublicKey, encode,
};
use ostena_vault_proto::release::{self, Carried, ReleaseRequest};
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use tokio::task::JoinHandle;

/// The group of [`scope`], so of the agent.
const GROUP: Id = Id::from_bytes([3; 16]);
/// A resource of [`scope`].
const RESOURCE: Id = Id::from_bytes([1; 16]);
const LOGIN: Id = Id::from_bytes([0x10; 16]);
const VALUE: &str = "canary-S3cret!";

fn now() -> u64 {
    ostena_grant::unix_now()
}

struct Agent {
    id: Id,
    identity: Identity,
    envelope: RecipientKey,
}

/// A vault that listens, with a confirmed core, an agent of [`GROUP`] and
/// the secret of `svc`.
struct Site {
    db: TestDb,
    vault: Arc<Vault>,
    shares: Vec<String>,
    endpoint: Endpoint,
    dir: PathBuf,
    task: JoinHandle<()>,
    issuer: Issuer,
    core_id: Id,
    core: Identity,
    agent: Agent,
}

/// Which way a request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Direct,
    Relayed,
}

const WAYS: [Way; 2] = [Way::Direct, Way::Relayed];

fn key_set(version: u64, issuer: &Issuer) -> GrantKeys {
    GrantKeys {
        version,
        keys: vec![GrantKey {
            public_key: PublicKey(issuer.verifying_key()),
            retire_at: None,
        }],
        hybrid_keys: issuer
            .hybrid_key()
            .map(|(_, key)| HybridGrantKey {
                public_key: HybridPublicKey(key.clone()),
                retire_at: None,
            })
            .into_iter()
            .collect(),
    }
}

impl Site {
    async fn start(test: &str) -> Option<Self> {
        Self::with(test, VaultLimitsConfig::default()).await
    }

    async fn with(test: &str, limits: VaultLimitsConfig) -> Option<Self> {
        let db = TestDb::create(test).await?;
        let options = Options {
            limits,
            rotation: Some(RotationOptions {
                keep: Duration::from_hours(24),
                retry: Duration::from_millis(30),
            }),
            ..Options::default()
        };
        let vault = with_options(&db, options).await;
        let shares = common::init(&vault).await;
        unseal(&vault, &shares).await;
        let vault = Arc::new(vault);
        let dir = std::env::temp_dir().join(format!("ostena-vr-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let address = "127.0.0.1:0".parse().unwrap();
        let network = Network::bind(address, &dir, Arc::clone(&vault), Limits::default())
            .await
            .unwrap();
        let authority = vault.status().await.unwrap().authority.unwrap();
        let endpoint = Endpoint {
            address: network.local_addr().unwrap().to_string(),
            authority: ostena_common::config::pair::parse_fingerprint(&authority).unwrap(),
            timeout: Duration::from_secs(5),
        };
        let task = tokio::spawn(network.run());
        for _ in 0..500 {
            if dir.join("server.pem").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let issuer = Issuer::new(SigningKey::generate().unwrap().0);
        let (core_id, core) = pair_core(&vault, &endpoint, &dir, &issuer).await;
        let fingerprint = key_set(1, &issuer).fingerprint();
        vault
            .peer_confirm(ROOT, core_id, fingerprint)
            .await
            .unwrap();
        let agent = pair_agent(&vault, &endpoint, &dir, 0xa1, GROUP).await;
        vault
            .create(ROOT, scope("svc"), &secret(VALUE))
            .await
            .unwrap();
        Some(Self {
            db,
            vault,
            shares,
            endpoint,
            dir,
            task,
            issuer,
            core_id,
            core,
            agent,
        })
    }

    async fn end(self) {
        self.task.abort();
        self.vault.stop().await;
        drop(self.vault);
        std::fs::remove_dir_all(&self.dir).unwrap();
        self.db.drop_database().await;
    }

    fn claims(account: &str) -> Claims {
        Claims {
            subject: SubjectId::from_bytes([7; 16]),
            resource: ResourceId::from_bytes(RESOURCE.to_bytes()),
            audience: GatewayGroupId::from_bytes(GROUP.to_bytes()),
            protocol: Protocol::Rdp,
            rights: Rights::NONE,
            max_session_secs: 3600,
            max_file_mib: None,
            binding: Binding::of(LOGIN.to_bytes(), account),
        }
    }

    /// A grant of the core, later than the unsealing for the vault: within
    /// the difference it admits between two clocks.
    fn grant(&self, claims: &Claims) -> Vec<u8> {
        let signed = self.issuer.issue(claims, now() + 5).unwrap();
        signed.as_bytes().to_vec()
    }

    fn request(&self, grant: &[u8]) -> ReleaseRequest {
        ReleaseRequest::new(&self.agent.identity, grant, LOGIN, "svc").unwrap()
    }

    async fn ask(&self, way: Way, request: &ReleaseRequest) -> Answer {
        self.ask_as(way, &self.agent.identity, request).await
    }

    /// Asks on the connection of `identity`, or of the core.
    async fn ask_as(&self, way: Way, identity: &Identity, request: &ReleaseRequest) -> Answer {
        let answer = match way {
            Way::Direct => {
                let mut session = Session::open(&self.endpoint, identity).await.unwrap();
                session
                    .ask(&PeerRequest::Release {
                        request: request.clone(),
                    })
                    .await
            }
            Way::Relayed => {
                self.carry(Carried::Release {
                    request: request.clone(),
                })
                .await
            }
        };
        answer.unwrap()
    }

    async fn carry(&self, carried: Carried) -> Result<Answer, ostena_vault_proto::LinkError> {
        let mut session = Session::open(&self.endpoint, &self.core).await.unwrap();
        let answer = session.ask(&PeerRequest::Relay { carried }).await?;
        // Whatever the answer to the agent, the connection of the core goes
        // on.
        session.status().await.unwrap();
        Ok(answer)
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

    /// Nothing left: no record, no grant spent.
    async fn nothing_released(&self) {
        assert_eq!(self.records("secret.released").await.len(), 0);
        let spent = self.db.number("SELECT count(*) FROM released_grant").await;
        assert_eq!(spent, 0);
    }
}

async fn invited(vault: &Vault, whom: Invited) -> PairingToken {
    let made = vault.peer_invite(ROOT, whom, "x".into()).await.unwrap();
    PairingToken::parse(&made.token).unwrap()
}

async fn pair_core(
    vault: &Vault,
    endpoint: &Endpoint,
    dir: &std::path::Path,
    issuer: &Issuer,
) -> (Id, Identity) {
    let token = invited(vault, Invited::Core {}).await;
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let claim = Claim::Core {
        grant_keys: key_set(1, issuer),
    };
    let (id, answer) = pair(endpoint, &token, claim, &key).await.unwrap();
    (id, stored(dir, &answer.certificate, &pkcs8))
}

fn stored(
    dir: &std::path::Path,
    certificate: &str,
    pkcs8: &ostena_common::secret::SecretBytes,
) -> Identity {
    let store = IdentityStore::new(dir.join("identity.pem"), Reader::CurrentProcess);
    store.save(certificate, pkcs8, None).unwrap();
    store.load().unwrap().identity
}

async fn pair_agent(
    vault: &Vault,
    endpoint: &Endpoint,
    dir: &std::path::Path,
    n: u8,
    group: Id,
) -> Agent {
    let id = Id::from_bytes([n; 16]);
    let token = invited(vault, Invited::Agent { agent: id, group }).await;
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let (envelope, _) = RecipientKey::generate().unwrap();
    let claim = Claim::Agent {
        agent: id,
        group,
        envelope_key: EnvelopeKey(envelope.public_key().clone()),
    };
    let (_, issued) = pair(endpoint, &token, claim, &key).await.unwrap();
    Agent {
        id,
        identity: stored(dir, &issued.certificate, &pkcs8),
        envelope,
    }
}

/// The jti of an encoded grant (ADR-0004), as an agent has it once verified.
fn jti(grant: &[u8]) -> [u8; 16] {
    grant[16..32].try_into().unwrap()
}

/// The value of an answer, opened by `agent`.
fn value_of(agent: &Agent, request: &ReleaseRequest, answer: Answer) -> Result<String, String> {
    release::open(
        answer,
        &agent.envelope,
        agent.id,
        jti(&request.grant.0),
        request,
    )
    .map(|r| {
        // SECRET-EXPOSURE: throwaway test value.
        #[expect(clippy::disallowed_methods)]
        let text = String::from_utf8(r.value.expose_secret().to_vec()).unwrap();
        text
    })
    .map_err(|e| e.code().to_owned())
}

/// Refused with `code`, and nothing else in the answer.
#[track_caller]
fn refusal(answer: Answer, code: &str) {
    match answer {
        Answer::Refused { code: got, .. } => assert_eq!(got, code),
        other => panic!("{other:?} instead of {code}"),
    }
}

fn text<'a>(record: &'a Record, name: &str) -> &'a str {
    match record.field(name) {
        Some(Value::Text(t)) => t,
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn a_secret_leaves_for_one_agent_by_either_path() {
    block_on(async {
        let Some(site) = Site::start("release_ok").await else {
            return;
        };
        for way in WAYS {
            let grant = site.grant(&Site::claims("svc"));
            let request = site.request(&grant);
            let answer = site.ask(way, &request).await;
            // What a relay sees: not the secret, and no key of its own
            // opens it.
            let wire = String::from_utf8(encode(&answer).unwrap()).unwrap();
            assert!(!wire.contains(VALUE), "{wire}");
            let spy = Agent {
                id: site.agent.id,
                identity: stranger_identity(),
                envelope: RecipientKey::generate().unwrap().0,
            };
            assert_eq!(
                value_of(&spy, &request, answer.clone()),
                Err("VLT-E012".into())
            );
            let Answer::Released { destinations, .. } = &answer else {
                panic!("{answer:?}");
            };
            assert_eq!(*destinations, scope("svc").destinations);
            assert_eq!(value_of(&site.agent, &request, answer), Ok(VALUE.into()));
        }
        let records = site.records("secret.released").await;
        assert_eq!(records.len(), 2);
        for (record, path) in records.iter().zip(["direct", "relayed"]) {
            assert_eq!(text(record, "path"), path);
            assert_eq!(text(&site.db.named(record).await, "account"), "svc");
            assert_eq!(text(record, "protocol"), "rdp");
            assert_eq!(text(record, "destinations"), "srv1.corp.example:3389");
            assert_eq!(record.actor, site.agent.id.to_string());
            assert_eq!(
                record.field("login_session"),
                Some(&Value::Uuid(LOGIN.to_bytes()))
            );
            let core = Value::Uuid(site.core_id.to_bytes());
            assert_eq!(
                record.field("peer_id"),
                (path == "relayed").then_some(&core)
            );
            assert!(!format!("{record:?}").contains(VALUE));
        }
        site.end().await;
    });
}

/// An identity of no vault.
fn stranger_identity() -> Identity {
    use ostena_crypto::pki::Validity;
    use ostena_crypto::pki::vault::{VaultAuthority, VaultClient};
    let validity = Validity {
        not_before: now() - 10,
        not_after: now() + 1000,
    };
    let (authority, _) = VaultAuthority::generate("v", validity).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let certificate = authority
        .issue_client(&key.verifying_key(), VaultClient::Agent, "a", validity)
        .unwrap();
    Identity::new(vec![certificate], pkcs8).unwrap()
}

/// Refusal 1 of the exit criterion: an agent that the vault does not know,
/// or that is not the one it says.
#[test]
fn an_unknown_agent_gets_nothing() {
    block_on(async {
        let Some(site) = Site::start("release_e002").await else {
            return;
        };
        let grant = site.grant(&Site::claims("svc"));
        let good = site.request(&grant);

        // A certificate of another authority: no connection at all.
        let stranger = stranger_identity();
        let mut session = Session::open(&site.endpoint, &stranger).await;
        if let Ok(session) = &mut session {
            let e = session
                .ask(&PeerRequest::Release {
                    request: good.clone(),
                })
                .await
                .unwrap_err();
            assert_eq!(e.code(), "VLT-E002");
        }
        let request = ReleaseRequest::new(&stranger, &grant, LOGIN, "svc").unwrap();
        refusal(site.ask(Way::Relayed, &request).await, "VLT-E002");

        // Another agent of the vault carries the request of this one.
        let other = pair_agent(&site.vault, &site.endpoint, &site.dir, 0xa2, GROUP).await;
        let answer = site.ask_as(Way::Direct, &other.identity, &good).await;
        refusal(answer, "VLT-E002");
        // It signs under the certificate of this one: a core that lies.
        let mut forged = ReleaseRequest::new(&other.identity, &grant, LOGIN, "svc").unwrap();
        forged.certificate = good.certificate.clone();
        for way in WAYS {
            refusal(site.ask(way, &forged).await, "VLT-E002");
        }
        // A core asks for itself.
        let own = ReleaseRequest::new(&site.core, &grant, LOGIN, "svc").unwrap();
        refusal(site.ask(Way::Relayed, &own).await, "VLT-E002");
        let mut session = Session::open(&site.endpoint, &site.core).await.unwrap();
        refusal(
            session
                .ask(&PeerRequest::Release { request: own })
                .await
                .unwrap(),
            "VLT-E002",
        );

        // Revoked.
        site.vault.peer_revoke(ROOT, site.agent.id).await.unwrap();
        refusal(site.ask(Way::Relayed, &good).await, "VLT-E002");
        assert!(
            Session::open(&site.endpoint, &site.agent.identity)
                .await
                .is_err()
        );
        site.nothing_released().await;

        // What the agent did not say is not laid at its door.
        let refused = site.records("secret.release_refused").await;
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused.iter().all(|r| r.outcome == Outcome::Refused));
        let relayed = refused
            .iter()
            .find(|r| text(r, "path") == "relayed")
            .unwrap();
        assert_eq!(relayed.actor_kind, ActorKind::Core);
        site.end().await;
    });
}

/// Refusals 2 and 3 of the exit criterion: the grant is for another group,
/// another account or another session.
#[test]
fn a_grant_for_something_else_releases_nothing() {
    block_on(async {
        let Some(site) = Site::start("release_e003_e004").await else {
            return;
        };
        let mut elsewhere = Site::claims("svc");
        elsewhere.audience = GatewayGroupId::from_bytes([9; 16]);
        let good = site.grant(&Site::claims("svc"));
        let identity = &site.agent.identity;
        for way in WAYS {
            let request = site.request(&site.grant(&elsewhere));
            refusal(site.ask(way, &request).await, "VLT-E003");
            let account = ReleaseRequest::new(identity, &good, LOGIN, "root").unwrap();
            refusal(site.ask(way, &account).await, "VLT-E004");
            let session = Id::from_bytes([0x11; 16]);
            let session = ReleaseRequest::new(identity, &good, session, "svc").unwrap();
            refusal(site.ask(way, &session).await, "VLT-E004");
        }
        site.nothing_released().await;
        let refused = site.records("secret.release_refused").await;
        let codes: Vec<_> = refused.iter().map(|r| text(r, "code")).collect();
        assert_eq!(codes, ["VLT-E003", "VLT-E004", "VLT-E004"].repeat(2));
        // Refused, not spent: the right request still gets its secret.
        let request = site.request(&good);
        let answer = site.ask(Way::Direct, &request).await;
        assert_eq!(value_of(&site.agent, &request, answer), Ok(VALUE.into()));
        site.end().await;
    });
}

/// Refusal 4 of the exit criterion: one grant, one secret, whatever the
/// path and the nonce.
#[test]
fn a_grant_serves_once() {
    block_on(async {
        let Some(site) = Site::start("release_e007").await else {
            return;
        };
        for (first, second) in [(Way::Direct, Way::Relayed), (Way::Relayed, Way::Direct)] {
            let grant = site.grant(&Site::claims("svc"));
            let request = site.request(&grant);
            assert!(matches!(
                site.ask(first, &request).await,
                Answer::Released { .. }
            ));
            for way in [first, second] {
                // The same request, then a new one.
                refusal(site.ask(way, &request).await, "VLT-E007");
                refusal(site.ask(way, &site.request(&grant)).await, "VLT-E007");
            }
        }
        // At once, on both paths: one secret.
        let grant = site.grant(&Site::claims("svc"));
        let (a, b) = (site.request(&grant), site.request(&grant));
        let (a, b) = tokio::join!(site.ask(Way::Direct, &a), site.ask(Way::Relayed, &b));
        let released = [a, b]
            .iter()
            .filter(|a| matches!(a, Answer::Released { .. }))
            .count();
        assert_eq!(released, 1);
        assert_eq!(site.records("secret.released").await.len(), 3);
        site.end().await;
    });
}

#[test]
fn a_grant_that_no_confirmed_core_signed_releases_nothing() {
    block_on(async {
        let Some(site) = Site::start("release_grants").await else {
            return;
        };
        let claims = Site::claims("svc");
        let attacker = Issuer::new(SigningKey::generate().unwrap().0);
        let forged = attacker
            .issue(&claims, now() + 5)
            .unwrap()
            .as_bytes()
            .to_vec();
        let old = site
            .issuer
            .issue(&claims, now() - 61)
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut altered = site.grant(&claims);
        altered[100] ^= 1;
        for way in WAYS {
            for (grant, code) in [
                (&forged, "GRT-E005"),
                (&old, "GRT-E008"),
                (&altered, "GRT-E006"),
            ] {
                refusal(site.ask(way, &site.request(grant)).await, code);
            }
        }
        // A second core, paired by who stole a token and not confirmed: its
        // grants open nothing, and it carries nothing.
        let (id, core) = pair_core(&site.vault, &site.endpoint, &site.dir, &attacker).await;
        let request = site.request(&forged);
        refusal(site.ask(Way::Direct, &request).await, "GRT-E005");
        let mut session = Session::open(&site.endpoint, &core).await.unwrap();
        let carried = Carried::Release {
            request: site.request(&site.grant(&claims)),
        };
        refusal(
            session
                .ask(&PeerRequest::Relay {
                    carried: carried.clone(),
                })
                .await
                .unwrap(),
            "VLT-E021",
        );
        site.nothing_released().await;

        // An agent carries nothing for another.
        let mut session = Session::open(&site.endpoint, &site.agent.identity)
            .await
            .unwrap();
        refusal(
            session.ask(&PeerRequest::Relay { carried }).await.unwrap(),
            "VLT-E021",
        );

        // The only confirmed core is revoked: no grant is worth anything.
        site.vault.peer_revoke(ROOT, id).await.unwrap();
        site.vault.peer_revoke(ROOT, site.core_id).await.unwrap();
        let request = site.request(&site.grant(&claims));
        refusal(site.ask(Way::Direct, &request).await, "GRT-E005");
        site.nothing_released().await;
        site.end().await;
    });
}

/// Once the core announced a hybrid key, a grant signed by P-256 alone,
/// which a quantum computer could forge, opens nothing.
#[test]
fn a_hybrid_key_of_the_core_ends_the_classical_grants() {
    block_on(async {
        let Some(mut site) = Site::start("release_hybrid").await else {
            return;
        };
        let claims = Site::claims("svc");
        let classical = site.grant(&claims);
        let issuer = Issuer::new(SigningKey::generate().unwrap().0)
            .with_hybrid(hybrid::SigningKey::generate().unwrap().0);
        let mut core = Session::open(&site.endpoint, &site.core).await.unwrap();
        core.announce(key_set(2, &issuer)).await.unwrap();
        site.vault
            .peer_confirm(ROOT, site.core_id, key_set(2, &issuer).fingerprint())
            .await
            .unwrap();
        site.issuer = issuer;
        for way in WAYS {
            let known = site
                .issuer
                .issue_compact_grant(&claims, now() + 5, None)
                .unwrap()
                .1
                .as_bytes()
                .to_vec();
            refusal(site.ask(way, &site.request(&known)).await, "GRT-E015");
            assert!(matches!(
                site.ask(way, &site.request(&classical)).await,
                Answer::Refused { .. }
            ));
            let request = site.request(&site.grant(&claims));
            assert_eq!(request.grant.0.len(), release::GRANT_LENS[1]);
            let answer = site.ask(way, &request).await;
            assert_eq!(value_of(&site.agent, &request, answer).unwrap(), VALUE);
        }
        site.end().await;
    });
}

#[test]
fn only_a_sheet_in_use_for_this_group_and_this_resource_serves() {
    block_on(async {
        let Some(site) = Site::start("release_e005").await else {
            return;
        };
        let other_group = Scope {
            groups: vec![Id::from_bytes([8; 16])],
            ..scope("other")
        };
        site.vault
            .create(ROOT, other_group, &secret("x"))
            .await
            .unwrap();
        let ended = site
            .vault
            .create(ROOT, scope("ended"), &secret("x"))
            .await
            .unwrap();
        site.vault.disable(ROOT, ended).await.unwrap();
        let identity = &site.agent.identity;
        for account in ["other", "ended", "unknown"] {
            let grant = site.grant(&Site::claims(account));
            let request = ReleaseRequest::new(identity, &grant, LOGIN, account).unwrap();
            for way in WAYS {
                refusal(site.ask(way, &request).await, "VLT-E005");
            }
        }
        let mut elsewhere = Site::claims("svc");
        elsewhere.resource = ResourceId::from_bytes([0x77; 16]);
        let mut ssh = Site::claims("svc");
        ssh.protocol = Protocol::Ssh;
        for claims in [elsewhere, ssh] {
            let request = site.request(&site.grant(&claims));
            refusal(site.ask(Way::Direct, &request).await, "VLT-E005");
        }
        // The index of the database sends another account to this sheet.
        site.db
            .execute(
                "UPDATE secret_account SET account = 'root'
                  WHERE account = 'svc'",
            )
            .await;
        let grant = site.grant(&Site::claims("root"));
        let request = ReleaseRequest::new(identity, &grant, LOGIN, "root").unwrap();
        refusal(site.ask(Way::Direct, &request).await, "VLT-E009");
        site.nothing_released().await;
        site.end().await;
    });
}

#[test]
fn the_limits_hold_across_both_paths() {
    block_on(async {
        let limits = VaultLimitsConfig {
            agent_per_minute: 2,
            total_per_minute: 3,
            ..VaultLimitsConfig::default()
        };
        let Some(site) = Site::with("release_e006", limits).await else {
            return;
        };
        for way in WAYS {
            let request = site.request(&site.grant(&Site::claims("svc")));
            assert!(matches!(
                site.ask(way, &request).await,
                Answer::Released { .. }
            ));
        }
        let grant = site.grant(&Site::claims("svc"));
        for way in WAYS {
            refusal(site.ask(way, &site.request(&grant)).await, "VLT-E006");
        }
        // Another agent: the third, and last, of all.
        let other = pair_agent(&site.vault, &site.endpoint, &site.dir, 0xa2, GROUP).await;
        let ask = async |grant: Vec<u8>| {
            let request = ReleaseRequest::new(&other.identity, &grant, LOGIN, "svc").unwrap();
            site.ask_as(Way::Direct, &other.identity, &request).await
        };
        let third = ask(site.grant(&Site::claims("svc"))).await;
        assert!(matches!(third, Answer::Released { .. }));
        refusal(ask(site.grant(&Site::claims("svc"))).await, "VLT-E006");
        // A minute later, the refused grant was not spent.
        site.db
            .execute("UPDATE released_grant SET released_at = released_at - interval '61 seconds'")
            .await;
        let answer = site.ask(Way::Direct, &site.request(&grant)).await;
        assert!(matches!(answer, Answer::Released { .. }));
        site.end().await;
    });
}

/// Section 14: a restored database has forgotten the grants served.
#[test]
fn a_grant_older_than_the_unsealing_is_refused() {
    block_on(async {
        let Some(site) = Site::start("release_restored").await else {
            return;
        };
        let served = site.grant(&Site::claims("svc"));
        let waiting = site.grant(&Site::claims("svc"));
        assert!(matches!(
            site.ask(Way::Direct, &site.request(&served)).await,
            Answer::Released { .. }
        ));
        site.vault.seal(ROOT).await;
        site.db.execute("DELETE FROM released_grant").await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        unseal(&site.vault, &site.shares).await;
        for grant in [served, waiting] {
            for way in WAYS {
                refusal(site.ask(way, &site.request(&grant)).await, "VLT-E007");
            }
        }
        let request = site.request(&site.grant(&Site::claims("svc")));
        assert!(matches!(
            site.ask(Way::Direct, &request).await,
            Answer::Released { .. }
        ));
        site.end().await;
    });
}

#[test]
fn without_its_record_no_secret_leaves_and_no_grant_is_spent() {
    block_on(async {
        let Some(site) = Site::start("release_no_record").await else {
            return;
        };
        site.db
            .execute(
                "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'full'; END $$",
            )
            .await;
        site.db
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON audit_record
                 FOR EACH ROW EXECUTE FUNCTION refuse()",
            )
            .await;
        let grant = site.grant(&Site::claims("svc"));
        for way in WAYS {
            refusal(site.ask(way, &site.request(&grant)).await, "VLT-E028");
        }
        site.nothing_released().await;
        site.db.execute("DROP TRIGGER refuse ON audit_record").await;
        let request = site.request(&grant);
        let answer = site.ask(Way::Direct, &request).await;
        assert_eq!(value_of(&site.agent, &request, answer), Ok(VALUE.into()));
        site.end().await;
    });
}

/// A sealed vault says so, on both paths, and releases nothing.
#[test]
fn a_sealed_vault_releases_nothing() {
    block_on(async {
        let Some(site) = Site::start("release_sealed").await else {
            return;
        };
        let mut agent = Session::open(&site.endpoint, &site.agent.identity)
            .await
            .unwrap();
        let mut core = Session::open(&site.endpoint, &site.core).await.unwrap();
        site.vault.seal(ROOT).await;
        let request = site.request(&site.grant(&Site::claims("svc")));
        refusal(
            agent
                .ask(&PeerRequest::Release {
                    request: request.clone(),
                })
                .await
                .unwrap(),
            "VLT-E001",
        );
        let carried = Carried::Release { request };
        refusal(
            core.ask(&PeerRequest::Relay { carried }).await.unwrap(),
            "VLT-E001",
        );
        site.nothing_released().await;
        site.end().await;
    });
}

/// An agent that never connects to the vault: enrolled, served, then
/// renewed through the core, which can do none of it in its place.
/// The three protocols that play a password are served from one sheet.
#[test]
fn a_password_serves_rdp_vnc_and_web() {
    block_on(async {
        let Some(site) = Site::start("release_protocols").await else {
            return;
        };
        let protocols = [Protocol::Rdp, Protocol::Vnc, Protocol::Web];
        for protocol in protocols {
            for way in WAYS {
                let mut claims = Site::claims("svc");
                claims.protocol = protocol;
                let request = site.request(&site.grant(&claims));
                let answer = site.ask(way, &request).await;
                assert_eq!(value_of(&site.agent, &request, answer), Ok(VALUE.into()));
                refusal(site.ask(way, &request).await, "VLT-E007");
            }
        }
        let records = site.records("secret.released").await;
        let names: Vec<_> = records.iter().map(|r| text(r, "protocol")).collect();
        assert_eq!(names, ["rdp", "rdp", "vnc", "vnc", "web", "web"]);
        site.end().await;
    });
}

#[test]
fn an_isolated_agent_lives_through_the_core() {
    block_on(async {
        let Some(site) = Site::start("release_isolated").await else {
            return;
        };
        let id = Id::from_bytes([0xa7; 16]);
        let whom = Invited::Agent {
            agent: id,
            group: GROUP,
        };
        let token = invited(&site.vault, whom).await;
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let (envelope, _) = RecipientKey::generate().unwrap();
        let claim = |key: &RecipientKey| Claim::Agent {
            agent: id,
            group: GROUP,
            envelope_key: EnvelopeKey(key.public_key().clone()),
        };
        let authority = site.endpoint.authority;
        let carried = Carried::pair(&authority, &token, claim(&envelope), &key).unwrap();
        // The core puts an envelope key of its own: the token does not
        // prove it.
        let (own, _) = RecipientKey::generate().unwrap();
        let mut stolen = carried.clone();
        if let Carried::Pair { request } = &mut stolen {
            let ostena_vault_proto::message::PairRequest::Pair { claim: c, .. } = &mut **request;
            *c = claim(&own);
        }
        refusal(site.carry(stolen).await.unwrap(), "VLT-E011");
        let answer = site.carry(carried.clone()).await.unwrap();
        let (_, issued) = paired(answer, Some(id), &key).unwrap();
        // Used once.
        refusal(site.carry(carried).await.unwrap(), "VLT-E011");
        let mut agent = Agent {
            id,
            identity: stored(&site.dir, &issued.certificate, &pkcs8),
            envelope,
        };

        let serve = async |agent: &Agent| {
            let grant = site.grant(&Site::claims("svc"));
            let request = ReleaseRequest::new(&agent.identity, &grant, LOGIN, "svc").unwrap();
            let answer = site.ask(Way::Relayed, &request).await;
            value_of(agent, &request, answer)
        };
        assert_eq!(serve(&agent).await, Ok(VALUE.into()));

        // Renewed: the former certificate serves until the new one is used.
        let (next, next_pkcs8) = SigningKey::generate().unwrap();
        let carried = Carried::renew(&authority, &agent.identity, &next).unwrap();
        // The core cannot ask for a key of its own.
        let (thief, _) = SigningKey::generate().unwrap();
        let mut forged = Carried::renew(&authority, &stranger_identity(), &thief).unwrap();
        if let (Carried::Renew { certificate, .. }, Carried::Renew { certificate: c, .. }) =
            (&mut forged, &carried)
        {
            *certificate = c.clone();
        }
        refusal(site.carry(forged).await.unwrap(), "VLT-E002");
        let issued = renewed(site.carry(carried).await.unwrap(), &next).unwrap();
        assert_eq!(serve(&agent).await, Ok(VALUE.into()));
        let former = std::mem::replace(
            &mut agent.identity,
            stored(&site.dir, &issued.certificate, &next_pkcs8),
        );
        assert_eq!(serve(&agent).await, Ok(VALUE.into()));
        agent.identity = former;
        assert_eq!(serve(&agent).await, Err("VLT-E002".into()));
        let enrolled = site.records("vault.peer_enrolled").await;
        assert_eq!(enrolled.last().unwrap().actor_kind, ActorKind::Core);
        site.end().await;
    });
}

/// One connection serves the sessions of an agent. Once its certificate is
/// replaced, that connection is dead: the agent opens another by itself.
#[test]
fn the_kept_connection_is_replaced_when_it_no_longer_serves() {
    block_on(async {
        let Some(mut site) = Site::start("release_line").await else {
            return;
        };
        let store = || IdentityStore::new(site.dir.join("identity.pem"), Reader::CurrentProcess);
        let line = Line::new(site.endpoint.clone(), store());
        let serve = async |site: &Site| {
            let grant = site.grant(&Site::claims("svc"));
            let (answer, request, stored) = line
                .ask(|stored| {
                    let request = ReleaseRequest::new(&stored.identity, &grant, LOGIN, "svc")?;
                    let sent = PeerRequest::Release {
                        request: request.clone(),
                    };
                    Ok((sent, request))
                })
                .await
                .unwrap();
            let value = value_of(&site.agent, &request, answer);
            assert_eq!(value, Ok(VALUE.into()));
            stored
        };
        let first = serve(&site).await;
        // The same connection: its identity is not read again.
        assert!(Arc::ptr_eq(&first, &serve(&site).await));

        let (next, pkcs8) = SigningKey::generate().unwrap();
        let carried =
            Carried::renew(&site.endpoint.authority, &site.agent.identity, &next).unwrap();
        let issued = renewed(site.carry(carried).await.unwrap(), &next).unwrap();
        site.agent.identity = stored(&site.dir, &issued.certificate, &pkcs8);
        // Used once elsewhere: the former certificate is retired.
        let mut session = Session::open(&site.endpoint, &site.agent.identity)
            .await
            .unwrap();
        session.status().await.unwrap();

        let last = serve(&site).await;
        assert!(!Arc::ptr_eq(&first, &last));
        assert_eq!(
            last.identity.certificate(),
            site.agent.identity.certificate()
        );
        site.end().await;
    });
}

/// Not a bound: the numbers are in ADR-0038, section 14.
#[test]
fn the_time_of_a_release_is_measured() {
    block_on(async {
        let limits = VaultLimitsConfig {
            agent_per_minute: 1000,
            agent_per_hour: 1000,
            total_per_minute: 1000,
            total_per_hour: 1000,
            ..VaultLimitsConfig::default()
        };
        let Some(site) = Site::with("release_time", limits).await else {
            return;
        };
        let mut agent = Session::open(&site.endpoint, &site.agent.identity)
            .await
            .unwrap();
        let mut core = Session::open(&site.endpoint, &site.core).await.unwrap();
        for way in WAYS {
            let mut times = Vec::new();
            for _ in 0..300 {
                let grant = site.grant(&Site::claims("svc"));
                let start = Instant::now();
                let request = site.request(&grant);
                let answer = match way {
                    Way::Direct => {
                        agent
                            .ask(&PeerRequest::Release {
                                request: request.clone(),
                            })
                            .await
                    }
                    Way::Relayed => {
                        let carried = Carried::Release {
                            request: request.clone(),
                        };
                        core.ask(&PeerRequest::Relay { carried }).await
                    }
                };
                assert!(value_of(&site.agent, &request, answer.unwrap()).is_ok());
                times.push(start.elapsed());
            }
            times.sort_unstable();
            println!(
                "{way:?}: p50 {:?}, p99 {:?}, max {:?}",
                times[150], times[296], times[299]
            );
            assert!(times[150] < Duration::from_secs(1));
        }
        site.end().await;
    });
}

// ------------------------------------------------------ SSH certificates

/// Where the agent of the tests connects from.
const FROM: [&str; 2] = ["10.0.0.7", "2001:db8::/64"];

impl Site {
    /// With a sheet for SSH, and the addresses of the agent.
    async fn ssh(test: &str) -> Option<Self> {
        let site = Self::start(test).await?;
        let scope = ssh_scope("svc");
        site.vault.create(ROOT, scope, &secret("")).await.unwrap();
        let from = FROM.map(String::from);
        let agent = site.agent.id;
        site.vault.peer_addresses(ROOT, agent, &from).await.unwrap();
        Some(site)
    }

    fn ssh_claims(account: &str) -> Claims {
        Claims {
            protocol: Protocol::Ssh,
            ..Self::claims(account)
        }
    }

    fn ssh_request(&self, grant: &[u8], key: &SigningKey) -> ReleaseRequest {
        ReleaseRequest::for_ssh(&self.agent.identity, grant, LOGIN, "svc", key).unwrap()
    }
}

/// The certificate of an answer, as the agent checks it.
fn certificate_of(site: &Site, request: &ReleaseRequest, answer: Answer) -> Vec<u8> {
    let released = release::open(
        answer,
        &site.agent.envelope,
        site.agent.id,
        jti(&request.grant.0),
        request,
    )
    .unwrap();
    assert_eq!(released.version, 0);
    assert_eq!(released.destinations, ssh_scope("svc").destinations);
    // SECRET-EXPOSURE: a certificate is public.
    #[expect(clippy::disallowed_methods)]
    let blob = released.value.expose_secret().to_vec();
    blob
}

#[test]
fn an_ssh_session_gets_a_certificate_for_its_own_key() {
    block_on(async {
        let Some(site) = Site::ssh("release_ssh").await else {
            return;
        };
        let line = site.vault.ssh_authority().await.unwrap();
        let authority = keys::parse_public_line(&line).unwrap();
        let mut serials = Vec::new();
        for (way, rights) in WAYS
            .into_iter()
            .zip([Rights::NONE, Rights::SSH_PORT_FORWARDING])
        {
            let grant = site.grant(&Claims {
                rights,
                ..Site::ssh_claims("svc")
            });
            let (key, _) = SigningKey::generate().unwrap();
            let request = site.ssh_request(&grant, &key);
            let answer = site.ask(way, &request).await;
            let blob = certificate_of(&site, &request, answer);
            let public = key.verifying_key();
            let session = target_cert::Session {
                key: &public,
                account: "svc",
                jti: jti(&grant),
                rights,
                now: now(),
            };
            let read = target_cert::check(&blob, &session).unwrap();
            assert_eq!(read.authority, authority);
            assert!((299..=360).contains(&(read.valid_before - read.valid_after)));
            assert!(
                read.critical_options[0]
                    .1
                    .ends_with(FROM.join(",").as_bytes())
            );
            let forwards = read
                .extensions
                .iter()
                .any(|(name, _)| *name == "permit-port-forwarding");
            assert_eq!(forwards, rights != Rights::NONE);
            serials.push((read.serial, read.valid_before, public));
        }
        assert_ne!(serials[0].0, serials[1].0);
        let records = site.records("secret.released").await;
        assert_eq!(records.len(), 2);
        for (record, (serial, end, key)) in records.iter().zip(serials) {
            assert_eq!(text(record, "protocol"), "ssh");
            assert_eq!(text(record, "destinations"), "srv1.corp.example:22");
            assert_eq!(record.field("serial"), Some(&Value::U64(serial)));
            assert_eq!(record.field("valid_until"), Some(&Value::U64(end)));
            let fingerprint = Value::Bytes(keys::fingerprint_sha256(&key).to_vec());
            assert_eq!(record.field("fingerprint"), Some(&fingerprint));
        }
        site.end().await;
    });
}

/// The four refusals of the exit criterion, for a certificate.
#[test]
fn a_certificate_is_refused_as_a_password_is() {
    block_on(async {
        let Some(site) = Site::ssh("release_ssh_refused").await else {
            return;
        };
        let (key, _) = SigningKey::generate().unwrap();
        let (thief, _) = SigningKey::generate().unwrap();
        let good = site.grant(&Site::ssh_claims("svc"));
        let request = site.ssh_request(&good, &key);
        let other = pair_agent(&site.vault, &site.endpoint, &site.dir, 0xa2, GROUP).await;
        let mut elsewhere = Site::ssh_claims("svc");
        elsewhere.audience = GatewayGroupId::from_bytes([9; 16]);
        let elsewhere = site.ssh_request(&site.grant(&elsewhere), &key);
        for way in WAYS {
            // 1. Signed by another agent; the key of another; a key put, or
            //    removed, by who carries it.
            let mut forged =
                ReleaseRequest::for_ssh(&other.identity, &good, LOGIN, "svc", &key).unwrap();
            forged.certificate = request.certificate.clone();
            refusal(site.ask(way, &forged).await, "VLT-E002");
            let mut stolen = request.clone();
            stolen.session_key = site.ssh_request(&good, &thief).session_key;
            refusal(site.ask(way, &stolen).await, "VLT-E002");
            stolen.session_key = None;
            refusal(site.ask(way, &stolen).await, "VLT-E002");
            // 2. Another group.
            refusal(site.ask(way, &elsewhere).await, "VLT-E003");
            // 3. Another account, another login session.
            let identity = &site.agent.identity;
            let account = ReleaseRequest::for_ssh(identity, &good, LOGIN, "root", &key).unwrap();
            refusal(site.ask(way, &account).await, "VLT-E004");
            let session = Id::from_bytes([0x11; 16]);
            let session = ReleaseRequest::for_ssh(identity, &good, session, "svc", &key).unwrap();
            refusal(site.ask(way, &session).await, "VLT-E004");
            // A password for SSH, a certificate for RDP: neither.
            refusal(site.ask(way, &site.request(&good)).await, "VLT-E005");
            let rdp = site.grant(&Site::claims("svc"));
            refusal(
                site.ask(way, &site.ssh_request(&rdp, &key)).await,
                "VLT-E005",
            );
        }
        site.nothing_released().await;
        // 4. Once, whatever the path and the key.
        let answer = site.ask(Way::Direct, &request).await;
        certificate_of(&site, &request, answer);
        for way in WAYS {
            refusal(site.ask(way, &request).await, "VLT-E007");
            refusal(
                site.ask(way, &site.ssh_request(&good, &thief)).await,
                "VLT-E007",
            );
        }
        assert_eq!(site.records("secret.released").await.len(), 1);
        site.end().await;
    });
}

/// A certificate of use from anywhere is never issued.
#[test]
fn an_agent_whose_addresses_are_unknown_gets_no_certificate() {
    block_on(async {
        let Some(site) = Site::ssh("release_ssh_e033").await else {
            return;
        };
        let id = site.agent.id;
        let set = async |list: &[&str]| {
            let list: Vec<String> = list.iter().map(ToString::to_string).collect();
            site.vault.peer_addresses(ROOT, id, &list).await
        };
        let listed = async || {
            let all = site.vault.peer_list(None).await.unwrap();
            all.into_iter().find(|p| p.id == id).unwrap().addresses
        };
        for bad in ["0.0.0.0/0", "10.0.0.7/24", "gw1", ""] {
            refused(set(&[bad]).await, "VLT-E021");
        }
        refused(set(&["10.0.0.7"; 9]).await, "VLT-E021");
        let core = site.vault.peer_addresses(ROOT, site.core_id, &[]).await;
        refused(core, "VLT-E021");
        let nobody = Id::from_bytes([0x55; 16]);
        refused(
            site.vault.peer_addresses(ROOT, nobody, &[]).await,
            "VLT-E031",
        );
        assert_eq!(listed().await, FROM);

        set(&[]).await.unwrap();
        let grant = site.grant(&Site::ssh_claims("svc"));
        let (key, _) = SigningKey::generate().unwrap();
        for way in WAYS {
            let request = site.ssh_request(&grant, &key);
            refusal(site.ask(way, &request).await, "VLT-E033");
        }
        // Its passwords do not depend on it.
        let request = site.request(&site.grant(&Site::claims("svc")));
        let answer = site.ask(Way::Direct, &request).await;
        assert_eq!(value_of(&site.agent, &request, answer), Ok(VALUE.into()));
        // Not spent.
        set(&["10.0.0.8", "10.0.0.7", "10.0.0.8"]).await.unwrap();
        let request = site.ssh_request(&grant, &key);
        let answer = site.ask(Way::Direct, &request).await;
        certificate_of(&site, &request, answer);

        // Paired again, it is where it was; revoked, it is told again.
        pair_agent(&site.vault, &site.endpoint, &site.dir, 0xa1, GROUP).await;
        assert_eq!(listed().await, ["10.0.0.7", "10.0.0.8"]);
        site.vault.peer_revoke(ROOT, id).await.unwrap();
        refused(set(&["10.0.0.7"]).await, "VLT-E031");
        pair_agent(&site.vault, &site.endpoint, &site.dir, 0xa1, GROUP).await;
        assert_eq!(listed().await, Vec::<String>::new());
        let records = site.records("vault.peer_addresses_set").await;
        let given: Vec<_> = records.iter().map(|r| text(r, "addresses")).collect();
        assert_eq!(given, ["10.0.0.7,2001:db8::/64", "", "10.0.0.7,10.0.0.8"]);
        site.end().await;
    });
}

#[test]
fn a_rotation_waits_for_the_sessions_and_the_releases_for_the_rotation() {
    block_on(async {
        let Some(site) = Site::start("release-rotation").await else {
            return;
        };
        let vault = &site.vault;
        let id = vault.list(None).await.unwrap()[0].id;
        let target = Fake::new(VALUE);
        let mut after_session = linux();
        after_session.after_session = true;
        vault.rotation_set(ROOT, id, after_session).await.unwrap();
        vault.rotate_due(&target).await.unwrap();
        assert_eq!(target.state().sent.len(), 0, "never used");

        let ask = async || {
            let grant = site.grant(&Site::claims("svc"));
            let request = site.request(&grant);
            let answer = site.ask(Way::Direct, &request).await;
            (jti(&grant), request, answer)
        };
        let ended = async |identity: &Identity, grant: [u8; 16]| {
            let mut session = Session::open(&site.endpoint, identity).await.unwrap();
            session.sessions_ended(vec![Id::from_bytes(grant)]).await
        };

        // Two sessions: after the last one only, and on the word of the
        // core, not of an agent.
        let (first, request, answer) = ask().await;
        assert_eq!(value_of(&site.agent, &request, answer).unwrap(), VALUE);
        let (second, ..) = ask().await;
        assert!(ended(&site.agent.identity, first).await.is_err());
        ended(&site.core, first).await.unwrap();
        vault.rotate_due(&target).await.unwrap();
        assert_eq!(target.state().sent.len(), 0, "still used");
        // An order waits too, unless it is forced.
        vault.rotation_order(ROOT, id, Order::Rotate).await.unwrap();
        vault.rotate_due(&target).await.unwrap();
        assert_eq!(target.state().sent.len(), 0, "still used");
        ended(&site.core, second).await.unwrap();
        vault.rotate_due(&target).await.unwrap();
        assert_eq!(target.state().sent.len(), 1);

        // While it is changed, a release waits, and gets the new one.
        let gate = Arc::new(tokio::sync::Notify::new());
        target.state().gate = Some(Arc::clone(&gate));
        vault.rotation_order(ROOT, id, Order::Force).await.unwrap();
        let (rotated, (_, request, answer), ()) = tokio::join!(
            vault.rotate_due(&target),
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                ask().await
            },
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                gate.notify_one();
            }
        );
        rotated.unwrap();
        let current = target.state().password.clone();
        let got = value_of(&site.agent, &request, answer).unwrap();
        assert_eq!(got, current);

        // Not for ever: refused, and recorded once.
        vault.rotation_order(ROOT, id, Order::Force).await.unwrap();
        let start = Instant::now();
        let (rotated, answer) = tokio::join!(vault.rotate_due(&target), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (_, _, answer) = ask().await;
            gate.notify_one();
            answer
        },);
        rotated.unwrap();
        refusal(answer, "VLT-E010");
        assert!(start.elapsed() < Duration::from_secs(4));
        let refusals = site.records("secret.release_refused").await;
        let ours = refusals.iter().filter(|r| text(r, "code") == "VLT-E010");
        assert_eq!(ours.count(), 1);

        // In an incident, at once.
        target.state().gate = None;
        target.state().password = "changed by hand".into();
        target.fates(&[Fate::Lost]);
        vault.rotation_order(ROOT, id, Order::Force).await.unwrap();
        vault.rotate_due(&target).await.unwrap();
        let start = Instant::now();
        let (_, _, answer) = ask().await;
        refusal(answer, "VLT-E010");
        assert!(start.elapsed() < Duration::from_secs(1));
        site.end().await;
    });
}

/// An order of the core to show `account` to a person, on `page`.
fn stolen_order(issuer: &Issuer, account: &str, page: &Page) -> CheckoutOrder {
    let (person, approver) = (Id::from_bytes([0x20; 16]), Id::from_bytes([0x21; 16]));
    let issued_at = now() + 5;
    let signed = issuer
        .sign_checkout(Checkout {
            request: [0x22; 16],
            person: SubjectId::from_bytes(person.to_bytes()),
            approvers: vec![SubjectId::from_bytes(approver.to_bytes())],
            resource: ResourceId::from_bytes(RESOURCE.to_bytes()),
            account: account.into(),
            page_key: page.public.to_bytes(),
            issued_at,
            expires_at: issued_at + 60,
        })
        .unwrap();
    CheckoutOrder {
        request: Id::from_bytes(signed.order.request),
        person,
        approvers: vec![approver],
        resource: RESOURCE,
        account: account.into(),
        page_key: Bytes(signed.order.page_key),
        issued_at,
        expires_at: signed.order.expires_at,
        kid: Bytes(signed.kid.to_bytes()),
        signature: Blob(signed.signature),
    }
}

/// What belongs to the core, even an order that the core signed, asked by
/// the agent of `site`.
async fn refuses_what_belongs_to_the_core(site: &Site, own: &Issuer, account: &str, grant: &[u8]) {
    let page = Page::generate().unwrap();
    for request in [
        PeerRequest::Checkout {
            order: stolen_order(&site.issuer, account, &page),
        },
        PeerRequest::Accounts {
            accounts: vec![AccountRef {
                resource: RESOURCE,
                account: account.into(),
            }],
        },
        PeerRequest::GrantKeys {
            grant_keys: key_set(2, own),
        },
        PeerRequest::RevokeAgents {
            agents: vec![site.agent.id],
        },
        PeerRequest::SessionsEnded {
            grants: vec![Id::from_bytes(jti(grant))],
        },
    ] {
        let mut session = Session::open(&site.endpoint, &site.agent.identity)
            .await
            .unwrap();
        match session.ask(&request).await {
            Ok(answer) => refusal(answer, "VLT-E021"),
            Err(e) => assert_eq!(e.code(), "VLT-E021", "{e}"),
        }
    }
}

/// The trial of a compromised gateway (exit criterion 2 of milestone M4,
/// section 16): who holds everything an agent has, with three sessions open
/// among the ten accounts of its group, obtains those three secrets and no
/// other, whatever it asks for.
#[test]
fn a_compromised_gateway_gets_the_secrets_of_its_sessions_only() {
    block_on(async {
        let Some(site) = Site::start("release_compromised").await else {
            return;
        };
        let account = |n: usize| format!("acc{n}");
        let value = |n: usize| format!("canary-{n}-S3cret!");
        for n in 0..10 {
            site.vault
                .create(ROOT, scope(&account(n)), &secret(&value(n)))
                .await
                .unwrap();
        }
        let thief = &site.agent.identity;
        let login = |n: usize| Id::from_bytes([0x40 + u8::try_from(n).unwrap(); 16]);
        let claims = |n: usize| Claims {
            binding: Binding::of(login(n).to_bytes(), &account(n)),
            ..Site::claims("")
        };
        let grants: Vec<_> = (0..3).map(|n| site.grant(&claims(n))).collect();

        // Its three grants, for every other account and every other session.
        for (n, grant) in grants.iter().enumerate() {
            for wanted in 0..10 {
                for session in 0..3 {
                    if (wanted, session) == (n, n) {
                        continue;
                    }
                    let request =
                        ReleaseRequest::new(thief, grant, login(session), &account(wanted))
                            .unwrap();
                    let way = WAYS[(wanted + session) % 2];
                    refusal(site.ask(way, &request).await, "VLT-E004");
                }
            }
        }
        // A grant of its own, and a real one that it lengthens.
        let own = Issuer::new(SigningKey::generate().unwrap().0);
        for n in 3..10 {
            let forged = own
                .issue(&claims(n), now() + 5)
                .unwrap()
                .as_bytes()
                .to_vec();
            let request = ReleaseRequest::new(thief, &forged, login(n), &account(n)).unwrap();
            refusal(site.ask(Way::Direct, &request).await, "GRT-E005");
        }
        for at in 0..grants[0].len() {
            let mut altered = grants[0].clone();
            altered[at] ^= 1;
            let request = ReleaseRequest::new(thief, &altered, login(0), &account(0)).unwrap();
            match site.ask(Way::Direct, &request).await {
                Answer::Refused { .. } => {}
                other => panic!("byte {at}: {other:?}"),
            }
        }
        site.nothing_released().await;

        refuses_what_belongs_to_the_core(&site, &own, &account(3), &grants[0]).await;

        // All it can have: once.
        let mut held = Vec::new();
        for (n, grant) in grants.iter().enumerate() {
            let request = ReleaseRequest::new(thief, grant, login(n), &account(n)).unwrap();
            let answer = site.ask(WAYS[n % 2], &request).await;
            held.push(value_of(&site.agent, &request, answer).unwrap());
            for way in WAYS {
                let again = ReleaseRequest::new(thief, grant, login(n), &account(n)).unwrap();
                refusal(site.ask(way, &again).await, "VLT-E007");
            }
        }
        assert_eq!(held, [value(0), value(1), value(2)]);
        assert_eq!(site.records("secret.released").await.len(), 3);

        // Revoked: not even the session that opens now.
        let mut open = Session::open(&site.endpoint, thief).await.unwrap();
        open.status().await.unwrap();
        site.vault.peer_revoke(ROOT, site.agent.id).await.unwrap();
        let grant = site.grant(&claims(3));
        let request = ReleaseRequest::new(thief, &grant, login(3), &account(3)).unwrap();
        let kept = open
            .ask(&PeerRequest::Release {
                request: request.clone(),
            })
            .await;
        assert!(
            !matches!(kept, Ok(Answer::Released { .. })),
            "released after the revocation"
        );
        refusal(site.ask(Way::Relayed, &request).await, "VLT-E002");
        assert_eq!(site.records("secret.released").await.len(), 3);
        site.end().await;
    });
}
