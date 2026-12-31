//! The inventory, the SSH access decision and the consumption of grants on
//! a real PostgreSQL server (see `common/mod.rs` for the environment).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::sync::Arc;

use common::{TestDb, block_on};
use ostena_audit::{ActorKind, Record};
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_core::access::{self, Refusal, SshRequest};
use ostena_core::cache::AgentCache;
use ostena_core::functions::Functions;
use ostena_core::grant_keys::GrantAuthority;
use ostena_core::inventory::Custody;
use ostena_core::policy::Policies;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::store::PgStore;
use ostena_core::{inventory, login, pushes, schema};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::SigningKey;
use ostena_grant::{
    Binding, Claims, GatewayGroupId, Issuer, KeySet, Kid, Policy, Protocol, ResourceId, Rights,
    SignedGrant, SubjectId, Verifier,
};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{
    CoreMessage, MESSAGES_VERSION, Message as _, OWN_HOST_SINCE, SessionProtocol,
};
use ostena_tunnel::enroll::AgentRegistry;
use sqlx::PgPool;

const GROUP: Uuid = Uuid::from_bytes([0x2f; 16]);
const OTHER_GROUP: Uuid = Uuid::from_bytes([0x3e; 16]);
const AGENT: Uuid = Uuid::from_bytes([0xa1; 16]);
const OTHER_AGENT: Uuid = Uuid::from_bytes([0xa2; 16]);
/// A second agent of `GROUP`.
const SIBLING: Uuid = Uuid::from_bytes([0xa3; 16]);
const CERT: [u8; 32] = [0xc5; 32];

fn now() -> u64 {
    ostena_grant::unix_now()
}

struct Fixture {
    /// Whether the agents read the grants in double signature.
    hybrid: bool,
    db: TestDb,
    pool: PgPool,
    authority: GrantAuthority,
    /// Never reloaded by the fixture: the first decision finds it empty and
    /// reloads it (ADR-0022).
    policies: Arc<Policies>,
    user: Uuid,
    login: Uuid,
    target_key: [u8; 65],
}

/// The report of a session that ended now.
fn ended(to: u64, from: u64, redirected_to: Option<&str>) -> access::Closing<'_> {
    access::Closing {
        reason: "fin",
        bytes_to_target: to,
        bytes_from_target: from,
        closed_at: now(),
        redirected_to,
    }
}

async fn audit_count(pool: &PgPool, event: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
        .bind(event)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn last_record(pool: &PgPool, event: &str) -> Record {
    let body: Vec<u8> = sqlx::query_scalar(
        "SELECT body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(event)
    .fetch_one(pool)
    .await
    .unwrap();
    Record::decode(&body).unwrap()
}

async fn open_login(pool: &PgPool, user: Uuid, cert: [u8; 32], secs: u64) -> Uuid {
    let session = login::new_session_id().unwrap();
    let mut tx = pool.begin().await.unwrap();
    login::open_session(&mut tx, session, user, cert, now() + secs)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    session
}

/// A migrated database with one group (`lab`), one user (`alice`), one
/// resource `srv-lab01` with the accounts `root` (right of one hour per
/// session, one day) and `backup` (no right), one agent of the group and a
/// login session of alice.
async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    ostena_core::audit::ensure_genesis(&pool).await.unwrap();
    let store = PgStore::new(pool.clone(), Arc::new(AgentCache::default()));
    store.register([1; 32], GROUP, AGENT).await.unwrap();
    store
        .register([2; 32], OTHER_GROUP, OTHER_AGENT)
        .await
        .unwrap();
    store.register([3; 32], GROUP, SIBLING).await.unwrap();
    inventory::create_group(&pool, Some(GROUP), "lab", &["bastion.lab".into()])
        .await
        .unwrap();
    inventory::create_group(&pool, Some(OTHER_GROUP), "other", &[])
        .await
        .unwrap();
    let user = inventory::add_user(&pool, "alice", "Alice Martin")
        .await
        .unwrap();
    let target = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &target)
        .await
        .unwrap();
    inventory::add_resource(&pool, "srv-other", "10.30.0.5", 22, "other", &target)
        .await
        .unwrap();
    for (resource, account) in [
        ("srv-lab01", "root"),
        ("srv-lab01", "backup"),
        ("srv-other", "root"),
    ] {
        inventory::add_account(&pool, resource, account)
            .await
            .unwrap();
    }
    inventory::grant_right(
        &pool,
        "alice",
        "srv-lab01",
        "root",
        now() + 86_400,
        3600,
        Functions::NONE,
        None,
    )
    .await
    .unwrap();
    inventory::grant_right(
        &pool,
        "alice",
        "srv-other",
        "root",
        now() + 86_400,
        3600,
        Functions::NONE,
        None,
    )
    .await
    .unwrap();
    let issuer = Arc::new(Issuer::new(SigningKey::generate().unwrap().0));
    let (authority, activated) = GrantAuthority::load(&pool, issuer).await.unwrap();
    assert!(activated.is_some());
    let login = open_login(&pool, user, CERT, 7200).await;
    Some(Fixture {
        db,
        pool,
        authority,
        policies: Policies::new(),
        hybrid: false,
        user,
        login,
        target_key: target.to_bytes(),
    })
}

impl Fixture {
    fn request(&self, resource: &str, account: &str) -> SshRequest {
        SshRequest {
            subject: self.user,
            login_session: self.login,
            certificate_sha256: CERT,
            account: account.into(),
            resource: resource.into(),
            client_address: "192.0.2.7:50022".into(),
        }
    }

    async fn grant(&self, request: &SshRequest) -> Result<access::Issued, Refusal> {
        access::ssh_grant(
            &self.pool,
            &self.policies,
            &self.authority,
            AGENT,
            GROUP,
            self.hybrid,
            request,
            now(),
        )
        .await
    }

    async fn code(&self, request: &SshRequest) -> &'static str {
        self.grant(request).await.unwrap_err().code
    }

    async fn open(&self, grant: &str) -> Result<access::Opened, Refusal> {
        access::open_session(
            &self.pool,
            &self.policies,
            &self.authority,
            AGENT,
            GROUP,
            self.hybrid,
            7,
            grant,
            None,
            now(),
        )
        .await
    }
}

#[test]
fn ssh_grant_follows_the_inventory_and_the_login_session() {
    block_on(async {
        let Some(f) = fixture("ssh_grant_follows_the_inventory_and_the_login_session").await else {
            return;
        };
        let request = f.request("srv-lab01", "root");
        let issued = f.grant(&request).await.unwrap();
        let claims = issued.content.claims;
        assert_eq!(claims.subject.to_bytes(), f.user.to_bytes());
        assert_eq!(claims.audience.to_bytes(), GROUP.to_bytes());
        assert_eq!(claims.protocol, Protocol::Ssh);
        assert_eq!(claims.binding, Binding::of(f.login.to_bytes(), "root"));
        assert_eq!(claims.max_session_secs, 3600);
        assert_eq!(audit_count(&f.pool, "access.ssh_granted").await, 1);

        // Each refusal, with its code.
        let mut other = f.request("srv-lab01", "root");
        other.login_session = Uuid::from_bytes([9; 16]);
        assert_eq!(f.code(&other).await, access::LOGIN_UNKNOWN);
        let mut other = f.request("srv-lab01", "root");
        other.certificate_sha256 = [0; 32];
        assert_eq!(f.code(&other).await, access::LOGIN_MISMATCH);
        let mut other = f.request("srv-lab01", "root");
        other.subject = Uuid::from_bytes([8; 16]);
        assert_eq!(f.code(&other).await, access::LOGIN_MISMATCH);
        assert_eq!(
            f.code(&f.request("srv-nowhere", "root")).await,
            access::RESOURCE_UNKNOWN
        );
        assert_eq!(
            f.code(&f.request("srv-other", "root")).await,
            access::OTHER_GROUP
        );
        assert_eq!(
            f.code(&f.request("srv-lab01", "admin")).await,
            access::ACCOUNT_UNKNOWN
        );
        assert_eq!(
            f.code(&f.request("srv-lab01", "backup")).await,
            access::NO_RIGHT
        );
        // No grant was recorded for the refusals.
        let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM access_grant")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(grants, 1);

        // A short login session bounds the session length.
        let short = open_login(&f.pool, f.user, [0xd1; 32], 600).await;
        let mut request = f.request("srv-lab01", "root");
        request.login_session = short;
        request.certificate_sha256 = [0xd1; 32];
        let max = f
            .grant(&request)
            .await
            .unwrap()
            .content
            .claims
            .max_session_secs;
        assert!((590..=600).contains(&max), "{max}");

        // The right revoked.
        let rights = inventory::list_rights(&f.pool).await.unwrap();
        let right = rights
            .iter()
            .find(|r| r.resource == "srv-lab01" && r.account == "root")
            .unwrap();
        inventory::revoke_right(&f.pool, right.id).await.unwrap();
        assert_eq!(
            f.code(&f.request("srv-lab01", "root")).await,
            access::NO_RIGHT
        );
        // Again: nothing changes, audited once.
        inventory::revoke_right(&f.pool, right.id).await.unwrap();
        assert_eq!(audit_count(&f.pool, "right.revoked").await, 1);
        assert_eq!(
            inventory::revoke_right(&f.pool, Uuid::from_bytes([6; 16]))
                .await
                .unwrap_err()
                .code(),
            "CORE-E009"
        );

        // The user disabled (without the CLI, which also revokes sessions).
        sqlx::query("UPDATE app_user SET state = 'disabled', disabled_at = now()")
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(
            f.code(&f.request("srv-other", "root")).await,
            access::USER_INACTIVE
        );
        sqlx::query("UPDATE app_user SET state = 'active', disabled_at = NULL")
            .execute(&f.pool)
            .await
            .unwrap();

        // The login session expired, then revoked.
        sqlx::query("UPDATE login_session SET started_at = started_at - 100, expires_at = started_at - 99 WHERE id = $1::uuid")
            .bind(f.login.to_string())
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(
            f.code(&f.request("srv-lab01", "root")).await,
            access::LOGIN_EXPIRED
        );
        login::revoke_session(&f.pool, f.login, "poste perdu")
            .await
            .unwrap();
        assert_eq!(
            f.code(&f.request("srv-lab01", "root")).await,
            access::LOGIN_REVOKED
        );
        f.db.drop_database().await;
    });
}

#[test]
fn a_grant_opens_one_session_once() {
    block_on(async {
        let Some(f) = fixture("a_grant_opens_one_session_once").await else {
            return;
        };
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        let counted = ostena_core::metrics::count(&f.pool, now()).await.unwrap();
        let ssh = counted.sessions.iter().find(|(p, _)| p == "ssh").unwrap();
        assert_eq!((ssh.1, counted.requests, counted.agents), (1, 0, 3));
        assert!(counted.unsigned > 0);
        let CoreMessage::SessionParams {
            request_id,
            session_id,
            protocol,
            host,
            port,
            max_session_secs,
            account,
            target_p256_public,
            rdp,
            login_session,
            web,
            vnc,
            vault,
            vault_grant,
        } = &opened.params
        else {
            panic!("pas des paramètres de session");
        };
        opened.params.validate().unwrap();
        assert_eq!(*vnc, None);
        assert_eq!(*vault_grant, None);
        assert!(!vault);
        assert_eq!(*login_session, None);
        assert_eq!(*request_id, 7);
        assert_eq!(session_id, &opened.session.to_string());
        assert_eq!(*rdp, None);
        assert_eq!(*web, None);
        assert_eq!(*protocol, SessionProtocol::Ssh);
        assert_eq!((host.as_str(), *port), ("10.20.0.5", 22));
        assert_eq!(*max_session_secs, 3600);
        assert_eq!(account.as_deref(), Some("root"));
        let key = ostena_tunnel::control::p256_point("k", target_p256_public.as_ref().unwrap());
        assert_eq!(key.unwrap().to_bytes(), f.target_key);
        assert_eq!(audit_count(&f.pool, "access.session_opened").await, 1);
        // Taken at the request of the user: the user is the actor, the agent
        // is named in the fields.
        for (event, kind, actor) in [
            ("access.ssh_granted", ActorKind::User, f.user.to_string()),
            ("access.session_opened", ActorKind::User, f.user.to_string()),
        ] {
            let record = last_record(&f.pool, event).await;
            assert_eq!((record.actor_kind, record.actor), (kind, actor), "{event}");
            assert!(
                record
                    .fields
                    .iter()
                    .any(|field| field.name == ostena_audit::field::AGENT_ID),
                "{event}"
            );
            // The access policy that decided and its rule (ADR-0022).
            for name in [
                ostena_audit::field::PDP_VERSION,
                ostena_audit::field::RULE_ID,
            ] {
                assert!(
                    record.fields.iter().any(|field| field.name == name),
                    "{event} {name}"
                );
            }
        }

        // Once only, for the whole group.
        assert_eq!(f.open(&issued.grant).await.unwrap_err().code, "GRT-E010");
        // Not for another group.
        let refused = access::open_session(
            &f.pool,
            &f.policies,
            &f.authority,
            OTHER_AGENT,
            OTHER_GROUP,
            f.hybrid,
            1,
            &issued.grant,
            None,
            now(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, "GRT-E011");

        // Signed by the core but never issued by it: unknown.
        let claims = Claims {
            subject: SubjectId::from_bytes(f.user.to_bytes()),
            resource: ResourceId::from_bytes([1; 16]),
            audience: GatewayGroupId::from_bytes(GROUP.to_bytes()),
            protocol: Protocol::Ssh,
            rights: Rights::NONE,
            max_session_secs: 60,
            max_file_mib: None,
            binding: Binding::of(f.login.to_bytes(), "root"),
        };
        let forged = f
            .authority
            .issuer()
            .issue(&claims, now())
            .unwrap()
            .to_text();
        assert_eq!(
            f.open(&forged).await.unwrap_err().code,
            access::GRANT_UNKNOWN
        );
        // Signed by another key.
        let stranger = Issuer::new(SigningKey::generate().unwrap().0);
        let foreign = stranger.issue(&claims, now()).unwrap().to_text();
        assert_eq!(f.open(&foreign).await.unwrap_err().code, "GRT-E005");
        assert_eq!(
            access::jti_of(&foreign),
            Some(
                SignedGrant::from_text(&foreign).unwrap().as_bytes()[16..32]
                    .try_into()
                    .unwrap()
            )
        );

        // A grant whose login session is revoked before it is used.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        login::revoke_session(&f.pool, f.login, "test")
            .await
            .unwrap();
        assert_eq!(
            f.open(&issued.grant).await.unwrap_err().code,
            access::LOGIN_REVOKED
        );

        // An end whose audit record cannot be written changes nothing: the
        // agent keeps its report, and the next one closes the session.
        f.db.execute(
            "CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'audit indisponible (test)'; END; $$;
             CREATE TRIGGER z_test_refuse BEFORE INSERT ON audit_record
                 FOR EACH ROW EXECUTE FUNCTION test_refuse();",
        )
        .await;
        let e = access::close_session(&f.pool, AGENT, opened.session, ended(10, 20, None))
            .await
            .unwrap_err();
        assert_eq!(e.code(), "CORE-E010");
        let open: i64 =
            sqlx::query_scalar("SELECT count(*) FROM access_session WHERE closed_at IS NULL")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(open, 1);
        f.db.execute("DROP TRIGGER z_test_refuse ON audit_record")
            .await;
        assert_eq!(audit_count(&f.pool, "access.session_closed").await, 0);

        // The end of a session, once.
        let closed = access::close_session(&f.pool, AGENT, opened.session, ended(10, 20, None))
            .await
            .unwrap();
        assert!(closed.is_some());
        let again = access::close_session(&f.pool, AGENT, opened.session, ended(10, 20, None))
            .await
            .unwrap();
        assert!(again.is_none());
        let other = access::close_session(&f.pool, OTHER_AGENT, opened.session, ended(0, 0, None))
            .await
            .unwrap();
        assert!(other.is_none());
        // Recorded by the call itself, before any acknowledgement.
        assert_eq!(audit_count(&f.pool, "access.session_closed").await, 1);
        f.db.drop_database().await;
    });
}

/// The functions of the right go into the grant as its rights bits; the
/// right retained at the opening must keep them (`ACC-E010`).
#[test]
fn the_functions_of_the_right_are_signed_and_kept() {
    block_on(async {
        let Some(f) = fixture("the_functions_of_the_right_are_signed_and_kept").await else {
            return;
        };
        // None by default.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(issued.content.claims.rights, Rights::NONE);
        // A longer right with transfers and port forwarding: retained, signed.
        let wider = inventory::grant_right(
            &f.pool,
            "alice",
            "srv-lab01",
            "root",
            now() + 2 * 86_400,
            3600,
            Functions::parse(&["transfer", "port-forwarding"]).unwrap(),
            None,
        )
        .await
        .unwrap();
        // The version of the policy changed with it: the grant sees the
        // policy behind the database, reloads it and retains the wider
        // right, without the notice (ADR-0022).
        let before = f.policies.version();
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(
            issued.content.claims.rights,
            Rights::FILE_UPLOAD
                .with(Rights::FILE_DOWNLOAD)
                .with(Rights::SSH_PORT_FORWARDING)
        );
        assert!(f.policies.version() > before);
        let stored: i32 = sqlx::query_scalar("SELECT rights FROM access_grant WHERE jti = $1")
            .bind(&issued.content.jti.to_bytes()[..])
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(
            u32::try_from(stored).unwrap(),
            issued.content.claims.rights.bits()
        );
        let listed = inventory::list_rights(&f.pool).await.unwrap();
        let right = listed.iter().find(|r| r.id == wider).unwrap();
        assert_eq!(right.functions.label(), "transfer,port-forwarding");
        let checked = access::check(&f.pool, "alice", "srv-lab01", "root", now())
            .await
            .unwrap();
        assert_eq!(checked.right, Some(wider));
        assert_eq!(checked.rule, wider);
        // The wider right revoked before the opening: the right left does
        // not keep the functions of the grant.
        inventory::revoke_right(&f.pool, wider).await.unwrap();
        assert_eq!(
            f.open(&issued.grant).await.unwrap_err().code,
            access::FUNCTIONS_REDUCED
        );
        // An unknown function is refused at the grant of the right.
        assert!(Functions::parse(&["shell"]).is_err());
        f.db.drop_database().await;
    });
}

/// ADR-0013: the same rule gives the clipboard of an isolated browser, and
/// never that of an application behind the proxy, which no right holds back.
#[test]
fn only_the_isolated_browser_has_a_clipboard() {
    use ostena_common::api::portal::{Protocol as AccessProtocol, ResourceWeb, WebAuth, WebMode};
    use ostena_common::api::web::AccessChannel;
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, WebSettings,
    };

    block_on(async {
        let Some(f) = fixture("only_the_isolated_browser_has").await else {
            return;
        };
        let served = Rights::WEB_WRITE.with(Rights::FILE_DOWNLOAD);
        for (name, mode, expected) in [
            (
                "console",
                WebMode::Isolated,
                served
                    .with(Rights::CLIPBOARD_TO_TARGET)
                    .with(Rights::CLIPBOARD_FROM_TARGET),
            ),
            ("proxied", WebMode::Proxy, served),
        ] {
            let web = WebSettings::of(&ResourceWeb {
                origins: vec!["https://10.20.0.7".into()],
                spki_sha256: vec!["ab".repeat(32)],
                mode,
                tls12: false,
                paths: vec![],
                auth: WebAuth::None {},
            })
            .unwrap();
            let target = NewTarget {
                name,
                host: "10.20.0.7",
                port: 443,
                group: "lab",
                ssh_host_key: None,
                rdp: None,
                web: Some(&web),
                vnc: None,
            };
            inventory::add_resource_by(&f.pool, Admin::Database, &target)
                .await
                .unwrap();
            inventory::add_account(&f.pool, name, "admin")
                .await
                .unwrap();
            let rule = NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: name,
                    account: "admin",
                },
                protocols: vec![ostena_policy::Protocol::Web],
                effect: RuleEffect::Allow {
                    functions: Functions::parse(&["write", "download", "clipboard"]).unwrap(),
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            };
            inventory::create_rule(&f.pool, &rule).await.unwrap();
            let request = access::WebRequest {
                subject: f.user,
                login_session: f.login,
                account: "admin".into(),
                resource: name.into(),
                protocol: AccessProtocol::Web,
                desktop: None,
                channel: AccessChannel::Web,
                client_address: "192.0.2.7:443".into(),
            };
            let issued = access::web_grant(
                &f.pool,
                &f.policies,
                &f.authority,
                &request,
                |_| Some(AGENT),
                now(),
            )
            .await
            .unwrap();
            assert_eq!(issued.content.claims.rights, expected, "{name}");
        }
        f.db.drop_database().await;
    });
}

/// ADR-0045, section 7: where a supervisor is required, the portal alone
/// opens sessions, whose grant says it; a grant issued before does not.
#[test]
fn a_required_supervisor_is_signed_in_the_grants_of_the_portal_only() {
    use ostena_common::api::portal::Protocol as AccessProtocol;
    use ostena_common::api::web::AccessChannel;
    use ostena_core::inventory::RequirementScope as Scope;

    block_on(async {
        let Some(f) = fixture("a_required_supervisor_is_signed").await else {
            return;
        };
        let native = f.request("srv-lab01", "root");
        let portal = access::WebRequest {
            subject: f.user,
            login_session: f.login,
            account: "root".into(),
            resource: "srv-lab01".into(),
            protocol: AccessProtocol::Ssh,
            desktop: None,
            channel: AccessChannel::Web,
            client_address: "192.0.2.7:443".into(),
        };
        let web = async || {
            let issued = access::web_grant(
                &f.pool,
                &f.policies,
                &f.authority,
                &portal,
                |_| Some(AGENT),
                now(),
            )
            .await
            .unwrap();
            // As the gateway does when the page presents it.
            sqlx::query("UPDATE access_grant SET presented_at = issued_at WHERE jti = $1")
                .bind(&issued.content.jti.to_bytes()[..])
                .execute(&f.pool)
                .await
                .unwrap();
            issued
        };
        let supervised =
            |issued: &access::WebIssued| issued.content.claims.rights.contains(Rights::SUPERVISED);
        let before = [f.grant(&native).await.unwrap().grant, web().await.grant];

        // Unknown names, then the three scopes: each one is enough.
        for scope in [Scope::Resource("rien"), Scope::AccountGroup("rien")] {
            assert!(
                inventory::require_supervision(&f.pool, inventory::Admin::Database, scope)
                    .await
                    .is_err()
            );
        }
        inventory::create_account_group(&f.pool, "sensibles")
            .await
            .unwrap();
        inventory::add_account_group_member(&f.pool, "sensibles", "srv-lab01", "root")
            .await
            .unwrap();
        for scope in [
            Scope::Resource("srv-lab01"),
            Scope::AccountGroup("sensibles"),
            Scope::Everything,
        ] {
            assert!(!supervised(&web().await));
            assert!(
                inventory::require_supervision(&f.pool, inventory::Admin::Database, scope)
                    .await
                    .unwrap()
            );
            assert!(
                !inventory::require_supervision(&f.pool, inventory::Admin::Database, scope)
                    .await
                    .unwrap()
            );
            assert_eq!(f.code(&native).await, access::SUPERVISED_ONLY);
            assert!(supervised(&web().await), "{scope:?}");
            assert_eq!(inventory::list_supervision(&f.pool).await.unwrap().len(), 1);
            assert!(
                inventory::remove_supervision(&f.pool, inventory::Admin::Database, scope)
                    .await
                    .unwrap()
            );
            assert!(
                !inventory::remove_supervision(&f.pool, inventory::Admin::Database, scope)
                    .await
                    .unwrap()
            );
        }
        assert_eq!(audit_count(&f.pool, "supervision_requirement.set").await, 3);
        assert_eq!(
            audit_count(&f.pool, "supervision_requirement.removed").await,
            3
        );
        // Another resource changes nothing here.
        let other = Scope::Resource("srv-other");
        assert!(
            inventory::require_supervision(&f.pool, inventory::Admin::Database, other)
                .await
                .unwrap()
        );
        f.grant(&native).await.unwrap();

        // A grant from before opens nothing once it is required.
        let here = Scope::Resource("srv-lab01");
        assert!(
            inventory::require_supervision(&f.pool, inventory::Admin::Database, here)
                .await
                .unwrap()
        );
        for grant in &before {
            assert_eq!(
                f.open(grant).await.unwrap_err().code,
                access::SUPERVISION_NEEDED
            );
        }
        let checked = access::check(&f.pool, "alice", "srv-lab01", "root", now()).await;
        assert!(checked.unwrap().supervised);
        let issued = web().await;
        let yes = Some(&ostena_audit::Value::Bool(true));
        let record = last_record(&f.pool, "access.web_granted").await;
        assert_eq!(record.field("supervised"), yes);
        // Once signed, it holds, even if no longer required.
        assert!(
            inventory::remove_supervision(&f.pool, inventory::Admin::Database, here)
                .await
                .unwrap()
        );
        f.open(&issued.grant).await.unwrap();
        let record = last_record(&f.pool, "access.session_opened").await;
        assert_eq!(record.field("supervised"), yes);
        let live = ostena_core::supervision::live(&f.pool, None, None, now())
            .await
            .unwrap();
        assert!(live.sessions[0].supervised);
        // Its functions are still those of the rule: no deadline comes.
        let open = ostena_core::deadlines::open_sessions(&f.pool, now())
            .await
            .unwrap();
        assert!(open[0].functions.is_empty());
        f.db.drop_database().await;
    });
}

#[test]
fn a_session_uses_any_valid_right_on_the_account() {
    block_on(async {
        let Some(f) = fixture("a_session_uses_any_valid_right_on_the_account").await else {
            return;
        };
        // A longer right granted between the grant and its session: the
        // session opens under it.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        let longer = inventory::grant_right(
            &f.pool,
            "alice",
            "srv-lab01",
            "root",
            now() + 2 * 86_400,
            3600,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();
        f.open(&issued.grant).await.unwrap();
        // The right of the grant revoked, another valid: still opens.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        let rights = inventory::list_rights(&f.pool).await.unwrap();
        for right in rights
            .iter()
            .filter(|r| r.resource == "srv-lab01" && r.account == "root" && r.id != longer)
        {
            inventory::revoke_right(&f.pool, right.id).await.unwrap();
        }
        f.open(&issued.grant).await.unwrap();
        // No valid right left: refused.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        inventory::revoke_right(&f.pool, longer).await.unwrap();
        assert_eq!(
            f.open(&issued.grant).await.unwrap_err().code,
            access::NO_RIGHT
        );
        f.db.drop_database().await;
    });
}

#[test]
fn the_session_length_is_computed_again_when_it_opens() {
    block_on(async {
        let Some(f) = fixture("the_session_length_is_computed_again_when_it_opens").await else {
            return;
        };
        let max = |opened: &access::Opened| match &opened.params {
            CoreMessage::SessionParams {
                max_session_secs, ..
            } => *max_session_secs,
            _ => panic!("pas des paramètres de session"),
        };
        // The right ends soon after the grant: the session with it.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(issued.content.claims.max_session_secs, 3600);
        // As the owner: the service only revokes a right (migration 35).
        let owner = f.db.owner_pool().await;
        sqlx::query(
            "UPDATE access_right SET valid_until = $1
             WHERE account_id = (SELECT a.id FROM target_account a
                                 JOIN resource r ON r.id = a.resource_id
                                 WHERE r.name = 'srv-lab01' AND a.name = 'root')",
        )
        .bind(i64::try_from(now() + 120).unwrap())
        .execute(&owner)
        .await
        .unwrap();
        owner.close().await;
        let secs = max(&f.open(&issued.grant).await.unwrap());
        assert!((110..=120).contains(&secs), "{secs}");
        // The login session ends sooner still.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        sqlx::query("UPDATE login_session SET expires_at = $1 WHERE id = $2::uuid")
            .bind(i64::try_from(now() + 60).unwrap())
            .bind(f.login.to_string())
            .execute(&f.pool)
            .await
            .unwrap();
        let secs = max(&f.open(&issued.grant).await.unwrap());
        assert!((50..=60).contains(&secs), "{secs}");
        f.db.drop_database().await;
    });
}

#[test]
fn concurrent_session_requests_consume_a_jti_once() {
    block_on(async {
        let Some(f) = fixture("concurrent_session_requests_consume_a_jti_once").await else {
            return;
        };
        let f = Arc::new(f);
        for _ in 0..5 {
            let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
            let tasks: Vec<_> = (0..4)
                .map(|_| {
                    let f = f.clone();
                    let grant = issued.grant.clone();
                    tokio::spawn(async move { f.open(&grant).await })
                })
                .collect();
            let mut opened = 0;
            for task in tasks {
                match task.await.unwrap() {
                    Ok(_) => opened += 1,
                    Err(refusal) => assert_eq!(refusal.code, "GRT-E010"),
                }
            }
            assert_eq!(opened, 1);
        }
        let Ok(f) = Arc::try_unwrap(f) else {
            panic!("fixture encore partagée");
        };
        f.db.drop_database().await;
    });
}

/// Waits until `count` transactions of the test database wait for a lock.
async fn lock_waiters(pool: &PgPool, count: i64) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting >= count {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{count} attentes de verrou attendues, {waiting} vues"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[test]
fn disabling_a_user_during_a_grant_request_does_not_deadlock() {
    block_on(async {
        let Some(f) = fixture("disabling_a_user_during_a_grant_request_does_not_deadlock").await
        else {
            return;
        };
        let f = Arc::new(f);
        // The user row held, so that both transactions queue on it: the
        // disabling first, then the grant request. Taking the login session
        // before the user, the request would hold what the disabling needs
        // next, and PostgreSQL would abort one of them (40P01).
        let mut blocker = f.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM app_user WHERE id = $1::uuid FOR UPDATE")
            .bind(f.user.to_string())
            .execute(&mut *blocker)
            .await
            .unwrap();
        let disable = {
            let pool = f.pool.clone();
            tokio::spawn(async move { inventory::disable_user(&pool, "alice").await })
        };
        // pg_stat_activity shows the waits of the sessions of a login role
        // to that login role only, not to ostena_app.
        let watcher = f.db.login_pool().await;
        lock_waiters(&watcher, 1).await;
        let grant = {
            let f = f.clone();
            tokio::spawn(async move { f.grant(&f.request("srv-lab01", "root")).await })
        };
        lock_waiters(&watcher, 2).await;
        watcher.close().await;
        blocker.rollback().await.unwrap();
        assert_eq!(disable.await.unwrap().unwrap(), 1);
        let refused = grant.await.unwrap().unwrap_err();
        assert!(
            [access::LOGIN_REVOKED, access::USER_INACTIVE].contains(&refused.code),
            "{refused:?}"
        );
        let Ok(f) = Arc::try_unwrap(f) else {
            panic!("fixture encore partagée");
        };
        f.db.drop_database().await;
    });
}

#[test]
fn revocations_are_repeated_to_the_agents_that_received_grants() {
    block_on(async {
        let Some(f) = fixture("revocations_are_repeated_to_the_agents_that_received_grants").await
        else {
            return;
        };
        f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        let unused = open_login(&f.pool, f.user, [0xe1; 32], 3600).await;
        assert_eq!(
            login::revoked_for_agent(&f.pool, AGENT).await.unwrap(),
            Vec::<Uuid>::new()
        );
        login::revoke_session(&f.pool, f.login, "test")
            .await
            .unwrap();
        login::revoke_session(&f.pool, unused, "test")
            .await
            .unwrap();
        // Twice changes nothing.
        login::revoke_session(&f.pool, f.login, "encore")
            .await
            .unwrap();
        assert_eq!(
            login::revoke_session(&f.pool, Uuid::from_bytes([5; 16]), "x")
                .await
                .unwrap_err()
                .code(),
            "CORE-E009"
        );
        assert_eq!(audit_count(&f.pool, "login_session.revoked").await, 2);
        assert_eq!(
            login::agents_to_notify(&f.pool, f.login).await.unwrap(),
            vec![AGENT]
        );
        assert_eq!(
            login::agents_to_notify(&f.pool, unused).await.unwrap(),
            Vec::<Uuid>::new()
        );
        assert_eq!(
            login::revoked_for_agent(&f.pool, AGENT).await.unwrap(),
            vec![f.login]
        );
        assert_eq!(
            login::revoked_for_agent(&f.pool, OTHER_AGENT)
                .await
                .unwrap(),
            Vec::<Uuid>::new()
        );
        // Expired: no longer repeated.
        sqlx::query("UPDATE login_session SET started_at = started_at - 100, expires_at = started_at - 99 WHERE id = $1::uuid")
            .bind(f.login.to_string())
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(
            login::revoked_for_agent(&f.pool, AGENT).await.unwrap(),
            Vec::<Uuid>::new()
        );

        // Disabling a user revokes their valid sessions.
        let fresh = open_login(&f.pool, f.user, [0xe2; 32], 3600).await;
        assert_eq!(inventory::disable_user(&f.pool, "alice").await.unwrap(), 1);
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL FROM login_session WHERE id = $1::uuid",
        )
        .bind(fresh.to_string())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(revoked);
        assert_eq!(audit_count(&f.pool, "user.disabled").await, 1);
        let sessions_revoked = audit_count(&f.pool, "login_session.revoked").await;
        // Again: nothing left, nothing audited.
        assert_eq!(inventory::disable_user(&f.pool, "alice").await.unwrap(), 0);
        assert_eq!(audit_count(&f.pool, "user.disabled").await, 1);
        assert_eq!(
            audit_count(&f.pool, "login_session.revoked").await,
            sessions_revoked
        );
        // A login session opened meanwhile is revoked, without a second
        // `user.disabled`.
        open_login(&f.pool, f.user, [0xe3; 32], 3600).await;
        assert_eq!(inventory::disable_user(&f.pool, "alice").await.unwrap(), 1);
        assert_eq!(audit_count(&f.pool, "user.disabled").await, 1);
        assert_eq!(
            audit_count(&f.pool, "login_session.revoked").await,
            sessions_revoked + 1
        );
        f.db.drop_database().await;
    });
}

#[test]
fn revocations_reach_the_agent_that_consumed_the_grant() {
    block_on(async {
        let Some(f) = fixture("revocations_reach_the_agent_that_consumed_the_grant").await else {
            return;
        };
        // Issued to one agent, consumed by another of the group.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        access::open_session(
            &f.pool,
            &f.policies,
            &f.authority,
            SIBLING,
            GROUP,
            f.hybrid,
            1,
            &issued.grant,
            None,
            now(),
        )
        .await
        .unwrap();
        login::revoke_session(&f.pool, f.login, "test")
            .await
            .unwrap();
        let mut agents = login::agents_to_notify(&f.pool, f.login).await.unwrap();
        agents.sort_by_key(|a| a.to_bytes());
        assert_eq!(agents, vec![AGENT, SIBLING]);
        for agent in [AGENT, SIBLING] {
            assert_eq!(
                login::revoked_for_agent(&f.pool, agent).await.unwrap(),
                vec![f.login],
                "{agent}"
            );
        }
        assert_eq!(
            login::revoked_for_agent(&f.pool, OTHER_AGENT)
                .await
                .unwrap(),
            Vec::<Uuid>::new()
        );
        f.db.drop_database().await;
    });
}

#[test]
fn pushed_versions_never_go_back() {
    block_on(async {
        let Some(f) = fixture("pushed_versions_never_go_back").await else {
            return;
        };
        // Grant key set: same key, same version; a new key, a new version
        // that keeps the old key until its grants expire.
        let CoreMessage::KeySet {
            version: v1, keys, ..
        } = f.authority.key_set_message(MESSAGES_VERSION)
        else {
            panic!("pas un jeu de clés");
        };
        assert_eq!(keys.len(), 1);
        let next = Arc::new(Issuer::new(SigningKey::generate().unwrap().0));
        let again = GrantAuthority::load(&f.pool, next).await.unwrap().0;
        let CoreMessage::KeySet {
            version: v2, keys, ..
        } = again.key_set_message(MESSAGES_VERSION)
        else {
            panic!("pas un jeu de clés");
        };
        assert!(v2 > v1);
        assert_eq!(keys.len(), 2);
        assert!(keys[0].retire_at.is_none());
        assert!(keys[1].retire_at.is_some());
        again.key_set_message(MESSAGES_VERSION).validate().unwrap();
        assert_eq!(audit_count(&f.pool, "grant.key_activated").await, 2);

        // Policies.
        let policy = PolicySpec {
            allow: vec![AllowRuleSpec {
                label: None,
                networks: vec!["10.20.0.0/16".into()],
                ports: vec!["22".into()],
            }],
            ..PolicySpec::default()
        };
        assert!(
            pushes::policy_message(&f.pool, GROUP)
                .await
                .unwrap()
                .is_none()
        );
        let p1 = inventory::set_group_policy(&f.pool, "lab", &policy)
            .await
            .unwrap();
        let p2 = inventory::set_group_policy(&f.pool, "lab", &policy)
            .await
            .unwrap();
        assert!(p1 > v2 && p2 > p1);
        let push = pushes::policy_message(&f.pool, GROUP)
            .await
            .unwrap()
            .expect("a policy");
        let message = push.message(MESSAGES_VERSION);
        assert!(matches!(&message, CoreMessage::Policy { version, .. } if *version == p2));
        message.validate().unwrap();
        // An agent that does not know `own_host` gets the rest.
        let own = PolicySpec {
            own_host: true,
            ..policy.clone()
        };
        inventory::set_group_policy(&f.pool, "lab", &own)
            .await
            .unwrap();
        let push = pushes::policy_message(&f.pool, GROUP)
            .await
            .unwrap()
            .expect("a policy");
        for (messages, sent) in [(OWN_HOST_SINCE, true), (OWN_HOST_SINCE - 1, false)] {
            let message = push.message(messages);
            assert!(message.since() <= messages);
            let CoreMessage::Policy { policy, .. } = message else {
                panic!("not a policy");
            };
            assert_eq!((policy.own_host, policy.allow.len()), (sent, 1));
        }
        let weak = PolicySpec {
            allow_short_names: true,
            ..policy.clone()
        };
        assert_eq!(
            inventory::set_group_policy(&f.pool, "lab", &weak)
                .await
                .unwrap_err()
                .code(),
            "CORE-E012"
        );

        // SSH trust: stable while unchanged, a new version once the host
        // key is certified.
        let ssh = SshAuthorities::new(
            SigningKey::generate().unwrap().0,
            SigningKey::generate().unwrap().0,
            30,
        )
        .unwrap();
        let trust = |m: CoreMessage| match m {
            CoreMessage::SshTrust {
                version,
                host_certificate,
                ..
            } => (version, host_certificate),
            _ => panic!("pas une confiance SSH"),
        };
        let (t1, cert) = trust(
            pushes::ssh_trust_message(&f.pool, &ssh, AGENT, GROUP, now())
                .await
                .unwrap(),
        );
        assert!(cert.is_none() && t1 > p2);
        let (t2, _) = trust(
            pushes::ssh_trust_message(&f.pool, &ssh, AGENT, GROUP, now())
                .await
                .unwrap(),
        );
        assert_eq!(t1, t2);
        let host = SigningKey::generate().unwrap().0.verifying_key();
        let certified = pushes::certify_host(&f.pool, &ssh, AGENT, GROUP, &host, now())
            .await
            .unwrap();
        assert!(certified.is_some());
        // Current: not again.
        assert!(
            pushes::certify_host(&f.pool, &ssh, AGENT, GROUP, &host, now())
                .await
                .unwrap()
                .is_none()
        );
        let message = pushes::ssh_trust_message(&f.pool, &ssh, AGENT, GROUP, now())
            .await
            .unwrap();
        message.validate().unwrap();
        let (t3, cert) = trust(message);
        assert!(t3 > t2);
        let blob = ostena_tunnel::control::host_certificate(&cert.unwrap()).unwrap();
        let parsed = ostena_ssh::cert::parse(&blob).unwrap();
        parsed.verify(&[ssh.host_ca_public()]).unwrap();
        assert_eq!(parsed.principals, ["bastion.lab"]);
        assert_eq!(audit_count(&f.pool, "ssh.host_certified").await, 1);
        // The host names of the group change: the certificate for the old
        // names is no longer pushed, and is replaced.
        inventory::set_group_host_names(&f.pool, "lab", &["bastion.lab".into(), "jump.lab".into()])
            .await
            .unwrap();
        let (t4, cert) = trust(
            pushes::ssh_trust_message(&f.pool, &ssh, AGENT, GROUP, now())
                .await
                .unwrap(),
        );
        assert!(cert.is_none() && t4 > t3);
        assert!(
            pushes::certify_host(&f.pool, &ssh, AGENT, GROUP, &host, now())
                .await
                .unwrap()
                .is_some()
        );
        let (t5, cert) = trust(
            pushes::ssh_trust_message(&f.pool, &ssh, AGENT, GROUP, now())
                .await
                .unwrap(),
        );
        assert!(t5 > t4);
        let blob = ostena_tunnel::control::host_certificate(&cert.unwrap()).unwrap();
        let mut principals = ostena_ssh::cert::parse(&blob).unwrap().principals;
        principals.sort_unstable();
        assert_eq!(principals, ["bastion.lab", "jump.lab"]);
        // The same names in another order: current.
        inventory::set_group_host_names(&f.pool, "lab", &["jump.lab".into(), "bastion.lab".into()])
            .await
            .unwrap();
        assert!(
            pushes::certify_host(&f.pool, &ssh, AGENT, GROUP, &host, now())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(audit_count(&f.pool, "ssh.host_certified").await, 2);
        // A group without SSH host names: the key is kept, not certified.
        let refused = pushes::certify_host(&f.pool, &ssh, OTHER_AGENT, OTHER_GROUP, &host, now())
            .await
            .unwrap_err();
        assert_eq!(refused.code, access::NO_HOST_NAME);
        assert_eq!(
            pushes::stored_host_key(&f.pool, OTHER_AGENT).await.unwrap(),
            Some(host)
        );
        f.db.drop_database().await;
    });
}

#[test]
fn administration_rules_and_dry_run() {
    block_on(async {
        let Some(f) = fixture("administration_rules_and_dry_run").await else {
            return;
        };
        let code = |r: Result<Uuid, ostena_core::CoreError>| r.unwrap_err().code();
        let key = SigningKey::generate().unwrap().0.verifying_key();
        assert_eq!(
            code(inventory::add_user(&f.pool, "alice", "Doublon").await),
            "CORE-E012"
        );
        assert_eq!(
            code(inventory::add_user(&f.pool, "Bob", "Bob").await),
            "CORE-E012"
        );
        assert_eq!(
            code(inventory::add_user(&f.pool, "bob", "").await),
            "CORE-E012"
        );
        assert_eq!(
            code(inventory::add_resource(&f.pool, "srv-lab01", "10.0.0.1", 22, "lab", &key).await),
            "CORE-E012"
        );
        assert_eq!(
            code(inventory::add_resource(&f.pool, "srv-x", "10.0.0.1", 22, "nowhere", &key).await),
            "CORE-E009"
        );
        assert_eq!(
            code(inventory::add_resource(&f.pool, "srv-x", "bad host", 22, "lab", &key).await),
            "CORE-E012"
        );
        assert_eq!(
            code(inventory::add_account(&f.pool, "srv-lab01", " root").await),
            "CORE-E012"
        );
        // A right ends, within 366 days, with sessions of 60 s to 12 h.
        for (until, max) in [
            (now(), 3600),
            (now() + 367 * 86_400, 3600),
            (now() + 3600, 59),
            (now() + 3600, 43_201),
        ] {
            assert_eq!(
                code(
                    inventory::grant_right(
                        &f.pool,
                        "alice",
                        "srv-lab01",
                        "backup",
                        until,
                        max,
                        Functions::NONE,
                        None
                    )
                    .await
                ),
                "CORE-E012",
                "{until} {max}"
            );
        }
        assert_eq!(
            code(
                inventory::grant_right(
                    &f.pool,
                    "nobody",
                    "srv-lab01",
                    "root",
                    now() + 60,
                    60,
                    Functions::NONE,
                    None
                )
                .await
            ),
            "CORE-E009"
        );
        assert_eq!(
            code(inventory::create_group(&f.pool, None, "lab", &[]).await),
            "CORE-E012"
        );
        inventory::set_group_host_names(&f.pool, "other", &["other.lab".into()])
            .await
            .unwrap();
        let groups = inventory::list_groups(&f.pool).await.unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1].ssh_host_names, ["other.lab"]);
        let resources = inventory::list_resources(&f.pool).await.unwrap();
        assert_eq!(resources[0].accounts, ["backup", "root"]);
        assert!(resources[0].host_key_pinned);
        assert_eq!(
            inventory::list_users(&f.pool).await.unwrap()[0].state,
            "active"
        );

        // The dry run writes nothing, not even to the audit chain.
        let records: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_record")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let allowed = access::check(&f.pool, "alice", "srv-lab01", "root", now())
            .await
            .unwrap();
        assert_eq!(allowed.max_session_secs, 3600);
        assert_eq!(allowed.group, GROUP);
        assert_eq!(
            access::check(&f.pool, "alice", "srv-lab01", "backup", now())
                .await
                .unwrap_err()
                .code,
            access::NO_RIGHT
        );
        assert_eq!(
            access::check(&f.pool, "zoe", "srv-lab01", "root", now())
                .await
                .unwrap_err()
                .code,
            access::USER_INACTIVE
        );
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_record")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(records, after);
        f.db.drop_database().await;
    });
}

/// The value of the UUID field `name` of `record`, if any.
fn uuid_field(record: &Record, name: &str) -> Option<Vec<u8>> {
    record
        .fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| match &f.value {
            ostena_audit::Value::Uuid(b) => b.to_vec(),
            other => panic!("{name} : {other:?}"),
        })
}

#[test]
fn access_rules_on_groups_allow_refuse_and_narrow() {
    use ostena_core::inventory::{NewRule, RuleEffect, RuleSubject, RuleTarget};
    use ostena_policy::Protocol;

    block_on(async {
        let Some(f) = fixture("access_rules_on_groups_allow_refuse_and_narrow").await else {
            return;
        };
        let backup = f.request("srv-lab01", "backup");
        let root = f.request("srv-lab01", "root");
        // No right on backup.
        assert_eq!(f.code(&backup).await, access::NO_RIGHT);
        // alice in the group ops, fed here as a source would.
        let ops = Uuid::random().unwrap();
        sqlx::query("INSERT INTO user_group (id, name) VALUES ($1::text::uuid, 'ops')")
            .bind(ops.to_string())
            .execute(&f.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO user_group_member (group_id, user_id, source)
             VALUES ($1::text::uuid, $2::text::uuid, 'local')",
        )
        .bind(ops.to_string())
        .bind(f.user.to_string())
        .execute(&f.pool)
        .await
        .unwrap();
        inventory::create_account_group(&f.pool, "lab-backup")
            .await
            .unwrap();
        assert!(
            inventory::add_account_group_member(&f.pool, "lab-backup", "srv-lab01", "backup")
                .await
                .unwrap()
        );
        let allow = inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::Group("ops"),
                target: RuleTarget::Group("lab-backup"),
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Allow {
                    functions: Functions::parse(&["transfer"]).unwrap(),
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        // Seen at once: the version of the policy changed.
        let issued = f.grant(&backup).await.unwrap();
        assert_eq!(
            issued.content.claims.rights,
            Rights::FILE_UPLOAD.with(Rights::FILE_DOWNLOAD)
        );
        assert_eq!(issued.content.claims.max_session_secs, 1800);
        let record = last_record(&f.pool, "access.ssh_granted").await;
        assert_eq!(
            uuid_field(&record, ostena_audit::field::RULE_ID),
            Some(allow.to_bytes().to_vec())
        );
        assert_eq!(uuid_field(&record, ostena_audit::field::RIGHT_ID), None);
        let rule_of_grant: Option<String> = sqlx::query_scalar(
            "SELECT rule_id::text FROM access_grant WHERE jti = $1 AND right_id IS NULL",
        )
        .bind(&issued.content.jti.to_bytes()[..])
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(rule_of_grant, Some(allow.to_string()));
        assert!(f.open(&issued.grant).await.is_ok());

        // Transfers taken away from alice on backup: the access stays,
        // narrowed, and the refusal is named.
        let narrow = inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "backup",
                },
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::DenyFunctions(Functions::parse(&["transfer"]).unwrap()),
                valid_until: None,
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        let issued = f.grant(&backup).await.unwrap();
        assert_eq!(issued.content.claims.rights, Rights::NONE);
        let record = last_record(&f.pool, "access.ssh_granted").await;
        assert_eq!(
            uuid_field(&record, ostena_audit::field::RESTRICTED_BY),
            Some(narrow.to_bytes().to_vec())
        );

        // A refusal of the group on root wins over the right of alice.
        let deny = inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::Group("ops"),
                target: RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "root",
                },
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Deny,
                valid_until: None,
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(f.code(&root).await, access::POLICY_DENIED);
        // Revoked: the right applies again, at once.
        inventory::revoke_rule(&f.pool, deny).await.unwrap();
        inventory::revoke_rule(&f.pool, deny).await.unwrap();
        assert!(f.grant(&root).await.is_ok());
        assert!(matches!(
            inventory::revoke_rule(&f.pool, Uuid::from_bytes([9; 16])).await,
            Err(ostena_core::CoreError::NotFound(_))
        ));

        // backup out of the group: refused again.
        assert!(
            inventory::remove_account_group_member(&f.pool, "lab-backup", "srv-lab01", "backup")
                .await
                .unwrap()
        );
        assert!(
            !inventory::remove_account_group_member(&f.pool, "lab-backup", "srv-lab01", "backup")
                .await
                .unwrap()
        );
        assert_eq!(f.code(&backup).await, access::NO_RIGHT);

        let rules = inventory::list_rules(&f.pool).await.unwrap();
        assert_eq!(rules.len(), 3);
        let listed = rules.iter().find(|r| r.id == deny).unwrap();
        assert!(listed.revoked);
        assert_eq!(listed.subject, "group:ops");
        assert_eq!(listed.target, "root@srv-lab01");
        assert_eq!(
            inventory::list_account_groups(&f.pool).await.unwrap(),
            [("lab-backup".to_owned(), Vec::<String>::new())]
        );
        for (event, count) in [
            ("access_rule.created", 3),
            ("access_rule.revoked", 1),
            ("account_group.created", 1),
            ("account_group.member_added", 1),
            ("account_group.member_removed", 1),
        ] {
            assert_eq!(audit_count(&f.pool, event).await, count, "{event}");
        }
        // An allowing rule without an end, or on an unknown group.
        let mut endless = NewRule {
            subject: RuleSubject::Group("ops"),
            target: RuleTarget::Group("lab-backup"),
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: None,
            schedule: None,
            network: None,
            on_request: false,
        };
        assert!(inventory::create_rule(&f.pool, &endless).await.is_err());
        endless.valid_until = Some(now() + 60);
        endless.subject = RuleSubject::Group("nobody");
        assert!(matches!(
            inventory::create_rule(&f.pool, &endless).await,
            Err(ostena_core::CoreError::NotFound(_))
        ));
        f.db.drop_database().await;
    });
}

/// `hh:mm` of the UTC minute `minute` of the day, taken modulo one day.
fn hhmm(minute: i64) -> String {
    let m = minute.rem_euclid(1_440);
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// As [`hhmm`], for the end of a slot: midnight is written `24:00`.
fn slot_end(minute: i64) -> String {
    match hhmm(minute).as_str() {
        "00:00" => "24:00".into(),
        other => other.into(),
    }
}

/// Access windows (ADR-0031): a rule under a window open now allows, its
/// session ends with the window; under a closed window it is refused with
/// POL-E007, audited; the zone of the target moves the window.
#[test]
fn access_windows_bound_and_refuse() {
    use ostena_core::inventory::{NewRule, NewSchedule, RuleEffect, RuleSubject, RuleTarget};
    use ostena_policy::Protocol;
    use ostena_policy::schedule::parse_slot;

    block_on(async {
        let Some(f) = fixture("access_windows_bound_and_refuse").await else {
            return;
        };
        let backup = f.request("srv-lab01", "backup");
        assert_eq!(f.code(&backup).await, access::NO_RIGHT);
        let minute = i64::try_from(now() % 86_400 / 60).unwrap();
        // Open from a minute ago for ten minutes, every day, in UTC (a
        // range across midnight reads the same).
        let open =
            parse_slot(&format!("*/{}-{}", hhmm(minute - 1), slot_end(minute + 10))).unwrap();
        // Opens in an hour.
        let later = parse_slot(&format!(
            "*/{}-{}",
            hhmm(minute + 60),
            slot_end(minute + 120)
        ))
        .unwrap();
        for (name, slot, target_zone) in [("now", open, true), ("later", later, false)] {
            inventory::create_schedule(
                &f.pool,
                &NewSchedule {
                    name,
                    time_zone: "UTC",
                    target_zone,
                    slots: vec![slot],
                },
            )
            .await
            .unwrap();
        }
        let bad_zone = NewSchedule {
            name: "mars",
            time_zone: "Mars/Olympus",
            target_zone: false,
            slots: vec![open],
        };
        assert!(matches!(
            inventory::create_schedule(&f.pool, &bad_zone).await,
            Err(ostena_core::CoreError::Invalid(_))
        ));
        let rule = |schedule| NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource: "srv-lab01",
                account: "backup",
            },
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 3_600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 86_400),
            schedule: Some(schedule),
            network: None,
            on_request: false,
        };

        // Closed: refused; the reason, for the audit record, names the rule
        // and the version that decided.
        let closed = inventory::create_rule(&f.pool, &rule("later"))
            .await
            .unwrap();
        let refusal = f.grant(&backup).await.unwrap_err();
        assert_eq!(refusal.code, access::OUTSIDE_WINDOW);
        assert!(refusal.reason.starts_with("POL-E007"), "{}", refusal.reason);
        assert!(
            refusal.reason.contains(&closed.to_string()),
            "{}",
            refusal.reason
        );
        assert!(refusal.pdp_version.is_some());
        assert_eq!(
            access::label(refusal.code),
            "hors de la fenêtre horaire autorisée"
        );

        // Open: allowed, the session ends with the window (at most ten
        // minutes), and the record carries the end of the window.
        let open_rule = inventory::create_rule(&f.pool, &rule("now")).await.unwrap();
        let issued = f.grant(&backup).await.unwrap();
        let secs = issued.content.claims.max_session_secs;
        assert!((1..=600).contains(&secs), "{secs}");
        let record = last_record(&f.pool, "access.ssh_granted").await;
        assert_eq!(
            uuid_field(&record, ostena_audit::field::RULE_ID),
            Some(open_rule.to_bytes().to_vec())
        );
        assert!(
            record
                .fields
                .iter()
                .any(|x| x.name == ostena_audit::field::WINDOW_UNTIL)
        );

        // The zone of the target, fourteen hours ahead of UTC, replaces
        // the zone of the window that follows it: closed there.
        assert!(
            inventory::set_resource_time_zone(&f.pool, "srv-lab01", Some("Etc/GMT-14"))
                .await
                .unwrap()
        );
        assert!(
            !inventory::set_resource_time_zone(&f.pool, "srv-lab01", Some("Etc/GMT-14"))
                .await
                .unwrap()
        );
        assert_eq!(f.code(&backup).await, access::OUTSIDE_WINDOW);
        assert!(matches!(
            inventory::set_resource_time_zone(&f.pool, "srv-lab01", Some("Nowhere/City")).await,
            Err(ostena_core::CoreError::Invalid(_))
        ));
        inventory::set_resource_time_zone(&f.pool, "srv-lab01", None)
            .await
            .unwrap();
        assert!(f.grant(&backup).await.is_ok());

        // A refusal never has a window.
        let mut deny = rule("now");
        deny.effect = RuleEffect::Deny;
        assert!(matches!(
            inventory::create_rule(&f.pool, &deny).await,
            Err(ostena_core::CoreError::Invalid(_))
        ));
        let mut unknown = rule("nowhere");
        unknown.valid_until = Some(now() + 60);
        assert!(matches!(
            inventory::create_rule(&f.pool, &unknown).await,
            Err(ostena_core::CoreError::NotFound(_))
        ));

        let schedules = inventory::list_schedules(&f.pool).await.unwrap();
        assert_eq!(schedules.len(), 2);
        assert_eq!(schedules[0].name, "later");
        assert!(schedules[1].target_zone);
        let rules = inventory::list_rules(&f.pool).await.unwrap();
        assert!(rules.iter().any(|r| r.schedule.as_deref() == Some("later")));
        for (event, count) in [
            ("access_schedule.created", 2),
            ("resource.time_zone_set", 2),
            ("access_rule.created", 2),
        ] {
            assert_eq!(audit_count(&f.pool, event).await, count, "{event}");
        }
        f.db.drop_database().await;
    });
}

/// Networks of origin (ADR-0064): a rule that names one allows from there
/// only; the session is decided again from where its access was asked, an
/// address that is gone when the session is closed.
#[test]
fn an_access_bound_to_a_network_is_refused_from_elsewhere() {
    use ostena_core::deadlines;
    use ostena_core::inventory::{NewNetwork, NewRule, RuleEffect, RuleSubject, RuleTarget};
    use ostena_policy::{Prefix, Protocol};

    block_on(async {
        let Some(f) = fixture("an_access_bound_to_a_network").await else {
            return;
        };
        let network = |name, prefixes: &[&str]| NewNetwork {
            name,
            prefixes: prefixes.iter().map(|p| Prefix::parse(p).unwrap()).collect(),
        };
        for (name, prefixes) in [
            ("siege", &["192.0.2.0/24", "2001:db8::/32"][..]),
            ("astreinte", &["10.99.0.0/16"]),
        ] {
            inventory::create_network(&f.pool, &network(name, prefixes))
                .await
                .unwrap();
        }
        assert!(matches!(
            inventory::create_network(&f.pool, &network("siege", &["10.0.0.0/8"])).await,
            Err(ostena_core::CoreError::Exists(_))
        ));
        let rule = |network| NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource: "srv-lab01",
                account: "backup",
            },
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 3_600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 86_400),
            schedule: None,
            network: Some(network),
            on_request: false,
        };
        assert!(matches!(
            inventory::create_rule(&f.pool, &rule("nowhere")).await,
            Err(ostena_core::CoreError::NotFound(_))
        ));
        let bound = inventory::create_rule(&f.pool, &rule("siege"))
            .await
            .unwrap();
        let record = last_record(&f.pool, "access_rule.created").await;
        assert_eq!(
            record.field(ostena_audit::field::NETWORK),
            Some(&ostena_audit::Value::Text("siege".into()))
        );
        let listed = inventory::list_rules(&f.pool).await.unwrap();
        assert_eq!(listed[0].network.as_deref(), Some("siege"));
        let networks = inventory::list_networks(&f.pool).await.unwrap();
        assert_eq!(networks.len(), 2);
        assert_eq!(networks[1].prefixes, ["192.0.2.0/24", "2001:db8::/32"]);

        // From elsewhere, or from nowhere known: refused, and it says which
        // rule and why.
        let mut elsewhere = f.request("srv-lab01", "backup");
        for address in ["198.51.100.7:50022", "[2001:db9::1]:50022", "", "bastion"] {
            elsewhere.client_address = address.into();
            let refusal = f.grant(&elsewhere).await.unwrap_err();
            assert_eq!(refusal.code, access::OUTSIDE_NETWORK, "{address}");
            assert!(refusal.reason.contains(&bound.to_string()));
            assert!(refusal.pdp_version.is_some());
        }
        assert_eq!(
            access::label(access::OUTSIDE_NETWORK),
            "hors du réseau autorisé pour cet accès"
        );
        // An access bound to nothing is as before.
        let mut root = f.request("srv-lab01", "root");
        root.client_address = "198.51.100.7:50022".into();
        f.grant(&root).await.unwrap();

        // From there: allowed, by its IPv6 address or by an IPv4 one written
        // in IPv6 too.
        let mut here = f.request("srv-lab01", "backup");
        for address in ["[2001:db8::7]:50022", "[::ffff:192.0.2.7]:50022"] {
            here.client_address = address.into();
            f.grant(&here).await.unwrap();
        }
        let issued = f.grant(&f.request("srv-lab01", "backup")).await.unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        let kept = async || -> Option<String> {
            sqlx::query_scalar(
                "SELECT host(g.client_addr) FROM access_grant g JOIN access_session s ON s.jti = g.jti",
            )
            .fetch_one(&f.pool)
            .await
            .unwrap()
        };
        assert_eq!(kept().await.as_deref(), Some("192.0.2.7"));
        f.policies.reload(&f.pool, now()).await.unwrap();
        let again = async || {
            deadlines::reevaluate(&f.pool, &f.policies, now(), |_| true)
                .await
                .unwrap()
        };
        assert!(again().await.is_empty());

        // The rule replaced by one bound to another network: the session in
        // progress is refused, from where it was asked.
        inventory::create_rule(&f.pool, &rule("astreinte"))
            .await
            .unwrap();
        inventory::revoke_rule(&f.pool, bound).await.unwrap();
        f.policies.reload(&f.pool, now()).await.unwrap();
        assert_eq!(again().await.len(), 1);
        let (refused, code): (bool, Option<String>) =
            sqlx::query_as("SELECT deadline_refused, deadline_code FROM access_session")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!((refused, code.as_deref()), (true, Some("POL-E001")));

        // Closed: the address is gone.
        access::close_session(&f.pool, AGENT, opened.session, ended(1, 2, None))
            .await
            .unwrap();
        assert_eq!(kept().await, None);
        assert_eq!(audit_count(&f.pool, "source_network.created").await, 2);
        // Neither changed nor deleted: the history of the rights stays true.
        let mut deny = rule("siege");
        deny.effect = RuleEffect::Deny;
        assert!(matches!(
            inventory::create_rule(&f.pool, &deny).await,
            Err(ostena_core::CoreError::Invalid(_))
        ));
        f.db.drop_database().await;
    });
}

/// An RDP access of the portal (ADR-0019): a resource with RDP settings and
/// no SSH key, an access rule for RDP, a grant with the size of the
/// desktop, and the session parameters the Windows agent reads; never a
/// secret.
#[test]
fn an_rdp_access_of_the_portal_carries_the_rdp_parameters() {
    use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, ResourceRdp};
    use ostena_common::api::web::{AccessChannel, Desktop};
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget,
    };
    use ostena_tunnel::control::RdpTargetParams;

    block_on(async {
        let Some(f) = fixture("an_rdp_access_of_the_portal_carries_the_rdp_parameters").await
        else {
            return;
        };
        let fingerprint = "ab".repeat(32);
        let rdp = RdpSettings::of(&ResourceRdp {
            port: 3389,
            target_name: Some("win-lab01.corp.example".into()),
            certificate_sha256: Some(fingerprint.clone()),
            mode: RdpMode::RestrictedAdmin,
        })
        .unwrap();
        inventory::add_resource_by(
            &f.pool,
            Admin::Database,
            &NewTarget {
                name: "win-lab01",
                host: "10.20.0.9",
                port: 22,
                group: "lab",
                ssh_host_key: None,
                rdp: Some(&rdp),
                web: None,
                vnc: None,
            },
        )
        .await
        .unwrap();
        // Neither SSH key nor RDP: refused.
        assert!(
            inventory::add_resource_by(
                &f.pool,
                Admin::Database,
                &NewTarget {
                    name: "bare",
                    host: "10.20.0.10",
                    port: 22,
                    group: "lab",
                    ssh_host_key: None,
                    rdp: None,
                    web: None,
                    vnc: None,
                },
            )
            .await
            .is_err()
        );
        inventory::add_account(&f.pool, "win-lab01", r"CORP\adm")
            .await
            .unwrap();
        let listed = inventory::list_resources(&f.pool).await.unwrap();
        let win = listed.iter().find(|r| r.name == "win-lab01").unwrap();
        assert!(!win.host_key_pinned);
        assert_eq!(
            win.rdp.as_ref().unwrap().certificate_sha256.as_deref(),
            Some(fingerprint.as_str())
        );
        let text = |record: &Record, name: &str| match record.field(name) {
            Some(ostena_audit::Value::Text(t)) => t.clone(),
            other => panic!("{name} : {other:?}"),
        };
        let record = last_record(&f.pool, "resource.created").await;
        assert_eq!(text(&record, "rdp_mode"), "restricted_admin");
        assert_eq!(text(&record, "rdp_target_name"), "win-lab01.corp.example");

        let request = |resource: &str, protocol, desktop| access::WebRequest {
            subject: f.user,
            login_session: f.login,
            account: r"CORP\adm".into(),
            resource: resource.into(),
            protocol,
            desktop,
            channel: AccessChannel::Web,
            client_address: "192.0.2.7:443".into(),
        };
        let desktop = Some(Desktop {
            width: 1280,
            height: 720,
        });
        let web_grant = |r: access::WebRequest| {
            let f = &f;
            async move {
                access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &r,
                    |_| Some(AGENT),
                    now(),
                )
                .await
            }
        };
        // No rule for RDP yet.
        let refused = web_grant(request("win-lab01", AccessProtocol::Rdp, desktop))
            .await
            .unwrap_err();
        assert_eq!(refused.code, "ACC-E006");
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "win-lab01",
                    account: r"CORP\adm",
                },
                protocols: vec![ostena_policy::Protocol::Rdp],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        // RDP on a resource without RDP settings; SSH on a resource without
        // SSH key; RDP without the size of the desktop.
        let mut no_rdp = request("srv-lab01", AccessProtocol::Rdp, desktop);
        no_rdp.account = "root".into();
        assert_eq!(web_grant(no_rdp).await.unwrap_err().code, "INV-E006");
        assert_eq!(
            web_grant(request("win-lab01", AccessProtocol::Ssh, None))
                .await
                .unwrap_err()
                .code,
            "INV-E004"
        );
        assert!(
            web_grant(request("win-lab01", AccessProtocol::Rdp, None))
                .await
                .is_err()
        );

        let issued = web_grant(request("win-lab01", AccessProtocol::Rdp, desktop))
            .await
            .unwrap();
        assert_eq!(issued.content.claims.protocol, Protocol::Rdp);
        let (protocol, width, height): (String, Option<i32>, Option<i32>) = sqlx::query_as(
            "SELECT protocol, desktop_width, desktop_height FROM access_grant WHERE jti = $1",
        )
        .bind(&issued.content.jti.to_bytes()[..])
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            (protocol.as_str(), width, height),
            ("rdp", Some(1280), Some(720))
        );
        let granted = last_record(&f.pool, "access.web_granted").await;
        assert_eq!(text(&granted, "protocol"), "rdp");

        access::present_web_grant(
            &f.pool,
            &f.authority,
            &access::Presenter {
                subject: f.user,
                login_session: f.login,
                client_address: "192.0.2.7:443",
            },
            &issued.grant,
            false,
            now(),
        )
        .await
        .unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        opened.params.validate().unwrap();
        let CoreMessage::SessionParams {
            protocol,
            host,
            port,
            max_session_secs,
            account,
            target_p256_public,
            rdp,
            ..
        } = &opened.params
        else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(*protocol, SessionProtocol::Rdp);
        assert_eq!((host.as_str(), *port), ("10.20.0.9", 3389));
        assert!(*max_session_secs <= 1800);
        assert_eq!((account, target_p256_public), (&None, &None));
        let rdp: RdpTargetParams = serde_json::from_value(rdp.clone().unwrap()).unwrap();
        assert_eq!(
            rdp,
            RdpTargetParams {
                account: r"CORP\adm".into(),
                target_name: Some("win-lab01.corp.example".into()),
                certificate_sha256: Some(fingerprint),
                mode: RdpMode::RestrictedAdmin,
                width: 1280,
                height: 720,
                farm: None,
                laps: false,
                remote_app: None,
                target_ends_sessions: false,
            }
        );
        let record = last_record(&f.pool, "access.session_opened").await;
        assert_eq!(text(&record, "protocol"), "rdp");
        // The browser session param is not sent for the gateway.
        let CoreMessage::SessionParams { login_session, .. } = &opened.params else {
            unreachable!()
        };
        assert_eq!(login_session, &None);

        // The direct door of the native server (ADR-0028): RDP only, no
        // desktop; opened without presentation on the gateway, with the
        // login session for the agent to check the binding.
        let direct = |protocol, desktop| access::WebRequest {
            channel: AccessChannel::RdpDirect,
            ..request("win-lab01", protocol, desktop)
        };
        assert!(
            web_grant(direct(AccessProtocol::Rdp, desktop))
                .await
                .is_err()
        );
        assert!(web_grant(direct(AccessProtocol::Ssh, None)).await.is_err());
        let issued = web_grant(direct(AccessProtocol::Rdp, None)).await.unwrap();
        let (channel, width): (String, Option<i32>) =
            sqlx::query_as("SELECT channel, desktop_width FROM access_grant WHERE jti = $1")
                .bind(&issued.content.jti.to_bytes()[..])
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!((channel.as_str(), width), ("rdp-direct", None));
        let granted = last_record(&f.pool, "access.native_granted").await;
        assert_eq!(text(&granted, "door"), "rdp-direct");
        let opened = f.open(&issued.grant).await.unwrap();
        opened.params.validate().unwrap();
        let CoreMessage::SessionParams {
            rdp, login_session, ..
        } = &opened.params
        else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(login_session.as_deref(), Some(f.login.to_string().as_str()));
        let rdp: RdpTargetParams = serde_json::from_value(rdp.clone().unwrap()).unwrap();
        assert_eq!((rdp.width, rdp.height), (0, 0));
        // Used once.
        assert_eq!(f.open(&issued.grant).await.unwrap_err().code, "GRT-E010");

        // A signed `.rdp` file (ADR-0028, section 3): refused without
        // `[core.rdp_files]`; issued with it, for the direct door of the
        // group's DNS name, its grant living `ttl_secs`.
        let file_request = access::WebRequest {
            channel: AccessChannel::RdpFile,
            ..request("win-lab01", AccessProtocol::Rdp, None)
        };
        assert_eq!(
            web_grant(file_request.clone()).await.unwrap_err().code,
            "ACC-E011"
        );
        let pki = ostena_crypto::pki::testing::TestPki::new("files").unwrap();
        let (chain, key) = pki.rdp_publisher().unwrap();
        let files = ostena_core::rdp_file::RdpFiles {
            publisher: Some(
                ostena_crypto::rdp_file::Publisher::from_pem(
                    chain.as_bytes(),
                    &key,
                    ostena_crypto::rdp_file::Algorithm::EcdsaP256,
                )
                .unwrap(),
            ),
            ttl_secs: 120,
            direct_port: 3390,
            gateway_port: None,
        };
        let portal_grant = |r: access::WebRequest| {
            let f = &f;
            let files = &files;
            async move {
                access::portal_grant(
                    &f.pool,
                    (&f.policies, &f.authority, Some(files)),
                    &r,
                    |_| Some(AGENT),
                    now(),
                )
                .await
            }
        };
        let mut with_desktop = file_request.clone();
        with_desktop.desktop = desktop;
        assert!(portal_grant(with_desktop).await.is_err());
        let issued = portal_grant(file_request.clone()).await.unwrap();
        assert_eq!(issued.content.expires_at - issued.content.issued_at, 120);
        let file = issued.rdp_file.clone().unwrap();
        assert!(
            file.contains("full address:s:bastion.lab:3390\r\n"),
            "{file}"
        );
        assert!(
            file.contains("username:s:CORP\\adm#win-lab01\r\n"),
            "{file}"
        );
        assert!(file.contains("\r\nsignature:s:"), "{file}");
        assert!(!file.contains(&issued.grant));
        let channel: String = sqlx::query_scalar("SELECT channel FROM access_grant WHERE jti = $1")
            .bind(&issued.content.jti.to_bytes()[..])
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(channel, "rdp-file");
        let granted = last_record(&f.pool, "access.native_granted").await;
        assert_eq!(text(&granted, "door"), "rdp-file");
        let record = last_record(&f.pool, "access.rdp_file_issued").await;
        assert_eq!(text(&record, "rdp_file_mode"), "direct");
        assert_eq!(text(&record, "signature_algorithm"), "ecdsa-p256-sha256");
        assert_eq!(text(&record, "door"), "rdp-file");
        // Opened on the direct door like a grant of `rdp-direct`.
        let opened = f.open(&issued.grant).await.unwrap();
        let CoreMessage::SessionParams { login_session, .. } = &opened.params else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(login_session.as_deref(), Some(f.login.to_string().as_str()));

        // The RD Gateway mode (PR 9b): the grant goes into the file, as
        // the cookie of the tunnel; nothing to type.
        let gateway_files = ostena_core::rdp_file::RdpFiles {
            publisher: None,
            ttl_secs: 60,
            direct_port: 3390,
            gateway_port: Some(8443),
        };
        let issued = access::portal_grant(
            &f.pool,
            (&f.policies, &f.authority, Some(&gateway_files)),
            &file_request,
            |_| Some(AGENT),
            now(),
        )
        .await
        .unwrap();
        let file = issued.rdp_file.clone().unwrap();
        assert!(file.contains("full address:s:bastion.lab\r\n"), "{file}");
        assert!(
            file.contains("gatewayhostname:s:bastion.lab:8443\r\n"),
            "{file}"
        );
        assert!(
            file.contains(&format!("gatewayaccesstoken:s:{}\r\n", issued.grant)),
            "{file}"
        );
        assert!(!file.contains("username:"), "{file}");
        let record = last_record(&f.pool, "access.rdp_file_issued").await;
        assert_eq!(text(&record, "rdp_file_mode"), "gateway");
        assert_eq!(text(&record, "signature_algorithm"), "none");
        let opened = f.open(&issued.grant).await.unwrap();
        let CoreMessage::SessionParams { login_session, .. } = &opened.params else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(login_session.as_deref(), Some(f.login.to_string().as_str()));
        f.db.drop_database().await;
    });
}

const fn custody(vault: bool) -> Custody {
    if vault {
        Custody::Vault
    } else {
        Custody::Local
    }
}

/// A password kept by Windows LAPS (ADR-0049, section 1): the agent is told
/// for RDP, the journal says it, and settings LAPS cannot serve refuse the
/// session instead of falling back to the file of the gateway.
#[test]
fn a_password_of_laps_is_for_a_local_account_over_rdp() {
    use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, ResourceRdp};
    use ostena_common::api::web::{AccessChannel, Desktop};
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget,
    };

    block_on(async {
        let Some(f) = fixture("a_password_of_laps_is_for_a_local_account_over_rdp").await else {
            return;
        };
        let rdp = RdpSettings::of(&ResourceRdp {
            port: 3389,
            target_name: Some("win-lab01.corp.example".into()),
            certificate_sha256: Some("ab".repeat(32)),
            mode: RdpMode::RestrictedAdmin,
        })
        .unwrap();
        let target = NewTarget {
            name: "win-lab01",
            host: "10.20.0.9",
            port: 22,
            group: "lab",
            ssh_host_key: None,
            rdp: Some(&rdp),
            web: None,
            vnc: None,
        };
        inventory::add_resource_by(&f.pool, Admin::Database, &target)
            .await
            .unwrap();
        for account in [r"CORP\adm", "admin"] {
            inventory::add_account(&f.pool, "win-lab01", account)
                .await
                .unwrap();
        }
        let rule = NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource: "win-lab01",
                account: "admin",
            },
            protocols: vec![ostena_policy::Protocol::Rdp],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 1800,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 86_400),
            schedule: None,
            network: None,
            on_request: false,
        };
        inventory::create_rule(&f.pool, &rule).await.unwrap();

        let laps = |resource, account| {
            let by = Admin::Database;
            inventory::set_account_custody(&f.pool, by, resource, account, Custody::Laps)
        };
        assert!(laps("win-lab01", r"CORP\adm").await.is_err(), "a domain");
        assert!(laps("srv-lab01", "root").await.is_err(), "no RDP");
        assert!(laps("win-lab01", "admin").await.unwrap());
        assert!(!laps("win-lab01", "admin").await.unwrap(), "unchanged");
        let record = last_record(&f.pool, "target_account.custody_set").await;
        let kept = Some(&ostena_audit::Value::Text("laps".into()));
        assert_eq!(record.field("custody"), kept);
        let listed = inventory::list_resources(&f.pool).await.unwrap();
        let win = listed.iter().find(|r| r.name == "win-lab01").unwrap();
        assert_eq!(
            (&win.in_laps[..], win.at_vault.len()),
            (&["admin".to_owned()][..], 0)
        );

        let request = access::WebRequest {
            subject: f.user,
            login_session: f.login,
            account: "admin".into(),
            resource: "win-lab01".into(),
            protocol: AccessProtocol::Rdp,
            desktop: None,
            channel: AccessChannel::RdpDirect,
            client_address: "192.0.2.7:443".into(),
        };
        let grant = async |request: &access::WebRequest| {
            let agent = |_| Some(AGENT);
            access::web_grant(&f.pool, &f.policies, &f.authority, request, agent, now()).await
        };
        let issued = grant(&request).await.unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        opened.params.validate().unwrap();
        let CoreMessage::SessionParams { rdp, vault, .. } = &opened.params else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(
            (&rdp.as_ref().unwrap()["laps"], *vault),
            (&true.into(), false)
        );
        let record = last_record(&f.pool, "access.session_opened").await;
        assert_eq!(record.field("custody"), kept);

        // The settings changed since: refused at the request, and at the
        // opening of a grant issued before.
        let before = grant(&request).await.unwrap();
        let owner = f.db.owner_pool().await;
        sqlx::query("UPDATE resource SET rdp_mode = 'delegation' WHERE name = 'win-lab01'")
            .execute(&owner)
            .await
            .unwrap();
        for request in [
            request.clone(),
            access::WebRequest {
                channel: AccessChannel::Web,
                desktop: Some(Desktop {
                    width: 1280,
                    height: 720,
                }),
                ..request
            },
        ] {
            let refused = grant(&request).await.unwrap_err();
            assert_eq!(refused.code, access::LAPS_NOT_USABLE);
        }
        let refused = f.open(&before.grant).await.unwrap_err();
        assert_eq!(refused.code, access::LAPS_NOT_USABLE);

        // The schema goes back only without them.
        assert!(schema::revert(&owner, 51).await.is_err());
        let by = Admin::Database;
        let local = Custody::Local;
        inventory::set_account_custody(&f.pool, by, "win-lab01", "admin", local)
            .await
            .unwrap();
        assert_eq!(schema::revert(&owner, 51).await.unwrap(), [52]);
        owner.close().await;
        f.db.drop_database().await;
    });
}

/// The farm of an RDP resource (ADR-0042, section 7): its hosts are
/// declared like targets, audited, sent to the agent by both doors, and the
/// host a session was redirected to is in the record of its end.
#[test]
fn a_farm_is_declared_sent_to_the_agent_and_its_host_recorded() {
    use ostena_audit::Value;
    use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, ResourceRdp};
    use ostena_common::api::web::{AccessChannel, Desktop};
    use ostena_core::inventory::{
        Admin, FarmRemoval, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget,
        list_farms, remove_farm_member, set_farm_member, set_load_balance_info, set_remote_app,
    };
    use ostena_tunnel::control::{
        MAX_FARM_MEMBERS, RdpFarmMemberParams, RdpFarmParams, RdpRemoteAppParams,
    };

    block_on(async {
        let Some(f) = fixture("a_farm_is_declared_sent_to_the_agent_and_its_host_recorded").await
        else {
            return;
        };
        let (one, two) = ("ab".repeat(32), "cd".repeat(32));
        for (name, pin) in [("farm", Some(one.clone())), ("farm-pki", None)] {
            let rdp = RdpSettings::of(&ResourceRdp {
                port: 3389,
                target_name: Some(format!("{name}.corp.example")),
                certificate_sha256: pin,
                mode: RdpMode::RestrictedAdmin,
            })
            .unwrap();
            inventory::add_resource_by(
                &f.pool,
                Admin::Database,
                &NewTarget {
                    name,
                    host: "10.20.0.30",
                    port: 22,
                    group: "lab",
                    ssh_host_key: None,
                    rdp: Some(&rdp),
                    web: None,
                    vnc: None,
                },
            )
            .await
            .unwrap();
        }
        inventory::add_account(&f.pool, "farm", r"CORP\adm")
            .await
            .unwrap();
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "farm",
                    account: r"CORP\adm",
                },
                protocols: vec![ostena_policy::Protocol::Rdp],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        // The farm sent for a session opened by `channel`, and the session.
        let open = |channel: AccessChannel| {
            let f = &f;
            async move {
                let web = channel == AccessChannel::Web;
                let issued = access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &access::WebRequest {
                        subject: f.user,
                        login_session: f.login,
                        account: r"CORP\adm".into(),
                        resource: "farm".into(),
                        protocol: AccessProtocol::Rdp,
                        desktop: web.then_some(Desktop {
                            width: 1280,
                            height: 720,
                        }),
                        channel,
                        client_address: "192.0.2.7:443".into(),
                    },
                    |_| Some(AGENT),
                    now(),
                )
                .await
                .unwrap();
                if web {
                    access::present_web_grant(
                        &f.pool,
                        &f.authority,
                        &access::Presenter {
                            subject: f.user,
                            login_session: f.login,
                            client_address: "192.0.2.7:443",
                        },
                        &issued.grant,
                        false,
                        now(),
                    )
                    .await
                    .unwrap();
                }
                let opened = f.open(&issued.grant).await.unwrap();
                opened.params.validate().unwrap();
                let CoreMessage::SessionParams { rdp: Some(rdp), .. } = &opened.params else {
                    panic!("pas des paramètres RDP");
                };
                (rdp.clone(), opened.session)
            }
        };
        // Without a farm, the field is not even there: an agent of before
        // the farms still serves the resource.
        let (rdp, _) = open(AccessChannel::Web).await;
        assert!(rdp.get("farm").is_none(), "{rdp}");

        // What is refused, and changes nothing.
        let add = |resource: &'static str, member: &'static str, pin: Option<String>| {
            let f = &f;
            async move {
                set_farm_member(
                    &f.pool,
                    Admin::Database,
                    resource,
                    member,
                    pin.as_deref(),
                    false,
                )
                .await
            }
        };
        for (resource, member, pin, code) in [
            (
                "nowhere",
                "rdsh1.corp.example",
                Some(one.clone()),
                "CORE-E009",
            ),
            // Not served by RDP.
            (
                "srv-lab01",
                "rdsh1.corp.example",
                Some(one.clone()),
                "CORE-E012",
            ),
            // The scope control, as for a target.
            ("farm", "169.254.169.254", Some(one.clone()), "CORE-E012"),
            ("farm", "localhost", Some(one.clone()), "CORE-E012"),
            (
                "farm",
                "rdsh_1.corp.example",
                Some(one.clone()),
                "CORE-E012",
            ),
            // Pinned: no member without fingerprint, nor a wrong one.
            ("farm", "rdsh1.corp.example", None, "CORE-E012"),
            (
                "farm",
                "rdsh1.corp.example",
                Some("AB".repeat(32)),
                "CORE-E012",
            ),
        ] {
            let e = add(resource, member, pin).await.unwrap_err();
            assert_eq!(e.code(), code, "{resource} {member}: {e}");
        }
        assert_eq!(
            set_load_balance_info(&f.pool, Admin::Database, "farm", Some("tsv://x"))
                .await
                .unwrap_err()
                .code(),
            "CORE-E012",
            "sans membre"
        );
        assert_eq!(list_farms(&f.pool, None).await.unwrap(), []);
        assert_eq!(audit_count(&f.pool, "rdp_farm.member_set").await, 0);

        // Declared: normalised, once, audited.
        assert!(
            add("farm", "RDSH2.corp.example.", Some(two.clone()))
                .await
                .unwrap()
        );
        assert!(
            add("farm", "rdsh1.corp.example", Some(two.clone()))
                .await
                .unwrap()
        );
        assert!(
            add("farm", "rdsh2.CORP.example", Some(two.clone()))
                .await
                .is_err()
        );
        // PKI: the name is enough.
        assert!(add("farm-pki", "rdsh1.corp.example", None).await.unwrap());
        let record = last_record(&f.pool, "rdp_farm.member_set").await;
        assert_eq!(
            record.field("resource"),
            Some(&Value::Text("farm-pki".into()))
        );
        assert_eq!(record.field("certificate_sha256"), None);
        // A new certificate, said explicitly.
        let replace = |pin: Option<String>| {
            let f = &f;
            async move {
                set_farm_member(
                    &f.pool,
                    Admin::Database,
                    "farm",
                    "rdsh1.corp.example",
                    pin.as_deref(),
                    true,
                )
                .await
            }
        };
        assert!(replace(None).await.is_err());
        assert!(replace(Some(one.clone())).await.unwrap());
        assert!(!replace(Some(one.clone())).await.unwrap());
        assert!(
            set_farm_member(
                &f.pool,
                Admin::Database,
                "farm",
                "rdsh9.corp.example",
                Some(&one),
                true
            )
            .await
            .is_err()
        );
        let record = last_record(&f.pool, "rdp_farm.member_set").await;
        assert_eq!(
            (
                record.field("farm_member"),
                record.field("certificate_sha256")
            ),
            (
                Some(&Value::Text("rdsh1.corp.example".into())),
                Some(&Value::Bytes(vec![0xab; 32]))
            )
        );
        assert_eq!(audit_count(&f.pool, "rdp_farm.member_set").await, 4);
        let info = "tsv://MS Terminal Services Plugin.1.Admins";
        assert!(
            set_load_balance_info(&f.pool, Admin::Database, "farm", Some(info))
                .await
                .unwrap()
        );
        assert!(
            !set_load_balance_info(&f.pool, Admin::Database, "farm", Some(info))
                .await
                .unwrap()
        );
        let record = last_record(&f.pool, "rdp_farm.load_balance_info_set").await;
        assert_eq!(
            record.field("load_balance_info"),
            Some(&Value::Text(info.into()))
        );
        let farms = list_farms(&f.pool, Some("farm")).await.unwrap();
        assert_eq!(farms.len(), 1);
        assert_eq!((farms[0].port, farms[0].members.len()), (3389, 2));
        assert!(list_farms(&f.pool, Some("nowhere")).await.is_err());

        // Sent by both doors, with each fingerprint.
        let member = |name: &str, pin: &str| RdpFarmMemberParams {
            name: name.into(),
            certificate_sha256: Some(pin.into()),
        };
        let expected = RdpFarmParams {
            members: vec![
                member("rdsh1.corp.example", &one),
                member("rdsh2.corp.example", &two),
            ],
            load_balance_info: Some(info.into()),
        };
        let mut sessions = Vec::new();
        for channel in [
            AccessChannel::Web,
            AccessChannel::RdpDirect,
            AccessChannel::Web,
            AccessChannel::Web,
        ] {
            let (rdp, session) = open(channel).await;
            let farm: RdpFarmParams = serde_json::from_value(rdp["farm"].clone()).unwrap();
            assert_eq!(farm, expected, "{channel:?}");
            sessions.push(session);
        }

        // An application instead of the desktop (ADR-0048), in both doors.
        let app = |program: &str, arguments: Option<&str>| RdpRemoteAppParams {
            program: program.into(),
            arguments: arguments.map(Into::into),
        };
        let mmc = app("||mmc", Some("/s"));
        for (resource, app, code) in [
            ("srv-lab01", &mmc, "CORE-E012"),
            ("nowhere", &mmc, "CORE-E009"),
            ("farm", &app(" ", None), "CORE-E012"),
        ] {
            let refused = set_remote_app(&f.pool, resource, Some(app)).await;
            assert_eq!(refused.unwrap_err().code(), code, "{resource}");
        }
        assert!(set_remote_app(&f.pool, "farm", Some(&mmc)).await.unwrap());
        assert!(!set_remote_app(&f.pool, "farm", Some(&mmc)).await.unwrap());
        let program = Some(Value::Text("||mmc".into()));
        let record = last_record(&f.pool, "resource.remote_app_set").await;
        assert_eq!(record.field("remote_app"), program.as_ref());
        for channel in [AccessChannel::Web, AccessChannel::RdpDirect] {
            let (rdp, _) = open(channel).await;
            let sent: RdpRemoteAppParams =
                serde_json::from_value(rdp["remote_app"].clone()).unwrap();
            assert_eq!(sent, mmc, "{channel:?}");
            let record = last_record(&f.pool, "access.session_opened").await;
            assert_eq!(record.field("remote_app"), program.as_ref());
        }
        let owner = f.db.owner_pool().await;
        assert!(schema::revert(&owner, 52).await.is_err(), "never a desktop");
        // Those after it went back.
        schema::migrate(&owner).await.unwrap();
        owner.close().await;
        assert!(set_remote_app(&f.pool, "farm", None).await.unwrap());
        let record = last_record(&f.pool, "resource.remote_app_set").await;
        assert_eq!(record.field("remote_app"), None);
        let (rdp, _) = open(AccessChannel::Web).await;
        assert!(rdp.get("remote_app").is_none(), "{rdp}");

        // The end of a session names its host, and whether it is declared.
        let closed = |session, host: Option<&'static str>| {
            let f = &f;
            async move {
                access::close_session(&f.pool, AGENT, session, ended(1, 2, host))
                    .await
                    .unwrap()
                    .unwrap();
                let record = last_record(&f.pool, "access.session_closed").await;
                (
                    record.field("redirected_to").cloned(),
                    record.field("redirected_to_declared").cloned(),
                )
            }
        };
        let said =
            |host: &str, declared| (Some(Value::Text(host.into())), Some(Value::Bool(declared)));
        assert_eq!(
            closed(sessions[0], Some("rdsh2.corp.example")).await,
            said("rdsh2.corp.example", true)
        );
        assert_eq!(closed(sessions[1], None).await, (None, None));
        assert_eq!(
            closed(sessions[2], Some("evil.example")).await,
            said("evil.example", false)
        );

        // Removed while a session is open on it: said undeclared at its end.
        assert_eq!(
            remove_farm_member(&f.pool, Admin::Database, "farm", "rdsh9.corp.example")
                .await
                .unwrap(),
            FarmRemoval::Absent
        );
        assert_eq!(
            remove_farm_member(&f.pool, Admin::Database, "farm", "RDSH2.corp.example")
                .await
                .unwrap(),
            FarmRemoval::Removed
        );
        assert_eq!(
            closed(sessions[3], Some("rdsh2.corp.example")).await,
            said("rdsh2.corp.example", false)
        );
        // The last one takes the load balancing information with it.
        assert_eq!(
            remove_farm_member(&f.pool, Admin::Database, "farm", "rdsh1.corp.example")
                .await
                .unwrap(),
            FarmRemoval::Last
        );
        assert_eq!(audit_count(&f.pool, "rdp_farm.member_removed").await, 2);
        let record = last_record(&f.pool, "rdp_farm.load_balance_info_set").await;
        assert_eq!(record.field("load_balance_info"), None);
        assert_eq!(list_farms(&f.pool, Some("farm")).await.unwrap(), []);
        let (rdp, _) = open(AccessChannel::Web).await;
        assert!(rdp.get("farm").is_none(), "{rdp}");

        // At most 64 hosts, also when two are declared at once.
        for n in 0..MAX_FARM_MEMBERS - 1 {
            set_farm_member(
                &f.pool,
                Admin::Database,
                "farm",
                &format!("h{n}.corp.example"),
                Some(&one),
                false,
            )
            .await
            .unwrap();
        }
        let (a, b) = tokio::join!(
            set_farm_member(
                &f.pool,
                Admin::Database,
                "farm",
                "a.corp.example",
                Some(&one),
                false
            ),
            set_farm_member(
                &f.pool,
                Admin::Database,
                "farm",
                "b.corp.example",
                Some(&one),
                false
            ),
        );
        assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);
        f.db.drop_database().await;
    });
}

/// ADR-0049, section 3: the user signs in to Entra ID, in the portal only,
/// and the target ends the sessions itself.
#[test]
fn a_machine_of_entra_id_opens_in_the_portal_only() {
    use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, ResourceRdp};
    use ostena_common::api::web::AccessChannel;
    use ostena_core::inventory::{
        Admin, Custody, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget,
        set_account_custody, set_farm_member, set_target_ends_sessions,
    };

    block_on(async {
        let Some(f) = fixture("a_machine_of_entra_id_opens_in_the_portal_only").await else {
            return;
        };
        let settings = |target_name: Option<&str>| {
            RdpSettings::of(&ResourceRdp {
                port: 3389,
                target_name: target_name.map(str::to_owned),
                certificate_sha256: Some("ab".repeat(32)),
                mode: RdpMode::Entra,
            })
        };
        // Entra ID knows the machine by its name.
        assert_eq!(settings(None).unwrap_err().code(), "CORE-E012");
        let rdp = settings(Some("pc7.corp.example")).unwrap();
        inventory::add_resource_by(
            &f.pool,
            Admin::Database,
            &NewTarget {
                name: "pc7",
                host: "10.20.0.47",
                port: 22,
                group: "lab",
                ssh_host_key: None,
                rdp: Some(&rdp),
                web: None,
                vnc: None,
            },
        )
        .await
        .unwrap();
        for account in ["Admin", "CORP\\alice", "@corp.example", "a@b@c"] {
            let refused = inventory::add_account(&f.pool, "pc7", account).await;
            assert_eq!(refused.unwrap_err().code(), "CORE-E012", "{account}");
        }
        let account = "alice@corp.example";
        inventory::add_account(&f.pool, "pc7", account)
            .await
            .unwrap();
        for custody in [Custody::Vault, Custody::Laps] {
            let by = Admin::Database;
            let refused = set_account_custody(&f.pool, by, "pc7", account, custody).await;
            assert_eq!(refused.unwrap_err().code(), "CORE-E012", "{custody:?}");
        }
        let fingerprint = "cd".repeat(32);
        let farm = set_farm_member(
            &f.pool,
            Admin::Database,
            "pc7",
            "sh1.corp.example",
            Some(&fingerprint),
            false,
        )
        .await;
        assert_eq!(farm.unwrap_err().code(), "CORE-E012");
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "pc7",
                    account,
                },
                protocols: vec![ostena_policy::Protocol::Rdp],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        let grant = |channel: AccessChannel| {
            let f = &f;
            async move {
                access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &access::WebRequest {
                        subject: f.user,
                        login_session: f.login,
                        account: account.into(),
                        resource: "pc7".into(),
                        protocol: AccessProtocol::Rdp,
                        desktop: (channel == AccessChannel::Web).then_some(
                            ostena_common::api::web::Desktop {
                                width: 1280,
                                height: 720,
                            },
                        ),
                        channel,
                        client_address: "192.0.2.7:443".into(),
                    },
                    |_| Some(AGENT),
                    now(),
                )
                .await
            }
        };
        // Nobody could end the Windows session.
        assert_eq!(
            grant(AccessChannel::Web).await.unwrap_err().code,
            "INV-E006"
        );
        set_target_ends_sessions(&f.pool, "pc7", true)
            .await
            .unwrap();
        let native = grant(AccessChannel::RdpDirect).await.unwrap_err();
        assert_eq!(native.code, "ACC-E015");
        let issued = grant(AccessChannel::Web).await.unwrap();
        // As the gateway does when the page presents it.
        sqlx::query("UPDATE access_grant SET presented_at = issued_at")
            .execute(&f.pool)
            .await
            .unwrap();
        let session = f.open(&issued.grant).await.unwrap();
        let CoreMessage::SessionParams { rdp: Some(rdp), .. } = &session.params else {
            panic!("pas des paramètres RDP");
        };
        assert_eq!(rdp["mode"], "entra");
        assert_eq!(rdp["account"], account);
        assert_eq!(rdp["target_name"], "pc7.corp.example");
        assert_eq!(rdp["target_ends_sessions"], true);
        // The way back would leave the sessions open.
        let refused = set_target_ends_sessions(&f.pool, "pc7", false).await;
        assert_eq!(refused.unwrap_err().code(), "CORE-E012");
    });
}

/// ADR-0026, section 8: where the target ends its Windows sessions itself,
/// nobody else gets the account until it has had the time to.
#[test]
#[allow(clippy::too_many_lines, reason = "one inventory, two people")]
fn an_account_waits_for_the_target_to_end_the_session_of_someone_else() {
    use ostena_audit::Value;
    use ostena_common::api::portal::{Protocol as AccessProtocol, RdpMode, ResourceRdp};
    use ostena_common::api::web::AccessChannel;
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget,
        set_farm_member, set_target_ends_sessions,
    };

    block_on(async {
        let name = "an_account_waits_for_the_target_to_end_the_session_of_someone_else";
        let Some(f) = fixture(name).await else {
            return;
        };
        let bob = inventory::add_user(&f.pool, "bob", "Bob Durand")
            .await
            .unwrap();
        let bob_login = open_login(&f.pool, bob, [0xb0; 32], 7200).await;
        // Two resources of one machine, the second one by its name.
        for (resource, host) in [
            ("desk", "10.20.0.40"),
            ("desk-app", "pc1.corp.example"),
            ("elsewhere", "10.20.0.41"),
        ] {
            let rdp = RdpSettings::of(&ResourceRdp {
                port: 3389,
                target_name: Some(if resource == "elsewhere" {
                    "pc2.corp.example".into()
                } else {
                    "PC1.corp.example".into()
                }),
                certificate_sha256: Some("ab".repeat(32)),
                mode: RdpMode::RestrictedAdmin,
            })
            .unwrap();
            inventory::add_resource_by(
                &f.pool,
                Admin::Database,
                &NewTarget {
                    name: resource,
                    host,
                    port: 22,
                    group: "lab",
                    ssh_host_key: None,
                    rdp: Some(&rdp),
                    web: None,
                    vnc: None,
                },
            )
            .await
            .unwrap();
            inventory::add_account(&f.pool, resource, "Admin")
                .await
                .unwrap();
            for user in ["alice", "bob"] {
                inventory::create_rule(
                    &f.pool,
                    &NewRule {
                        subject: RuleSubject::User(user),
                        target: RuleTarget::Account {
                            resource,
                            account: "Admin",
                        },
                        protocols: vec![ostena_policy::Protocol::Rdp],
                        effect: RuleEffect::Allow {
                            functions: Functions::NONE,
                            max_session_secs: 1800,
                            max_file_mib: None,
                            emergency_secs: None,
                        },
                        valid_until: Some(now() + 86_400),
                        schedule: None,
                        network: None,
                        on_request: false,
                    },
                )
                .await
                .unwrap();
            }
        }
        let grant = |user: Uuid, login: Uuid, resource: &'static str, at: u64| {
            let f = &f;
            async move {
                access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &access::WebRequest {
                        subject: user,
                        login_session: login,
                        account: "Admin".into(),
                        resource: resource.into(),
                        protocol: AccessProtocol::Rdp,
                        desktop: None,
                        channel: AccessChannel::RdpDirect,
                        client_address: "192.0.2.7:443".into(),
                    },
                    |_| Some(AGENT),
                    at,
                )
                .await
            }
        };
        let end = |session: Uuid, reason: &'static str| {
            let f = &f;
            async move {
                let closing = access::Closing {
                    reason,
                    ..ended(1, 2, None)
                };
                access::close_session(&f.pool, AGENT, session, closing)
                    .await
                    .unwrap()
                    .unwrap();
            }
        };
        let (alice, alice_login) = (f.user, f.login);

        // By default, the agent logs the sessions off: nobody waits.
        let first = f
            .open(
                &grant(alice, alice_login, "desk", now())
                    .await
                    .unwrap()
                    .grant,
            )
            .await
            .unwrap();
        let CoreMessage::SessionParams { rdp: Some(rdp), .. } = &first.params else {
            panic!("pas des paramètres RDP");
        };
        assert!(rdp.get("target_ends_sessions").is_none(), "{rdp}");
        grant(bob, bob_login, "desk", now()).await.unwrap();
        end(first.session, "fermée par la cible").await;
        grant(bob, bob_login, "desk", now()).await.unwrap();

        for (resource, code) in [("srv-lab01", "CORE-E012"), ("nowhere", "CORE-E009")] {
            let refused = set_target_ends_sessions(&f.pool, resource, true).await;
            assert_eq!(refused.unwrap_err().code(), code, "{resource}");
        }
        for resource in ["desk", "desk-app", "elsewhere"] {
            assert!(
                set_target_ends_sessions(&f.pool, resource, true)
                    .await
                    .unwrap()
            );
            assert!(
                !set_target_ends_sessions(&f.pool, resource, true)
                    .await
                    .unwrap()
            );
        }
        let record = last_record(&f.pool, "resource.session_end_set").await;
        assert_eq!(
            record.field("target_ends_sessions"),
            Some(&Value::Bool(true))
        );

        // Both hold a grant; the one who opens first keeps the other out, on
        // every resource of the machine and nowhere else.
        let bobs = grant(bob, bob_login, "desk", now()).await.unwrap();
        let session = f
            .open(
                &grant(alice, alice_login, "desk", now())
                    .await
                    .unwrap()
                    .grant,
            )
            .await
            .unwrap();
        let CoreMessage::SessionParams { rdp: Some(rdp), .. } = &session.params else {
            panic!("pas des paramètres RDP");
        };
        assert_eq!(rdp["target_ends_sessions"], true);
        assert_eq!(f.open(&bobs.grant).await.unwrap_err().code, "ACC-E014");
        for resource in ["desk", "desk-app"] {
            let refused = grant(bob, bob_login, resource, now()).await.unwrap_err();
            assert_eq!(refused.code, "ACC-E014", "{resource}");
        }
        grant(bob, bob_login, "elsewhere", now()).await.unwrap();
        // Alice finds her own windows again.
        grant(alice, alice_login, "desk-app", now()).await.unwrap();

        // Two minutes after a clean end, five after a failure.
        let mut session = session.session;
        for (reason, held) in [
            ("fermée par le client", 120),
            ("RDP-E004 : connexion perdue", 300),
        ] {
            let at = now();
            end(session, reason).await;
            let refused = grant(bob, bob_login, "desk", at + held - 1).await;
            assert_eq!(refused.unwrap_err().code, "ACC-E014", "{reason}");
            // The clock may have moved by a second or two since `at`.
            grant(bob, bob_login, "desk", at + held + 5).await.unwrap();
            let next = grant(alice, alice_login, "desk", now()).await.unwrap();
            session = f.open(&next.grant).await.unwrap().session;
        }
        // Without report, the maximum length of the session, then as after a
        // failure.
        let refused = grant(bob, bob_login, "desk", now() + 1800 + 290).await;
        assert_eq!(refused.unwrap_err().code, "ACC-E014");
        grant(bob, bob_login, "desk", now() + 1800 + 305)
            .await
            .unwrap();

        // In a farm, the agent logs the sessions off.
        set_farm_member(
            &f.pool,
            Admin::Database,
            "desk",
            "rdsh1.corp.example",
            Some(&"cd".repeat(32)),
            false,
        )
        .await
        .unwrap();
        grant(bob, bob_login, "desk", now()).await.unwrap();
        assert!(
            set_target_ends_sessions(&f.pool, "desk", false)
                .await
                .unwrap()
        );
        let refused = set_target_ends_sessions(&f.pool, "desk", true).await;
        assert_eq!(refused.unwrap_err().code(), "CORE-E012");
        f.db.drop_database().await;
    });
}

/// A short name follows the scope policy of the group: refused unless the
/// policy accepts them.
#[test]
fn a_farm_member_with_a_short_name_follows_the_policy_of_the_group() {
    use ostena_common::api::portal::{RdpMode, ResourceRdp};
    use ostena_common::config::scope::PolicySpec;
    use ostena_core::inventory::{Admin, NewTarget, RdpSettings, set_farm_member};

    block_on(async {
        let Some(f) =
            fixture("a_farm_member_with_a_short_name_follows_the_policy_of_the_group").await
        else {
            return;
        };
        let rdp = RdpSettings::of(&ResourceRdp {
            port: 3389,
            target_name: None,
            certificate_sha256: None,
            mode: RdpMode::Delegation,
        })
        .unwrap();
        inventory::add_resource_by(
            &f.pool,
            Admin::Database,
            &NewTarget {
                name: "farm",
                host: "10.20.0.30",
                port: 22,
                group: "lab",
                ssh_host_key: None,
                rdp: Some(&rdp),
                web: None,
                vnc: None,
            },
        )
        .await
        .unwrap();
        let add = |name: &'static str| {
            set_farm_member(&f.pool, Admin::Database, "farm", name, None, false)
        };
        // No policy pushed by the core: only the agents know.
        assert!(add("rdsh1").await.unwrap());
        inventory::set_group_policy(&f.pool, "lab", &PolicySpec::default())
            .await
            .unwrap();
        assert_eq!(add("rdsh2").await.unwrap_err().code(), "CORE-E012");
        assert!(add("rdsh2.corp.example").await.unwrap());
        f.db.drop_database().await;
    });
}

/// A VNC access of the native listener (ADR-0029): a resource with VNC
/// settings and no SSH key, an access rule for VNC, a grant of channel
/// `vnc-native` without presentation on the gateway, and the session
/// parameters the agent reads, with the login session for the binding;
/// never a secret.
#[test]
fn a_vnc_access_of_the_native_listener_carries_the_vnc_parameters() {
    use ostena_common::api::portal::{
        Protocol as AccessProtocol, ResourceVnc, VncCredentials, VncLegacy, VncSecurity,
    };
    use ostena_common::api::web::AccessChannel;
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, VncSettings,
    };
    use ostena_tunnel::control::VncTargetParams;

    block_on(async {
        let Some(f) = fixture("a_vnc_access_of_the_native_listener").await else {
            return;
        };
        let fingerprint = "cd".repeat(32);
        let vnc = VncSettings::of(&ResourceVnc {
            port: 5901,
            security: VncSecurity::Vencrypt,
            target_name: Some("kvm-lab01.corp.example".into()),
            certificate_sha256: Some(fingerprint.clone()),
            legacy: vec![],
            credentials: VncCredentials::Password,
        })
        .unwrap();
        let legacy = VncSettings::of(&ResourceVnc {
            port: 5900,
            security: VncSecurity::Legacy,
            target_name: None,
            certificate_sha256: None,
            legacy: vec![VncLegacy::Plain, VncLegacy::Ard],
            credentials: VncCredentials::Account,
        })
        .unwrap();
        for (name, host, settings) in [
            ("kvm-lab01", "10.20.0.11", &vnc),
            ("mac-lab01", "10.20.0.12", &legacy),
        ] {
            inventory::add_resource_by(
                &f.pool,
                Admin::Database,
                &NewTarget {
                    name,
                    host,
                    port: 22,
                    group: "lab",
                    ssh_host_key: None,
                    rdp: None,
                    web: None,
                    vnc: Some(settings),
                },
            )
            .await
            .unwrap();
            inventory::add_account(&f.pool, name, "admin")
                .await
                .unwrap();
        }
        let listed = inventory::list_resources(&f.pool).await.unwrap();
        let kvm = listed.iter().find(|r| r.name == "kvm-lab01").unwrap();
        assert_eq!(kvm.vnc.as_ref(), Some(&vnc.view()));
        let mac = listed.iter().find(|r| r.name == "mac-lab01").unwrap();
        // Kept in the order of preference of the driver.
        assert_eq!(
            mac.vnc.as_ref().unwrap().legacy,
            vec![VncLegacy::Ard, VncLegacy::Plain]
        );
        let text = |record: &Record, name: &str| match record.field(name) {
            Some(ostena_audit::Value::Text(t)) => t.clone(),
            other => panic!("{name} : {other:?}"),
        };
        let record = last_record(&f.pool, "resource.created").await;
        assert_eq!(text(&record, "vnc_security"), "legacy");
        assert_eq!(text(&record, "vnc_legacy"), "ard plain");
        assert_eq!(text(&record, "vnc_auth"), "account");
        // The constraints of the table hold whatever the caller: VeNCrypt
        // never declares a legacy type.
        let refused =
            sqlx::query("UPDATE resource SET vnc_legacy = '{vnc_auth}' WHERE name = 'kvm-lab01'")
                .execute(&f.pool)
                .await;
        assert!(refused.is_err());

        let request = |resource: &str, protocol, channel| access::WebRequest {
            subject: f.user,
            login_session: f.login,
            account: "admin".into(),
            resource: resource.into(),
            protocol,
            desktop: None,
            channel,
            client_address: "192.0.2.7:443".into(),
        };
        let web_grant = |r: access::WebRequest| {
            let f = &f;
            async move {
                access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &r,
                    |_| Some(AGENT),
                    now(),
                )
                .await
            }
        };
        let native = |resource| request(resource, AccessProtocol::Vnc, AccessChannel::VncNative);
        // No rule for VNC yet.
        assert_eq!(
            web_grant(native("kvm-lab01")).await.unwrap_err().code,
            "ACC-E006"
        );
        for resource in ["kvm-lab01", "mac-lab01", "srv-lab01"] {
            let account = if resource == "srv-lab01" {
                "root"
            } else {
                "admin"
            };
            inventory::create_rule(
                &f.pool,
                &NewRule {
                    subject: RuleSubject::User("alice"),
                    target: RuleTarget::Account { resource, account },
                    protocols: vec![ostena_policy::Protocol::Vnc],
                    effect: RuleEffect::Allow {
                        functions: Functions::NONE,
                        max_session_secs: 1800,
                        max_file_mib: None,
                        emergency_secs: None,
                    },
                    valid_until: Some(now() + 86_400),
                    schedule: None,
                    network: None,
                    on_request: false,
                },
            )
            .await
            .unwrap();
        }
        // VNC on a resource without VNC settings; the native listener
        // serves VNC only.
        let mut no_vnc = native("srv-lab01");
        no_vnc.account = "root".into();
        assert_eq!(web_grant(no_vnc).await.unwrap_err().code, "INV-E009");
        let mut sized = request("kvm-lab01", AccessProtocol::Vnc, AccessChannel::Web);
        sized.desktop = Some(ostena_common::api::web::Desktop {
            width: 1280,
            height: 720,
        });
        assert!(web_grant(sized).await.is_err());
        assert!(
            web_grant(request(
                "kvm-lab01",
                AccessProtocol::Ssh,
                AccessChannel::VncNative
            ))
            .await
            .is_err()
        );

        let issued = web_grant(native("kvm-lab01")).await.unwrap();
        assert_eq!(issued.content.claims.protocol, Protocol::Vnc);
        let (protocol, channel): (String, String) =
            sqlx::query_as("SELECT protocol, channel FROM access_grant WHERE jti = $1")
                .bind(&issued.content.jti.to_bytes()[..])
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!((protocol.as_str(), channel.as_str()), ("vnc", "vnc-native"));
        let granted = last_record(&f.pool, "access.native_granted").await;
        assert_eq!(text(&granted, "door"), "vnc-native");
        assert_eq!(text(&granted, "protocol"), "vnc");
        // Never presented on the browser gateway.
        assert!(
            access::present_web_grant(
                &f.pool,
                &f.authority,
                &access::Presenter {
                    subject: f.user,
                    login_session: f.login,
                    client_address: "192.0.2.7:443",
                },
                &issued.grant,
                false,
                now(),
            )
            .await
            .is_err()
        );
        let opened = f.open(&issued.grant).await.unwrap();
        opened.params.validate().unwrap();
        let CoreMessage::SessionParams {
            protocol,
            host,
            port,
            max_session_secs,
            account,
            rdp,
            login_session,
            vnc,
            ..
        } = &opened.params
        else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(*protocol, SessionProtocol::Vnc);
        assert_eq!((host.as_str(), *port), ("10.20.0.11", 5901));
        assert!(*max_session_secs <= 1800);
        assert_eq!((account, rdp), (&None, &None));
        assert_eq!(login_session.as_deref(), Some(f.login.to_string().as_str()));
        let vnc: VncTargetParams = serde_json::from_value(vnc.clone().unwrap()).unwrap();
        assert_eq!(
            vnc,
            VncTargetParams {
                account: "admin".into(),
                resource: "kvm-lab01".into(),
                security: VncSecurity::Vencrypt,
                target_name: Some("kvm-lab01.corp.example".into()),
                certificate_sha256: Some(fingerprint),
                legacy: vec![],
                credentials: VncCredentials::Password,
            }
        );
        let record = last_record(&f.pool, "access.session_opened").await;
        assert_eq!(text(&record, "protocol"), "vnc");
        // Used once.
        assert_eq!(f.open(&issued.grant).await.unwrap_err().code, "GRT-E010");

        let issued = web_grant(native("mac-lab01")).await.unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        let CoreMessage::SessionParams { vnc, .. } = &opened.params else {
            panic!("pas des paramètres de session");
        };
        let vnc: VncTargetParams = serde_json::from_value(vnc.clone().unwrap()).unwrap();
        assert_eq!(
            (vnc.security, vnc.legacy, vnc.credentials),
            (
                VncSecurity::Legacy,
                vec![VncLegacy::Ard, VncLegacy::Plain],
                VncCredentials::Account
            )
        );

        // The VNC desktop of the portal (ADR-0029, section 9): a grant of
        // channel `web`, presented on the browser gateway, opened with the
        // same VNC parameters; the core cuts the browser stream itself, so
        // no login session goes to the agent.
        let issued = web_grant(request(
            "kvm-lab01",
            AccessProtocol::Vnc,
            AccessChannel::Web,
        ))
        .await
        .unwrap();
        let granted = last_record(&f.pool, "access.web_granted").await;
        assert_eq!(text(&granted, "protocol"), "vnc");
        access::present_web_grant(
            &f.pool,
            &f.authority,
            &access::Presenter {
                subject: f.user,
                login_session: f.login,
                client_address: "192.0.2.7:443",
            },
            &issued.grant,
            false,
            now(),
        )
        .await
        .unwrap();
        let opened = f.open(&issued.grant).await.unwrap();
        opened.params.validate().unwrap();
        let CoreMessage::SessionParams {
            protocol,
            vnc,
            login_session,
            ..
        } = &opened.params
        else {
            panic!("pas des paramètres de session");
        };
        assert_eq!(*protocol, SessionProtocol::Vnc);
        assert_eq!(login_session, &None);
        let vnc: VncTargetParams = serde_json::from_value(vnc.clone().unwrap()).unwrap();
        assert_eq!(vnc.resource, "kvm-lab01");
        let record = last_record(&f.pool, "access.session_opened").await;
        assert!(record.fields.iter().all(|field| field.name != "custody"));

        // The password moves to the vault (ADR-0038, section 10): the agent
        // is told, for every channel, with the login session the vault
        // checks the grant against.
        let source = |account, vault| {
            let by = Admin::Database;
            inventory::set_account_custody(&f.pool, by, "kvm-lab01", account, custody(vault))
        };
        assert!(source("nobody", true).await.is_err());
        assert!(source("admin", true).await.unwrap());
        assert!(!source("admin", true).await.unwrap(), "unchanged");
        assert_eq!(audit_count(&f.pool, "target_account.custody_set").await, 1);
        let record = last_record(&f.pool, "target_account.custody_set").await;
        assert_eq!(text(&record, "custody"), "vault");
        for (channel, vault) in [
            (AccessChannel::Web, true),
            (AccessChannel::VncNative, true),
            (AccessChannel::Web, false),
        ] {
            if !vault {
                assert!(source("admin", false).await.unwrap());
            }
            let issued = web_grant(request("kvm-lab01", AccessProtocol::Vnc, channel))
                .await
                .unwrap();
            if channel == AccessChannel::Web {
                access::present_web_grant(
                    &f.pool,
                    &f.authority,
                    &access::Presenter {
                        subject: f.user,
                        login_session: f.login,
                        client_address: "192.0.2.7:443",
                    },
                    &issued.grant,
                    false,
                    now(),
                )
                .await
                .unwrap();
            }
            let opened = f.open(&issued.grant).await.unwrap();
            opened.params.validate().unwrap();
            let CoreMessage::SessionParams {
                vault: told,
                login_session,
                ..
            } = &opened.params
            else {
                panic!("pas des paramètres de session");
            };
            assert_eq!(*told, vault);
            let login = vault.then(|| f.login.to_string());
            assert_eq!(login_session, &login);
            let record = last_record(&f.pool, "access.session_opened").await;
            let custody = record.fields.iter().any(|field| field.name == "custody");
            assert_eq!(custody, vault);
        }
        f.db.drop_database().await;
    });
}

/// An SSH account at the vault (ADR-0038, section 11): the agent is told,
/// with the login session the vault checks the grant against, and the
/// journal says it for `ostena audit reconcile`.
#[test]
fn the_agent_is_told_of_an_ssh_account_at_the_vault() {
    block_on(async {
        let Some(f) = fixture("the_agent_is_told_of_an_ssh_account_at_the_vault").await else {
            return;
        };
        for vault in [true, false] {
            let by = inventory::Admin::Database;
            inventory::set_account_custody(&f.pool, by, "srv-lab01", "root", custody(vault))
                .await
                .unwrap();
            let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
            let opened = f.open(&issued.grant).await.unwrap();
            opened.params.validate().unwrap();
            let CoreMessage::SessionParams {
                vault: told,
                login_session,
                ..
            } = &opened.params
            else {
                panic!("pas des paramètres de session");
            };
            assert_eq!(*told, vault);
            assert_eq!(login_session, &vault.then(|| f.login.to_string()));
            let record = last_record(&f.pool, "access.session_opened").await;
            let custody = record.fields.iter().any(|field| field.name == "custody");
            assert_eq!(custody, vault);
        }
        f.db.drop_database().await;
    });
}

/// With a hybrid key, the core signs in double signature what an agent can
/// verify, and shows to the vault a grant v3 in place of the v2 of a former
/// agent's session. Without the key again, it goes back to P-256.
#[test]
fn a_hybrid_key_signs_the_grants_of_the_agents_that_verify_it() {
    block_on(async {
        let Some(mut f) =
            fixture("a_hybrid_key_signs_the_grants_of_the_agents_that_verify_it").await
        else {
            return;
        };
        let (hybrid, _) = hybrid::SigningKey::generate().unwrap();
        let verifying = hybrid.verifying_key().clone();
        let signing_with = |hybrid: Option<hybrid::SigningKey>| {
            let classical = Issuer::new(SigningKey::generate().unwrap().0);
            Arc::new(match hybrid {
                Some(key) => classical.with_hybrid(key),
                None => classical,
            })
        };
        let (authority, _) = GrantAuthority::load(&f.pool, signing_with(Some(hybrid)))
            .await
            .unwrap();
        f.authority = authority;
        let pushed = |f: &Fixture, version| {
            let message = f.authority.key_set_message(version);
            message.validate().unwrap();
            let CoreMessage::KeySet { hybrid_keys, .. } = message else {
                panic!("pas un jeu de clés");
            };
            hybrid_keys
        };
        let since = ostena_tunnel::control::HYBRID_GRANTS_SINCE;
        assert_eq!(pushed(&f, since - 1).len(), 0, "unknown to a former agent");
        let keys = pushed(&f, since);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, Kid::of_hybrid(&verifying).to_string());
        inventory::set_account_custody(
            &f.pool,
            inventory::Admin::Database,
            "srv-lab01",
            "root",
            Custody::Vault,
        )
        .await
        .unwrap();

        // An agent that verifies them: v3, the vault reads the same grant.
        f.hybrid = true;
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(issued.grant.len(), ostena_grant::HYBRID_TEXT_LEN);
        let shown = |opened: &access::Opened| {
            opened.params.validate().unwrap();
            let CoreMessage::SessionParams { vault_grant, .. } = &opened.params else {
                panic!("pas des paramètres de session");
            };
            vault_grant.clone()
        };
        assert_eq!(shown(&f.open(&issued.grant).await.unwrap()), None);

        // A v2 grant, as of a password field: the vault gets a v3 of the
        // same content, by the hybrid key.
        f.hybrid = false;
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(issued.grant.len(), ostena_grant::TEXT_LEN);
        f.hybrid = true;
        let grant = shown(&f.open(&issued.grant).await.unwrap()).unwrap();
        let mut keys = KeySet::new();
        keys.insert_hybrid(verifying);
        let checked = Verifier::new(
            keys,
            GatewayGroupId::from_bytes(GROUP.to_bytes()),
            Policy::default(),
        )
        .check(SignedGrant::from_text(&grant).unwrap().as_bytes(), now())
        .unwrap();
        assert_eq!(checked.jti, issued.content.jti);
        assert_eq!(checked.claims, issued.content.claims);

        // Another content under a jti the core issued, by whoever could
        // sign for it: not what the core registered.
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        let mut forged = issued.content;
        forged.claims.rights = Rights::CLIPBOARD_TO_TARGET;
        let forged = f.authority.issuer().countersign(&forged).unwrap().unwrap();
        let refused = f.open(&forged.to_text()).await.unwrap_err();
        assert_eq!(refused.code, access::GRANT_UNKNOWN);

        // Removed from the configuration: withdrawn, and recorded.
        let (authority, _) = GrantAuthority::load(&f.pool, signing_with(None))
            .await
            .unwrap();
        f.authority = authority;
        assert_eq!(audit_count(&f.pool, "grant.key_withdrawn").await, 1);
        assert!(pushed(&f, since)[0].retire_at.is_some());
        let issued = f.grant(&f.request("srv-lab01", "root")).await.unwrap();
        assert_eq!(issued.grant.len(), ostena_grant::TEXT_LEN);
        f.open(&issued.grant).await.unwrap();
        f.db.drop_database().await;
    });
}

/// `alice` may transfer files of at most `mib` on `backup`, `days` ahead.
async fn limited_right(f: &Fixture, mib: Option<u16>, days: u64) -> Uuid {
    inventory::grant_right(
        &f.pool,
        "alice",
        "srv-lab01",
        "backup",
        now() + days * 86_400,
        3600,
        Functions::parse(&["transfer"]).unwrap(),
        mib.and_then(std::num::NonZeroU16::new),
    )
    .await
    .unwrap()
}

fn mib(m: u16) -> Option<std::num::NonZeroU16> {
    std::num::NonZeroU16::new(m)
}

#[test]
fn the_limit_on_files_is_signed_and_checked_again() {
    block_on(async {
        let Some(f) = fixture("the_limit_on_files_is_signed_and_checked_again").await else {
            return;
        };
        let backup = f.request("srv-lab01", "backup");
        // A limit without a transfer promises a control nobody applies.
        let refused = inventory::grant_right(
            &f.pool,
            "alice",
            "srv-lab01",
            "backup",
            now() + 86_400,
            3600,
            Functions::parse(&["port-forwarding"]).unwrap(),
            mib(10),
        )
        .await;
        assert!(matches!(refused, Err(ostena_core::CoreError::Invalid(_))));

        let ten = limited_right(&f, Some(10), 2).await;
        let issued = f.grant(&backup).await.unwrap();
        assert_eq!(issued.content.claims.max_file_mib, mib(10));
        let value = |record: &Record| {
            record
                .fields
                .iter()
                .find(|x| x.name == ostena_audit::field::MAX_FILE_MIB)
                .map(|x| match &x.value {
                    ostena_audit::Value::U64(v) => *v,
                    other => panic!("{other:?}"),
                })
        };
        for event in ["right.granted", "access.ssh_granted"] {
            assert_eq!(
                value(&last_record(&f.pool, event).await),
                Some(10),
                "{event}"
            );
        }
        // The limit is in the signed bytes: the verifier reads it back.
        let opened = f.open(&issued.grant).await.unwrap();
        let record = last_record(&f.pool, "access.session_opened").await;
        assert_eq!(value(&record), Some(10));
        drop(opened);
        let listed = inventory::list_rights(&f.pool).await.unwrap();
        assert_eq!(
            listed.iter().find(|r| r.id == ten).unwrap().max_file_mib,
            mib(10)
        );

        // Lowered between the grant and the opening: refused.
        let issued = f.grant(&backup).await.unwrap();
        inventory::revoke_right(&f.pool, ten).await.unwrap();
        let five = limited_right(&f, Some(5), 2).await;
        assert_eq!(
            f.open(&issued.grant).await.unwrap_err().code,
            access::FUNCTIONS_REDUCED
        );

        // A right with a lower limit does not take the wider one away, even
        // when it lasts longer: the grant keeps what it was signed with.
        inventory::revoke_right(&f.pool, five).await.unwrap();
        let free = limited_right(&f, None, 2).await;
        let issued = f.grant(&backup).await.unwrap();
        assert_eq!(issued.content.claims.max_file_mib, None);
        let one = limited_right(&f, Some(1), 5).await;
        assert!(f.open(&issued.grant).await.is_ok());
        // Without any other right: an unlimited grant no longer opens.
        let issued = f.grant(&backup).await.unwrap();
        assert_eq!(issued.content.claims.max_file_mib, mib(1));
        inventory::revoke_right(&f.pool, one).await.unwrap();
        let issued_free = f.grant(&backup).await.unwrap();
        assert!(
            f.open(&issued.grant).await.is_ok(),
            "1 Mio sous un droit sans limite"
        );
        inventory::revoke_right(&f.pool, free).await.unwrap();
        limited_right(&f, Some(65_535), 1).await;
        assert_eq!(
            f.open(&issued_free.grant).await.unwrap_err().code,
            access::FUNCTIONS_REDUCED
        );
        f.db.drop_database().await;
    });
}

/// The functions of a desktop: signed for what each door serves, kept when
/// the session opens. A file only crosses on a drive of a native client.
#[test]
#[allow(clippy::too_many_lines, reason = "one journey")]
fn the_functions_of_a_desktop_are_those_its_door_serves() {
    use ostena_common::api::portal::{
        Protocol as AccessProtocol, RdpMode, ResourceRdp, ResourceVnc, VncCredentials, VncSecurity,
    };
    use ostena_common::api::web::{AccessChannel, Desktop};
    use ostena_core::inventory::{
        Admin, NewRule, NewTarget, RdpSettings, RuleEffect, RuleSubject, RuleTarget, VncSettings,
    };

    block_on(async {
        let Some(f) = fixture("the_functions_of_a_desktop_are_those_its_door_serves").await else {
            return;
        };
        let rdp = RdpSettings::of(&ResourceRdp {
            port: 3389,
            target_name: Some("win-lab01.corp.example".into()),
            certificate_sha256: Some("ab".repeat(32)),
            mode: RdpMode::RestrictedAdmin,
        })
        .unwrap();
        let vnc = VncSettings::of(&ResourceVnc {
            port: 5901,
            security: VncSecurity::Vencrypt,
            target_name: Some("kvm-lab01.corp.example".into()),
            certificate_sha256: Some("cd".repeat(32)),
            legacy: vec![],
            credentials: VncCredentials::Password,
        })
        .unwrap();
        inventory::add_resource_by(
            &f.pool,
            Admin::Database,
            &NewTarget {
                name: "desk-lab01",
                host: "10.20.0.9",
                port: 22,
                group: "lab",
                ssh_host_key: None,
                rdp: Some(&rdp),
                web: None,
                vnc: Some(&vnc),
            },
        )
        .await
        .unwrap();
        // Two pinned certificates, two fields.
        let record = last_record(&f.pool, "resource.created").await;
        for (name, byte) in [
            (ostena_audit::field::CERTIFICATE_SHA256, 0xab),
            (ostena_audit::field::VNC_CERTIFICATE_SHA256, 0xcd),
        ] {
            assert_eq!(
                record.field(name),
                Some(&ostena_audit::Value::Bytes(vec![byte; 32])),
                "{name}"
            );
        }
        inventory::add_account(&f.pool, "desk-lab01", "adm")
            .await
            .unwrap();
        let rule = |effect, valid_until| {
            let pool = &f.pool;
            async move {
                inventory::create_rule(
                    pool,
                    &NewRule {
                        subject: RuleSubject::User("alice"),
                        target: RuleTarget::Account {
                            resource: "desk-lab01",
                            account: "adm",
                        },
                        protocols: vec![ostena_policy::Protocol::Rdp, ostena_policy::Protocol::Vnc],
                        effect,
                        valid_until,
                        schedule: None,
                        network: None,
                        on_request: false,
                    },
                )
                .await
                .unwrap()
            }
        };
        let allow = |functions: &[&str], limit| {
            rule(
                RuleEffect::Allow {
                    functions: Functions::parse(functions).unwrap(),
                    max_session_secs: 1800,
                    max_file_mib: limit,
                    emergency_secs: None,
                },
                Some(now() + 86_400),
            )
        };
        let grant = |protocol, channel| {
            let f = &f;
            async move {
                let desktop = (protocol == AccessProtocol::Rdp && channel == AccessChannel::Web)
                    .then_some(Desktop {
                        width: 1280,
                        height: 720,
                    });
                access::web_grant(
                    &f.pool,
                    &f.policies,
                    &f.authority,
                    &access::WebRequest {
                        subject: f.user,
                        login_session: f.login,
                        account: "adm".into(),
                        resource: "desk-lab01".into(),
                        protocol,
                        desktop,
                        channel,
                        client_address: "192.0.2.7:443".into(),
                    },
                    |_| Some(AGENT),
                    now(),
                )
                .await
                .unwrap()
            }
        };
        let doors = [
            (AccessProtocol::Rdp, AccessChannel::Web),
            (AccessProtocol::Rdp, AccessChannel::RdpDirect),
            (AccessProtocol::Vnc, AccessChannel::Web),
            (AccessProtocol::Vnc, AccessChannel::VncNative),
        ];
        let clipboard = Rights::CLIPBOARD_TO_TARGET.with(Rights::CLIPBOARD_FROM_TARGET);
        let files = Rights::FILE_UPLOAD.with(Rights::FILE_DOWNLOAD);
        let drive = Rights::DRIVE_REDIRECTION;

        // By default, none; files without a drive or a drive without files,
        // none either.
        for functions in [&[][..], &["transfer"], &["drive-redirection"]] {
            let id = allow(functions, None).await;
            for (protocol, channel) in doors {
                let rights = grant(protocol, channel).await.content.claims.rights;
                assert_eq!(
                    rights,
                    Rights::NONE,
                    "{functions:?} {protocol:?} {channel:?}"
                );
            }
            inventory::revoke_rule(&f.pool, id).await.unwrap();
        }
        // One way of each.
        let id = allow(
            &["clipboard-from-target", "drive-redirection", "download"],
            None,
        )
        .await;
        for ((protocol, channel), more) in doors.into_iter().zip([
            Rights::NONE,
            drive.with(Rights::FILE_DOWNLOAD),
            Rights::NONE,
            Rights::NONE,
        ]) {
            assert_eq!(
                grant(protocol, channel).await.content.claims.rights,
                Rights::CLIPBOARD_FROM_TARGET.with(more),
                "{protocol:?} {channel:?}"
            );
        }
        inventory::revoke_rule(&f.pool, id).await.unwrap();

        // Everything, with a limit: only where files cross.
        allow(&["clipboard", "drive-redirection", "transfer"], mib(10)).await;
        for ((protocol, channel), (rights, limit)) in doors.into_iter().zip([
            (clipboard, None),
            (clipboard.with(drive).with(files), mib(10)),
            (clipboard, None),
            (clipboard, None),
        ]) {
            let claims = grant(protocol, channel).await.content.claims;
            assert_eq!(
                (claims.rights, claims.max_file_mib),
                (rights, limit),
                "{protocol:?} {channel:?}"
            );
        }
        let issued = grant(AccessProtocol::Rdp, AccessChannel::RdpDirect).await;
        let record = last_record(&f.pool, "access.native_granted").await;
        assert_eq!(
            record.field(ostena_audit::field::FUNCTIONS),
            Some(&ostena_audit::Value::Text(
                "transfer,clipboard-to-target,clipboard-from-target,drive-redirection".into()
            ))
        );
        assert!(f.open(&issued.grant).await.is_ok());

        // The clipboard refused meanwhile: the grant no longer opens, the
        // next one goes without.
        let issued = grant(AccessProtocol::Rdp, AccessChannel::RdpDirect).await;
        rule(
            RuleEffect::DenyFunctions(Functions::parse(&["clipboard"]).unwrap()),
            None,
        )
        .await;
        assert_eq!(
            f.open(&issued.grant).await.unwrap_err().code,
            access::FUNCTIONS_REDUCED
        );
        let issued = grant(AccessProtocol::Rdp, AccessChannel::RdpDirect).await;
        assert_eq!(issued.content.claims.rights, drive.with(files));
        f.db.drop_database().await;
    });
}

/// A web application whose account is at the vault (ADR-0038, section 5):
/// the agent is told, with the login session the vault checks the grant
/// against. An application where the user logs in by hand asks for nothing.
#[test]
fn the_agent_is_told_of_a_web_account_at_the_vault() {
    use inventory::{Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, WebSettings};
    use ostena_common::api::portal::{Protocol as AccessProtocol, ResourceWeb, WebAuth, WebMode};
    use ostena_common::api::web::AccessChannel;

    block_on(async {
        let Some(f) = fixture("the_agent_is_told_of_a_web_account_at_the_vault").await else {
            return;
        };
        let apps = access::AppsSite {
            domain: "apps.test".into(),
            port: 443,
        };
        let client = "192.0.2.7:443";
        for (name, auth, vault, told) in [
            ("bmc-basic", WebAuth::Basic {}, true, true),
            ("bmc-local", WebAuth::Basic {}, false, false),
            ("bmc-hand", WebAuth::None {}, true, false),
        ] {
            let web = WebSettings::of(&ResourceWeb {
                origins: vec!["https://10.20.0.7".into()],
                spki_sha256: vec!["ab".repeat(32)],
                mode: WebMode::Proxy,
                tls12: false,
                paths: vec![],
                auth,
            })
            .unwrap();
            let target = NewTarget {
                name,
                host: "10.20.0.7",
                port: 443,
                group: "lab",
                ssh_host_key: None,
                rdp: None,
                web: Some(&web),
                vnc: None,
            };
            inventory::add_resource_by(&f.pool, Admin::Database, &target)
                .await
                .unwrap();
            inventory::add_account(&f.pool, name, "admin")
                .await
                .unwrap();
            let rule = NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: name,
                    account: "admin",
                },
                protocols: vec![ostena_policy::Protocol::Web],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            };
            inventory::create_rule(&f.pool, &rule).await.unwrap();
            if vault {
                inventory::set_account_custody(
                    &f.pool,
                    Admin::Database,
                    name,
                    "admin",
                    Custody::Vault,
                )
                .await
                .unwrap();
            }
            let request = access::WebRequest {
                subject: f.user,
                login_session: f.login,
                account: "admin".into(),
                resource: name.into(),
                protocol: AccessProtocol::Web,
                desktop: None,
                channel: AccessChannel::Web,
                client_address: client.into(),
            };
            let agent = |_: Uuid| Some(AGENT);
            let issued =
                access::web_grant(&f.pool, &f.policies, &f.authority, &request, agent, now())
                    .await
                    .unwrap();
            let by = access::Presenter {
                subject: f.user,
                login_session: f.login,
                client_address: client,
            };
            access::present_web_grant(&f.pool, &f.authority, &by, &issued.grant, true, now())
                .await
                .unwrap();
            let opened = access::open_session(
                &f.pool,
                &f.policies,
                &f.authority,
                AGENT,
                GROUP,
                f.hybrid,
                7,
                &issued.grant,
                Some(&apps),
                now(),
            )
            .await
            .unwrap();
            opened.params.validate().unwrap();
            let CoreMessage::SessionParams {
                vault: sent,
                login_session,
                ..
            } = &opened.params
            else {
                panic!("pas des paramètres de session");
            };
            assert_eq!(*sent, told, "{name}");
            if told {
                assert_eq!(login_session, &Some(f.login.to_string()));
            }
            let record = last_record(&f.pool, "access.session_opened").await;
            let custody = record.fields.iter().any(|field| field.name == "custody");
            assert_eq!(custody, told, "{name}");
        }
        f.db.drop_database().await;
    });
}
