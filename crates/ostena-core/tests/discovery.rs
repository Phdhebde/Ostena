//! The machines and the privileged accounts of a directory (ADR-0067),
//! read over TLS from the test LDAP server of `ostena-ldap`, then looked
//! through with the destinations of a real PostgreSQL server.

#![allow(clippy::unwrap_used, reason = "test helpers and scenarios")]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{TestDb, block_on};
use ostena_common::api::discovery::{MachineKind, MachinesQuery};
use ostena_common::config::LdapSourceConfig;
use ostena_common::secret::SecretString;
use ostena_core::audit::{self, ManualClock};
use ostena_core::discovery::{Discovery, DiscoveryError};
use ostena_core::identity::{Directories, DirectorySource, IdentityError};
use ostena_core::inventory::{self, Admin};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::pem_certificate;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
use ostena_ldap::testing::{Directory, serve};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SVC: &str = "CN=svc,OU=Service,DC=corp,DC=test";
const PASSWORD: &str = "service account password";
/// 2026-01-01, as Active Directory writes it, and in Unix seconds.
const SEEN: &str = "134116992000000000";
const SEEN_UNIX: u64 = 1_767_225_600;
const NOW: u64 = 1_800_000_000;

fn computer(d: &mut Directory, name: &str, place: &str, system: &str, control: &str) {
    let dns = format!("{name}.Corp.Test");
    let mut attributes: Vec<(&str, &[&str])> = vec![
        ("objectClass", &["top", "computer"][..]),
        ("objectCategory", &["computer"][..]),
        ("cn", std::slice::from_ref(&name)),
        ("dNSHostName", &[][..]),
        ("userAccountControl", std::slice::from_ref(&control)),
        ("lastLogonTimestamp", &[SEEN][..]),
    ];
    let dns = [dns.as_str()];
    attributes[3].1 = &dns;
    if !system.is_empty() {
        attributes.push(("operatingSystem", std::slice::from_ref(&system)));
    }
    d.add(&format!("CN={name},{place}DC=corp,DC=test"), &attributes);
}

fn account(d: &mut Directory, login: &str, control: &str, admin: bool) {
    let mut attributes: Vec<(&str, &[&str])> = vec![
        ("objectClass", &["top", "person", "user"][..]),
        ("objectCategory", &["person"][..]),
        ("sAMAccountName", std::slice::from_ref(&login)),
        ("displayName", &["Paul Martin"][..]),
        ("userAccountControl", std::slice::from_ref(&control)),
        ("pwdLastSet", &[SEEN][..]),
        (
            "memberOf",
            &["CN=Domain Admins,CN=Users,DC=corp,DC=test"][..],
        ),
    ];
    if admin {
        attributes.push(("adminCount", &["1"][..]));
    }
    d.add(&format!("CN={login},CN=Users,DC=corp,DC=test"), &attributes);
}

async fn source(directory: Directory, kind: &str) -> Arc<DirectorySource> {
    let ca = TargetCa::new("corp ca").unwrap();
    let dc = ca
        .issue(KeyKind::EcdsaP256, &["127.0.0.1"], Some(Usage::ServerAuth))
        .unwrap();
    let tls = server_config(&dc, Versions::Tls13).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let directory = Arc::new(Mutex::new(directory));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (directory, tls) = (directory.clone(), tls.clone());
            tokio::spawn(async move {
                if let Ok(stream) = TlsAcceptor::from(tls).accept(tcp).await {
                    let _ = serve(directory, stream).await;
                }
            });
        }
    });
    let config: LdapSourceConfig = toml::from_str(&format!(
        r#"name = "corp"
kind = "{kind}"
servers = ["ldaps://{address}"]
ca_bundle = "/unused"
bind_dn = "{SVC}"
bind_password = {{ credential = "corp.password" }}
user_base = "OU=Users,DC=corp,DC=test"
"#
    ))
    .unwrap();
    let pem = pem_certificate(&ca.certificate).into_bytes();
    let password = SecretString::from(PASSWORD.to_owned());
    Arc::new(DirectorySource::new(&config, &pem, password).unwrap())
}

fn directory() -> Directory {
    let mut d = Directory::new();
    d.add(SVC, &[("objectClass", &["user"])]);
    d.set_password(SVC, PASSWORD);
    d
}

fn sources(source: Arc<DirectorySource>) -> Arc<Directories> {
    Arc::new(Directories::from_sources(
        vec![source],
        None,
        Duration::from_secs(20),
        Duration::from_mins(15),
    ))
}

#[test]
fn an_active_directory_says_its_machines_and_its_administrators() {
    block_on(async {
        let mut d = directory();
        computer(
            &mut d,
            "SRV-PAIE",
            "OU=Paris,OU=Serveurs,",
            "Windows Server 2022 Standard",
            "4096",
        );
        computer(
            &mut d,
            "PC-12",
            "CN=Computers,",
            "Windows 11 Entreprise",
            "4096",
        );
        computer(
            &mut d,
            "DC1",
            "OU=Domain Controllers,",
            "Windows Server 2022",
            "532480",
        );
        computer(&mut d, "web1", "OU=Serveurs,", "", "4096");
        computer(&mut d, "OLD", "OU=Serveurs,", "Windows Server 2008", "4098");
        computer(&mut d, "bad name", "OU=Serveurs,", "Windows", "4096");
        account(&mut d, "Adm-Paul", "66048", true);
        account(&mut d, "gone", "514", true);
        account(&mut d, "alice", "512", false);
        let found = source(d, "active-directory")
            .await
            .discover()
            .await
            .unwrap();
        let machines: Vec<_> = (found.machines.iter())
            .map(|m| (m.name.as_str(), m.host.as_str(), m.kind, m.place.as_str()))
            .collect();
        assert_eq!(
            machines,
            [
                (
                    "dc1",
                    "dc1.corp.test",
                    MachineKind::Controller,
                    "Domain Controllers"
                ),
                (
                    "pc-12",
                    "pc-12.corp.test",
                    MachineKind::Workstation,
                    "Computers"
                ),
                (
                    "srv-paie",
                    "srv-paie.corp.test",
                    MachineKind::Server,
                    "Serveurs / Paris"
                ),
                ("web1", "web1.corp.test", MachineKind::Other, "Serveurs"),
            ]
        );
        assert_eq!(found.machines[2].seen_at, Some(SEEN_UNIX));
        assert_eq!(found.skipped, 1);
        // Neither the disabled one nor the one that administers nothing.
        assert_eq!(found.accounts.len(), 1);
        let paul = &found.accounts[0];
        assert_eq!(paul.account, "Adm-Paul@corp.test");
        assert_eq!(paul.groups, ["Domain Admins"]);
        assert_eq!(paul.password_changed_at, Some(SEEN_UNIX));
        assert!(paul.never_expires);
    });
}

#[test]
fn a_freeipa_says_its_hosts_and_an_openldap_nothing() {
    block_on(async {
        let mut d = directory();
        d.add(
            "fqdn=web1.corp.test,cn=computers,cn=accounts,DC=corp,DC=test",
            &[
                ("objectClass", &["ipaHost"]),
                ("fqdn", &["web1.corp.test"]),
                ("nsOsVersion", &["6.12.0-rhel"]),
            ],
        );
        d.add(
            "uid=root2,OU=Users,DC=corp,DC=test",
            &[
                ("uid", &["root2"]),
                (
                    "memberOf",
                    &["cn=admins,cn=groups,cn=accounts,DC=corp,DC=test"],
                ),
            ],
        );
        let found = source(d, "freeipa").await.discover().await.unwrap();
        assert_eq!(found.machines.len(), 1);
        assert_eq!(found.machines[0].name, "web1");
        assert_eq!(found.machines[0].kind, MachineKind::Other);
        assert_eq!(found.accounts[0].account, "root2");
        assert_eq!(found.accounts[0].groups, ["admins"]);

        let lab = source(directory(), "openldap").await;
        assert!(!lab.discovers());
        assert_eq!(lab.discover().await.unwrap().machines, []);
    });
}

/// 5 000 machines, some of them destinations already: read once, then
/// searched and leafed through.
#[test]
fn five_thousand_machines_are_read_and_searched() {
    block_on(async {
        let name = "five_thousand_machines_are_read_and_searched";
        let Some(db) = TestDb::create(name).await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let clock = Arc::new(ManualClock::new(NOW * 1000));
        let mut d = directory();
        for i in 0..5_000 {
            computer(
                &mut d,
                &format!("SRV{i:04}"),
                if i % 2 == 0 { "OU=Paris," } else { "OU=Lyon," },
                "Windows Server 2022 Standard",
                "4096",
            );
        }
        account(&mut d, "adm-paul", "512", true);
        let discovery = Discovery::new(
            pool.clone(),
            sources(source(d, "active-directory").await),
            clock,
        );
        let page = |q: &str| MachinesQuery::parse(Some(q)).unwrap();

        // Nothing before a reading, and no other source.
        let unread = discovery.machines(&page("source=corp")).await;
        assert!(matches!(unread, Err(DiscoveryError::Unread(s)) if s == "corp"));
        assert_eq!(discovery.sources().await.unwrap().sources[0].reading, None);
        let unknown = discovery.read(Admin::Database, "lab").await;
        assert!(matches!(unknown, Err(DiscoveryError::Unread(_))));

        let (key, _) = SigningKey::generate().unwrap();
        // Two destinations lead there already, by both ways of naming.
        inventory::create_group(&pool, None, "paris", &[])
            .await
            .unwrap();
        for (name, host, account) in [
            ("paie", "SRV0007.corp.test", "CORP\\Adm-Paul"),
            ("rh", "srv0010", "adm-paul@corp.test"),
        ] {
            inventory::add_resource(&pool, name, host, 22, "paris", &key.verifying_key())
                .await
                .unwrap();
            inventory::add_account(&pool, name, account).await.unwrap();
        }

        let start = Instant::now();
        discovery.read(Admin::Database, "corp").await.unwrap();
        let reading = discovery.sources().await.unwrap().sources[0]
            .reading
            .clone()
            .unwrap();
        println!("5 000 machines lues en {:?}", start.elapsed());
        assert_eq!(
            (reading.machines, reading.known, reading.read_at),
            (5_000, 2, NOW)
        );
        assert_eq!(reading.accounts[0].destinations, 2);

        let start = Instant::now();
        let found = discovery
            .machines(&page(
                "source=corp&q=paris%20srv00&known=no&limit=20&offset=20",
            ))
            .await
            .unwrap();
        println!("une page en {:?}", start.elapsed());
        // 50 of SRV0000 to SRV0099 are in Paris, one of them known.
        assert_eq!((found.total, found.machines.len()), (49, 20));
        let known = discovery
            .machines(&page("source=corp&known=yes"))
            .await
            .unwrap();
        let names: Vec<_> = known
            .machines
            .iter()
            .map(|m| m.destination.clone().unwrap())
            .collect();
        assert_eq!(names, ["paie", "rh"]);

        let told: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_record WHERE event = 'identity.discovered'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(told, 1);
        pool.close().await;
        db.drop_database().await;
    });
}

#[test]
fn a_directory_that_refuses_says_why() {
    block_on(async {
        let source = source(Directory::new(), "active-directory").await;
        let refused = source.discover().await.unwrap_err();
        assert!(
            matches!(refused, IdentityError::ServiceBind { .. }),
            "{refused}"
        );
    });
}
