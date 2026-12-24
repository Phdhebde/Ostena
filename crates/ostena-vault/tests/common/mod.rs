//! Shared helpers. The tests need PostgreSQL: see `ostena_vault::testing`.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, not all used by each test binary"
)]

pub mod targets;

use std::time::Duration;

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_vault::journal::Actor;
use ostena_vault::sheet::{Destination, Kind, Scope, Settings};
use ostena_vault::vault::{Options, Outcome, Purpose, Vault};
use ostena_vault::{Id, VaultError};

pub use ostena_vault::testing::{TestDb, block_on};

pub fn secret(text: &str) -> SecretBytes {
    SecretBytes::from(text.as_bytes().to_vec())
}

/// The shares as typed by their custodians.
pub fn typed(shares: &[SecretString]) -> Vec<String> {
    shares
        .iter()
        .map(|s| {
            // SECRET-EXPOSURE: throwaway shares of a test vault.
            #[expect(clippy::disallowed_methods)]
            let text = s.expose_secret().to_owned();
            text
        })
        .collect()
}

/// Who acts in the tests.
pub const ROOT: Actor = Actor::Admin(0);

/// A service started on the database.
pub async fn vault(db: &TestDb) -> Vault {
    with_options(db, Options::default()).await
}

pub async fn with_options(db: &TestDb, options: Options) -> Vault {
    let vault = Vault::new(db.pool().await, options);
    vault.start().await.unwrap();
    vault
}

/// A vault with a short life of its incomplete entries.
pub async fn impatient(db: &TestDb, share_ttl: Duration) -> Vault {
    let options = Options {
        share_ttl,
        ..Options::default()
    };
    with_options(db, options).await
}

pub async fn init(vault: &Vault) -> Vec<String> {
    let (_, shares) = vault.init(ROOT, 5, 3, false).await.unwrap();
    typed(&shares)
}

/// Gives the shares one by one; the outcome of the last one.
pub async fn give(
    vault: &Vault,
    purpose: Purpose,
    shares: &[String],
) -> Result<Outcome, VaultError> {
    let mut last = Err(VaultError::Share("aucune"));
    for (i, share) in shares.iter().enumerate() {
        last = vault.submit(ROOT, purpose, &secret(share)).await;
        if i + 1 < shares.len() {
            assert!(
                matches!(last, Ok(Outcome::Waiting { given, .. }) if given == i + 1),
                "share {i}: {:?}",
                last.err()
            );
        }
    }
    last
}

pub async fn unseal(vault: &Vault, shares: &[String]) {
    let outcome = give(vault, Purpose::Unseal {}, &shares[..3]).await.unwrap();
    assert!(matches!(outcome, Outcome::Unsealed));
}

/// Everything done, up to the unsealing. Returns the shares.
pub async fn open(db: &TestDb) -> (Vault, Vec<String>) {
    let vault = vault(db).await;
    let shares = init(&vault).await;
    unseal(&vault, &shares).await;
    (vault, shares)
}

pub fn scope(account: &str) -> Scope {
    Scope {
        kind: Kind::Password,
        resources: vec![Id::from_bytes([1; 16]), Id::from_bytes([2; 16])],
        account: account.into(),
        groups: vec![Id::from_bytes([3; 16])],
        destinations: vec![
            Destination::parse("srv1.corp.example:3389,pki-name=srv1.corp.example").unwrap(),
        ],
        settings: Settings {
            label: format!("label of {account}"),
            rotation: None,
            checkout: None,
        },
    }
}

/// The sheet of `account` for SSH: same resources, same groups.
pub fn ssh_scope(account: &str) -> Scope {
    let host_key = format!(
        "srv1.corp.example:22,ssh-host-key=SHA256:{}",
        "A".repeat(43)
    );
    Scope {
        kind: Kind::SshCertificate,
        destinations: vec![Destination::parse(&host_key).unwrap()],
        ..scope(account)
    }
}

/// `result` failed with `code`.
#[track_caller]
pub fn refused<T>(result: Result<T, VaultError>, code: &str) {
    match result {
        Ok(_) => panic!("accepted instead of {code}"),
        Err(e) => assert_eq!(e.code(), code, "{e}"),
    }
}
