//! The running vault: checks at start, control socket, maintenance.
//!
//! It starts sealed. It listens on the local socket, and on the network at
//! `vault.listen` ([`crate::net`]) if there is one.

use std::sync::Arc;

use ostena_common::config::{Mode, VaultConfig, pair::parse_fingerprint};
use ostena_common::secret::SecretBytes;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::control::{Answer, Listener, PeerAction, Request};
use crate::db::{self, Role};
use crate::error::VaultError;
use crate::journal::Actor;
use crate::net::{Limits, Network};
use crate::rotation::{RotationAction, Targets};
use crate::ssh::replacement::{Seen, SshCaAction};
use crate::vault::{Options, Outcome, RotationOptions, Vault, hex};

/// Commands served at once.
const MAX_CALLERS: usize = 8;

/// The swap areas of `/proc/swaps`: a page that holds a key could be
/// written there.
fn swap_areas(proc_swaps: &str) -> Vec<&str> {
    proc_swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .collect()
}

fn check_swap(mode: Mode) -> Result<(), VaultError> {
    let text = std::fs::read_to_string("/proc/swaps")
        .map_err(|e| VaultError::Startup(format!("/proc/swaps : {e}")))?;
    let areas = swap_areas(&text);
    if areas.is_empty() {
        return Ok(());
    }
    let areas = areas.join(", ");
    if mode == Mode::Production {
        return Err(VaultError::Startup(format!(
            "espace d'échange actif ({areas}) : une clé pourrait être écrite sur le disque ; \
             désactivez-le (swapoff -a)"
        )));
    }
    tracing::warn!(event = "vault.swap_active", %areas, "espace d'échange actif, toléré en développement");
    Ok(())
}

/// Runs the vault until `stop`. `ready` is called once it listens.
/// `targets` joins the machines whose passwords are rotated; without it, or
/// without `[vault.rotation]`, none is.
///
/// # Errors
///
/// [`VaultError`]: swap, database, roles, another service running, socket,
/// start that cannot be recorded in the journal.
pub async fn run(
    config: &VaultConfig,
    mode: Mode,
    targets: Option<Arc<dyn Targets>>,
    ready: impl FnOnce(),
    stop: impl Future<Output = ()>,
) -> Result<(), VaultError> {
    check_swap(mode)?;
    let pool = db::connect(&config.database, mode, Role::App).await?;
    db::require_up_to_date(&pool).await?;
    db::enforce(&pool, &config.database, mode).await?;
    let held = db::hold(&pool).await?;
    let listener = Listener::bind(&config.control_socket)?;
    let options = Options {
        limits: config.limits,
        rotation: config.rotation.as_ref().map(RotationOptions::from),
        ..Options::default()
    };
    let vault = Arc::new(Vault::new(pool.clone(), options));
    let network = match config.listen {
        None => None,
        Some(address) => {
            let limits = Limits::default();
            Some(Network::bind(address, &config.state_dir, Arc::clone(&vault), limits).await?)
        }
    };
    vault.start().await?;
    let status = vault.status().await?;
    tracing::info!(
        event = "vault.started",
        version = ostena_common::VERSION,
        state = %status.state,
        "coffre démarré"
    );
    let maintenance = tokio::spawn({
        let vault = Arc::clone(&vault);
        async move { vault.maintain().await }
    });
    let targets = targets.filter(|_| config.rotation.is_some());
    let server = tokio::spawn(serve(listener, Arc::clone(&vault), targets.clone()));
    let rotation = targets.map(|targets| {
        let vault = Arc::clone(&vault);
        tokio::spawn(async move { vault.run_rotations(&*targets).await })
    });
    let network = network.map(|n| tokio::spawn(n.run()));
    ready();
    stop.await;
    if let Some(network) = network {
        // Its connections end with it.
        network.abort();
        let _ = network.await;
    }
    server.abort();
    let _ = server.await;
    if let Some(rotation) = rotation {
        // Wherever it is: it goes on from its last stage.
        rotation.abort();
        let _ = rotation.await;
    }
    maintenance.abort();
    let _ = maintenance.await;
    vault.stop().await;
    drop(held);
    pool.close().await;
    tracing::info!(event = "vault.stopped", "coffre arrêté");
    Ok(())
}

/// Answers the callers until aborted. `targets` joins the machines that a
/// command tries.
pub async fn serve(listener: Listener, vault: Arc<Vault>, targets: Option<Arc<dyn Targets>>) {
    let slots = Arc::new(Semaphore::new(MAX_CALLERS));
    loop {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        let mut caller = match listener.accept().await {
            Ok(caller) => caller,
            Err(e) => {
                tracing::warn!(event = "vault.control_error", code = e.code(), "{e}");
                // Not a busy loop when the descriptors run out.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let vault = Arc::clone(&vault);
        let targets = targets.clone();
        tokio::spawn(async move {
            let uid = caller.uid;
            let result = match caller.request().await {
                Ok((request, secret)) => {
                    let result = handle(&vault, targets.as_deref(), uid, request, &secret).await;
                    if let Err(e) = &result {
                        tracing::warn!(
                            event = "vault.command_refused",
                            uid,
                            code = e.code(),
                            "{e}"
                        );
                    }
                    result
                }
                Err(e) => Err(e),
            };
            if let Err(e) = caller.answer(result).await {
                tracing::warn!(event = "vault.control_error", uid, code = e.code(), "{e}");
            }
            drop(slot);
        });
    }
}

fn value(v: &impl serde::Serialize) -> Result<Answer, VaultError> {
    serde_json::to_value(v)
        .map(Answer::new)
        .map_err(|e| VaultError::Control(e.to_string()))
}

/// One share per line, for the secret part of an answer.
fn lines(shares: &[ostena_common::secret::SecretString]) -> SecretBytes {
    // Sized at once: never moved, so no copy is left behind.
    let mut out = Vec::with_capacity(shares.len() * 128);
    for share in shares {
        // SECRET-EXPOSURE: shown once to the custodians, through the socket.
        #[expect(clippy::disallowed_methods)]
        out.extend_from_slice(share.expose_secret().as_bytes());
        out.push(b'\n');
    }
    SecretBytes::from(out)
}

/// Runs one command of caller `uid`. What changes something is recorded in
/// the sealed journal by [`Vault`], and logged here.
async fn handle(
    vault: &Vault,
    targets: Option<&dyn Targets>,
    uid: u32,
    request: Request,
    secret: &SecretBytes,
) -> Result<Answer, VaultError> {
    let by = Actor::Admin(uid);
    match request {
        Request::Status {} => value(&vault.status().await?),
        Request::Init {
            shares,
            threshold,
            restart,
        } => {
            let (id, parts) = vault.init(by, shares, threshold, restart).await?;
            tracing::info!(event = "vault.initialised", uid, vault = %id, shares, threshold);
            Ok(Answer {
                value: json!({ "vault": id }),
                secret: lines(&parts),
            })
        }
        Request::Share { purpose } => share(vault, uid, purpose, secret).await,
        Request::CancelEntry {} => {
            let erased = vault.cancel_entry(by).await;
            tracing::info!(event = "vault.entry_cancelled", uid, erased);
            Ok(Answer::new(json!({ "erased": erased })))
        }
        Request::Seal {} => {
            let was_open = vault.seal(by).await;
            tracing::info!(event = "vault.sealed", uid, was_open);
            Ok(Answer::new(json!({ "was_open": was_open })))
        }
        Request::RekeyCancel {} => {
            vault.rekey_cancel(by).await?;
            tracing::info!(event = "vault.rekey_cancelled", uid);
            Ok(Answer::new(json!({})))
        }
        Request::SecretCreate { scope } => {
            let account = scope.account.clone();
            let id = vault.create(by, scope, secret).await?;
            tracing::info!(event = "vault.record_created", uid, record = %id, %account);
            Ok(Answer::new(json!({ "id": id })))
        }
        Request::SecretVersion { id } => {
            let version = vault.add_version(by, id, secret).await?;
            tracing::info!(event = "vault.version_added", uid, record = %id, version);
            Ok(Answer::new(json!({ "version": version })))
        }
        Request::SecretDisable { id } => {
            vault.disable(by, id).await?;
            tracing::info!(event = "vault.record_disabled", uid, record = %id);
            Ok(Answer::new(json!({})))
        }
        Request::SecretShow { id } => value(&vault.show(id).await?),
        Request::SecretList { after } => value(&vault.list(after).await?),
        Request::SecretCheck {} => {
            let checked = vault.check(by).await?;
            tracing::info!(
                event = "vault.checked",
                uid,
                records = checked.secrets,
                versions = checked.versions,
                altered = checked.altered
            );
            value(&checked)
        }
        Request::SshAuthority {} => value(&vault.ssh_authority().await?),
        Request::SshCa { action } => ssh_ca(vault, targets, uid, action).await,
        Request::Peer { action } => peer(vault, uid, action).await,
        Request::Rotation { action } => rotation(vault, uid, action).await,
        Request::Checkout { action } => {
            tracing::warn!(event = "vault.checkout_set", uid, ?action);
            vault.checkout_set(by, action).await?;
            Ok(Answer::new(json!({})))
        }
        Request::JournalStatus {} => value(&vault.journal_status().await?),
        Request::JournalExport { from_head, names } => {
            journal_export(vault, uid, from_head, names).await
        }
        Request::JournalPage { after, through } => value(&vault.export_page(after, through).await?),
        Request::JournalNames {
            first_seq,
            last_seq,
            after,
        } => value(
            &vault
                .export_names(first_seq, last_seq, after.as_deref())
                .await?,
        ),
        Request::JournalUpgradeKey {} => {
            vault.upgrade_signing_key(by).await?;
            Ok(Answer::new(json!({})))
        }
        Request::JournalAcknowledge { first_seq } => {
            let signed = vault.acknowledge_break(by, first_seq).await?;
            tracing::warn!(
                event = "vault.journal_break_acknowledged",
                uid,
                first_seq,
                signed
            );
            Ok(Answer::new(json!({ "signed": signed })))
        }
    }
}

async fn journal_export(
    vault: &Vault,
    uid: u32,
    from_head: Option<u64>,
    names: bool,
) -> Result<Answer, VaultError> {
    let start = vault
        .export_start(Actor::Admin(uid), from_head, names)
        .await?;
    tracing::info!(
        event = "vault.journal_exported",
        uid,
        first_seq = start.first_seq,
        last_seq = start.through.seq,
        names
    );
    value(&start)
}

async fn peer(vault: &Vault, uid: u32, action: PeerAction) -> Result<Answer, VaultError> {
    let by = Actor::Admin(uid);
    match action {
        PeerAction::Invite { whom, label } => {
            let made = vault.peer_invite(by, whom, label).await?;
            tracing::info!(event = "vault.peer_invited", uid, peer = %made.peer);
            Ok(Answer {
                value: json!({ "id": made.peer, "ttl_secs": made.ttl_secs }),
                secret: made.token,
            })
        }
        PeerAction::Confirm { id, fingerprint } => {
            let fingerprint = parse_fingerprint(&fingerprint).ok_or_else(|| {
                VaultError::Invalid("empreinte de 64 chiffres hexadécimaux attendue".into())
            })?;
            vault.peer_confirm(by, id, fingerprint).await?;
            tracing::info!(event = "vault.peer_confirmed", uid, peer = %id);
            Ok(Answer::new(json!({})))
        }
        PeerAction::Addresses { id, addresses } => {
            vault.peer_addresses(by, id, &addresses).await?;
            tracing::info!(event = "vault.peer_addresses_set", uid, peer = %id);
            Ok(Answer::new(json!({})))
        }
        PeerAction::Revoke { id } => {
            let revoked = vault.peer_revoke(by, id).await?;
            Ok(Answer::new(json!({ "revoked": revoked })))
        }
        PeerAction::List { after } => value(&vault.peer_list(after).await?),
    }
}

async fn ssh_ca(
    vault: &Vault,
    targets: Option<&dyn Targets>,
    uid: u32,
    action: SshCaAction,
) -> Result<Answer, VaultError> {
    let by = Actor::Admin(uid);
    let seen = |target: &str, seen: &Seen| {
        tracing::info!(
            event = "vault.ssh_access_checked",
            uid,
            target,
            former = seen.former,
            new = seen.new
        );
        value(seen)
    };
    match action {
        SshCaAction::Status { skip } => return value(&vault.ssh_replacement(skip).await?),
        SshCaAction::Probe { access } => {
            let targets = targets.ok_or_else(|| {
                VaultError::Invalid(
                    "ce coffre ne joint aucune cible ([vault.rotation] absente) : donnez le \
                     fichier de la cible (ostena vault ssh-ca confirm)"
                        .into(),
                )
            })?;
            let target = access.to_string();
            return seen(&target, &vault.ssh_probe(by, targets, access).await?);
        }
        SshCaAction::Confirm { server, file } => {
            return seen(&server, &vault.ssh_confirm(by, &server, &file).await?);
        }
        SshCaAction::Prepare {} => {
            let fingerprint = vault.ssh_prepare(by).await?;
            tracing::warn!(event = "vault.ssh_authority_prepared", uid, %fingerprint);
            return value(&fingerprint);
        }
        SshCaAction::Switch {} => {
            vault.ssh_switch(by).await?;
            tracing::warn!(event = "vault.ssh_authority_switched", uid);
        }
        SshCaAction::Revert {} => {
            vault.ssh_revert(by).await?;
            tracing::warn!(event = "vault.ssh_authority_reverted", uid);
        }
        SshCaAction::Withdraw { fingerprint } => {
            vault.ssh_withdraw(by, &fingerprint).await?;
            tracing::warn!(event = "vault.ssh_authority_destroyed", uid, %fingerprint);
        }
        SshCaAction::Cancel {} => {
            let fingerprint = vault.ssh_cancel(by).await?;
            tracing::warn!(event = "vault.ssh_authority_destroyed", uid, %fingerprint);
            return value(&fingerprint);
        }
    }
    Ok(Answer::new(json!({})))
}

async fn rotation(vault: &Vault, uid: u32, action: RotationAction) -> Result<Answer, VaultError> {
    let by = Actor::Admin(uid);
    match action {
        RotationAction::Set { id, rotation } => {
            let method = rotation.method.name();
            vault.rotation_set(by, id, rotation).await?;
            tracing::info!(event = "vault.rotation_set", uid, sheet = %id, method);
        }
        RotationAction::Unset { id } => {
            vault.rotation_unset(by, id).await?;
            tracing::info!(event = "vault.rotation_set", uid, sheet = %id, method = "none");
        }
        RotationAction::Order { id, order } => {
            vault.rotation_order(by, id, order).await?;
            tracing::info!(event = "vault.rotation_ordered", uid, sheet = %id, ?order);
        }
        RotationAction::Status { after } => return value(&vault.rotation_status(after).await?),
    }
    Ok(Answer::new(json!({})))
}

async fn share(
    vault: &Vault,
    uid: u32,
    purpose: crate::vault::Purpose,
    secret: &SecretBytes,
) -> Result<Answer, VaultError> {
    let name = purpose.name();
    let answer = |result: &str| Answer::new(json!({ "result": result }));
    Ok(
        match vault.submit(Actor::Admin(uid), purpose, secret).await? {
            Outcome::Waiting { given, needed } => {
                tracing::info!(
                    event = "vault.share_given",
                    uid,
                    purpose = name,
                    given,
                    needed
                );
                Answer::new(json!({ "result": "waiting", "given": given, "needed": needed }))
            }
            Outcome::Unsealed => {
                tracing::info!(event = "vault.unsealed", uid);
                answer("unsealed")
            }
            Outcome::NewShares(parts) => {
                tracing::info!(event = "vault.rekey_started", uid, shares = parts.len());
                Answer {
                    value: json!({ "result": "new-shares" }),
                    secret: lines(&parts),
                }
            }
            Outcome::Rekeyed => {
                tracing::info!(event = "vault.rekeyed", uid);
                answer("rekeyed")
            }
            Outcome::Rotated(kid) => {
                tracing::info!(event = "vault.master_rotated", uid, kid = %hex(kid));
                Answer::new(json!({ "result": "rotated", "master_key": hex(kid) }))
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_areas_are_listed() {
        let header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert_eq!(swap_areas(header), [""; 0]);
        let one = format!("{header}/dev/dm-1                               partition\t1\t0\t-2\n");
        assert_eq!(swap_areas(&one), ["/dev/dm-1"]);
    }
}
