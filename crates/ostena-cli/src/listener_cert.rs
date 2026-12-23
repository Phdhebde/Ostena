//! The certificate of the native listeners of the agent (ADR-0028,
//! ADR-0029): one key and one certificate per agent, shared by the native
//! RDP server and the native VNC listener.
//!
//! The listener key (ECDSA P-256) is created at the first start, private
//! file `rdp_listener_key` of the state directory (its name predates the
//! VNC listener). It is sent with the names of the native listeners
//! (the union of `[agent.rdp_native]`, `[agent.vnc_native]` and
//! `[agent.rd_gateway]`) and its
//! proof of possession (bound to the tunnel certificate) on every
//! connection to the core, and again at two thirds of the validity of the
//! certificate; the core answers with the certificate of its listener
//! authority (`[core.rdp_native]`). Before the first certificate, a native
//! connection is closed at once (nothing to present).

use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::AgentConfig;
use ostena_common::secret::SecretBytes;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::tls::Identity;
use ostena_tunnel::link::AgentLink;
use ostena_tunnel::rdp::ListenerCertificate;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// File of the listener key, in the state directory.
const LISTENER_KEY: &str = "rdp_listener_key";
/// Delay before the listener key is sent again when no certificate came.
const CERTIFICATE_RETRY: Duration = Duration::from_secs(300);

/// The certified identity of the native listeners.
pub(crate) type Certified = watch::Receiver<Option<Arc<Identity>>>;

fn unix_now() -> u64 {
    ostena_grant::unix_now()
}

/// The names of the listener certificate: those of every native listener,
/// sorted, without duplicates (case ignored); empty without one.
pub(crate) fn names(agent: &AgentConfig) -> Vec<String> {
    let mut names: Vec<String> = agent
        .rdp_native
        .iter()
        .flat_map(|n| n.names.iter())
        .chain(agent.vnc_native.iter().flat_map(|n| n.names.iter()))
        .chain(agent.rd_gateway.iter().flat_map(|n| n.names.iter()))
        .map(|n| n.to_ascii_lowercase())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Reads the listener key, created at the first start (private file).
pub(crate) fn listener_key(agent: &AgentConfig) -> Result<(SigningKey, SecretBytes), String> {
    let path = agent.state_dir().join(LISTENER_KEY);
    if !path.exists() {
        let (_, pkcs8) = SigningKey::generate().map_err(|e| e.to_string())?;
        let pem = ostena_crypto::pki::pem_private_key(&pkcs8);
        // SECRET-EXPOSURE: written once, to a file created with its final rights.
        #[expect(clippy::disallowed_methods)]
        ostena_platform::private_file::create(
            &path,
            pem.expose_secret(),
            ostena_platform::private_file::Reader::CurrentProcess,
        )
        .map_err(|e| format!("{} : {e}", path.display()))?;
        tracing::info!(event = "agent.rdp_listener_key_created", path = %path.display());
    }
    let unreadable = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let pem = SecretBytes::from(std::fs::read(&path).map_err(|e| unreadable(&e))?);
    let pkcs8 = ostena_crypto::pki::pkcs8_from_pem(&pem).map_err(|e| unreadable(&e))?;
    let key = SigningKey::from_pkcs8(&pkcs8).map_err(|e| unreadable(&e))?;
    Ok((key, pem))
}

/// When to ask again: at two thirds of the validity left.
fn renewal_at(not_after: u64, now: u64) -> u64 {
    now + not_after.saturating_sub(now) * 2 / 3
}

/// Sends the listener key on every connection to the core and at two
/// thirds of the validity of its certificate; publishes the identity of
/// each certificate received that goes with the key. `unusable` is the
/// code logged for a certificate that does not.
pub(crate) fn follow(
    link: Arc<AgentLink>,
    mut certificates: watch::Receiver<Option<ListenerCertificate>>,
    (key, key_pem): (SigningKey, SecretBytes),
    names: Vec<String>,
    unusable: &'static str,
) -> (Certified, JoinHandle<()>) {
    let (out, certified) = watch::channel(None);
    let task = tokio::spawn(async move {
        let mut connected = link.subscribe_connected();
        let mut next = 0u64;
        loop {
            let connection = *connected.borrow_and_update();
            if let Some(connection) = connection
                && unix_now() >= next
            {
                let sent = match ostena_tunnel::rdp::listener_key_message(
                    &key,
                    &names,
                    &connection.certificate_sha256,
                ) {
                    Ok(message) => link.send(&message).await,
                    Err(e) => Err(e),
                };
                match sent {
                    Ok(()) => {
                        tracing::info!(event = "agent.rdp_listener_key_sent", names = ?names);
                    }
                    Err(e) => tracing::warn!(
                        event = "agent.rdp_listener_key_unsent",
                        code = e.code(),
                        "clé d'écoute non transmise au core : {e}"
                    ),
                }
                next = unix_now() + CERTIFICATE_RETRY.as_secs();
            }
            let wait = Duration::from_secs(next.saturating_sub(unix_now()).clamp(1, 3600));
            tokio::select! {
                changed = connected.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // A new connection: a new tunnel certificate to bind.
                    next = 0;
                }
                changed = certificates.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let Some(certificate) = certificates.borrow_and_update().clone() else {
                        continue;
                    };
                    match Identity::from_pem(certificate.pem.as_bytes(), &key_pem) {
                        Ok(identity) => {
                            tracing::info!(
                                event = "agent.rdp_listener_certified",
                                not_after = certificate.not_after,
                                "certificat d'écoute en place"
                            );
                            out.send_replace(Some(Arc::new(identity)));
                            next = renewal_at(certificate.not_after, unix_now());
                        }
                        Err(e) => tracing::warn!(
                            event = "agent.rdp_listener_certificate_refused",
                            code = unusable,
                            "certificat d'écoute inutilisable : {e}"
                        ),
                    }
                }
                () = tokio::time::sleep(wait) => {}
            }
        }
    });
    (certified, task)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_listener_key_is_sent_again_at_two_thirds() {
        assert_eq!(super::renewal_at(3_000 + 1_000, 1_000), 3_000);
        assert_eq!(super::renewal_at(500, 1_000), 1_000);
    }
}
