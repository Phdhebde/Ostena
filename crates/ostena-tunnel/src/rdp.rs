//! What the tunnel carries for the native RDP server of the Windows agent
//! (ADR-0028).
//!
//! - **Listener key**: the agent sends the public key of its native
//!   listener with the DNS names it serves and a proof of possession, a
//!   signature by that key over a domain prefix, the SHA-256 of the current
//!   tunnel certificate, the key and the names (the model of the SSH host
//!   key). The core certifies it with its listener authority and sends the
//!   chain back in [`CoreMessage::RdpListenerCertificate`].
//! - **Direct grants**: pushed by the core at their issuance, kept in
//!   memory by the agent until they expire.
//!
//! [`CoreMessage::RdpListenerCertificate`]: crate::control::CoreMessage

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_crypto::p256::{self, Signature, SigningKey, VerifyingKey};

use crate::control::{AgentMessage, p256_point};
use crate::error::TunnelError;

const DOMAIN: &[u8] = b"ostena-rdp-listener-key-v1\0";

fn message(
    tunnel_certificate: &[u8; 32],
    public: &[u8; p256::PUBLIC_KEY_LEN],
    names: &[String],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + p256::PUBLIC_KEY_LEN + 64);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(tunnel_certificate);
    m.extend_from_slice(public);
    for name in names {
        // Names are DNS names (no NUL): the separator is unambiguous.
        m.extend_from_slice(name.as_bytes());
        m.push(0);
    }
    m
}

/// The `rdp_listener_key` message for `key` and `names`, bound to the
/// SHA-256 of the certificate of the tunnel it travels on.
///
/// # Errors
///
/// If the signature fails.
pub fn listener_key_message(
    key: &SigningKey,
    names: &[String],
    tunnel_certificate: &[u8; 32],
) -> Result<AgentMessage, TunnelError> {
    let public = key.verifying_key().to_bytes();
    let proof = key
        .sign(&message(tunnel_certificate, &public, names))
        .map_err(|e| TunnelError::Io(e.to_string()))?;
    Ok(AgentMessage::RdpListenerKey {
        p256_public: URL_SAFE_NO_PAD.encode(public),
        proof: URL_SAFE_NO_PAD.encode(proof.to_bytes()),
        names: names.to_vec(),
    })
}

/// Core side: the key of an `rdp_listener_key` message received on the
/// tunnel of the certificate `tunnel_certificate`, after checking the proof
/// of possession over the key and the names.
///
/// # Errors
///
/// [`TunnelError::ProofOfPossession`].
pub fn verify_listener_key(
    p256_public: &str,
    proof: &str,
    names: &[String],
    tunnel_certificate: &[u8; 32],
) -> Result<VerifyingKey, TunnelError> {
    let key = p256_point("p256_public", p256_public).map_err(|_| TunnelError::ProofOfPossession)?;
    let signature: [u8; p256::SIGNATURE_LEN] = URL_SAFE_NO_PAD
        .decode(proof)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(TunnelError::ProofOfPossession)?;
    key.verify(
        &message(tunnel_certificate, &key.to_bytes(), names),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| TunnelError::ProofOfPossession)?;
    Ok(key)
}

/// A direct grant pushed by the core. `Debug` hides the grant.
#[derive(Clone)]
pub struct DirectGrant {
    /// Account, before `#`.
    pub account: String,
    /// Resource, after `#`.
    pub target: String,
    /// The grant, text form (the password of the client).
    pub grant: std::sync::Arc<ostena_common::secret::SecretString>,
    /// End of validity, Unix seconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for DirectGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectGrant")
            .field("account", &self.account)
            .field("target", &self.target)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The certificate of the listener pushed by the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerCertificate {
    /// The chain, PEM.
    pub pem: String,
    /// End of validity, Unix seconds.
    pub not_after: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proof_binds_the_key_the_names_and_the_tunnel() {
        let (key, _) = SigningKey::generate().unwrap();
        let names = vec!["gw01.corp.example".to_owned()];
        let tunnel = [7u8; 32];
        let AgentMessage::RdpListenerKey {
            p256_public,
            proof,
            names: sent,
        } = listener_key_message(&key, &names, &tunnel).unwrap()
        else {
            panic!("listener key expected");
        };
        assert_eq!(sent, names);
        let verified = verify_listener_key(&p256_public, &proof, &names, &tunnel).unwrap();
        assert_eq!(verified.to_bytes(), key.verifying_key().to_bytes());
        // Another tunnel, other names: refused.
        assert!(verify_listener_key(&p256_public, &proof, &names, &[8; 32]).is_err());
        let other = vec!["core.corp.example".to_owned()];
        assert!(verify_listener_key(&p256_public, &proof, &other, &tunnel).is_err());
    }
}
