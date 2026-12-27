//! The messages, strict JSON: an unknown message, an unknown field, a value
//! out of bounds are refused. Decoded once, a message is valid.
//!
//! The release of a secret against a grant is in [`crate::release`].

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_crypto::hybrid::envelope::{self, RecipientPublicKey};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::{self, Signature, SigningKey, VerifyingKey};
use ostena_crypto::sha256;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::checkout::{self, AccountRef, AccountState, ChangeOutcome, CheckoutOrder, MAX_ACCOUNTS};
use crate::destination::Destination;
use crate::frame::MAX_MESSAGE;
use crate::id::Id;
use crate::release::{self, Carried, ReleaseRequest};

/// Version of the protocol, in both `hello` and `pair`.
pub const PROTOCOL: u16 = 1;
/// Most grant verification keys in one set.
pub const MAX_GRANT_KEYS: usize = 16;
/// Most hybrid ones: 2.7 KiB each.
pub const MAX_HYBRID_GRANT_KEYS: usize = 4;
/// Most agents in one `revoke-agents`.
pub const MAX_REVOKED_AGENTS: usize = 256;
/// Most sessions in one `sessions-ended`.
pub const MAX_ENDED_SESSIONS: usize = 256;

const PAIR_DOMAIN: &[u8] = b"ostena/vault/pair/v1\0";
const RENEW_DOMAIN: &[u8] = b"ostena/vault/renew/v1\0";
const KEY_SET_DOMAIN: &[u8] = b"ostena/vault/grant-keys/v1\0";
const HYBRID_KEY_SET_DOMAIN: &[u8] = b"ostena/vault/grant-keys/v2\0";

/// `N` bytes, base64url without padding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(Self)
            .ok_or_else(|| D::Error::custom(format!("base64url de {N} octets attendu")))
    }
}

/// Bytes of a length checked by the message that holds them, base64url
/// without padding.
#[derive(Clone, PartialEq, Eq)]
pub struct Blob(pub Vec<u8>);

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blob({} octets)", self.0.len())
    }
}

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .map(Self)
            .map_err(|_| D::Error::custom("base64url attendu"))
    }
}

/// An ECDSA P-256 public key, on the curve; uncompressed, base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub VerifyingKey);

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Bytes(self.0.to_bytes()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Bytes::<{ p256::PUBLIC_KEY_LEN }>::deserialize(deserializer)?;
        VerifyingKey::from_bytes(&bytes.0)
            .map(Self)
            .map_err(|_| D::Error::custom("clé publique P-256 invalide"))
    }
}

/// The hybrid public key of an agent (ADR-0038, section 6), base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeKey(pub RecipientPublicKey);

impl EnvelopeKey {
    /// SHA-256 of its encoding.
    pub fn sha256(&self) -> [u8; 32] {
        sha256::digest(&self.0.to_bytes())
    }
}

impl Serialize for EnvelopeKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self.0.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for EnvelopeKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Bytes::<{ envelope::PUBLIC_KEY_LEN }>::deserialize(deserializer)?;
        RecipientPublicKey::from_bytes(&bytes.0)
            .map(Self)
            .map_err(|_| D::Error::custom("clé d'enveloppe invalide"))
    }
}

/// One key that verifies the grants of the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantKey {
    /// The key.
    pub public_key: PublicKey,
    /// When it stops verifying (Unix seconds); absent: in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_at: Option<u64>,
}

/// A public key in double signature, ECDSA P-256 and ML-DSA-65; base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey(pub hybrid::VerifyingKey);

impl Serialize for HybridPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self.0.to_bytes()))
    }
}

impl<'de> Deserialize<'de> for HybridPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Bytes::<{ hybrid::PUBLIC_KEY_LEN }>::deserialize(deserializer)?;
        hybrid::VerifyingKey::from_bytes(&bytes.0)
            .map(Self)
            .map_err(|_| D::Error::custom("clé publique hybride invalide"))
    }
}

/// One key that verifies the grants of the core in double signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridGrantKey {
    /// The key.
    pub public_key: HybridPublicKey,
    /// As in [`GrantKey`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_at: Option<u64>,
}

/// The keys that verify the grants of the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantKeys {
    /// Version of the set at the core: it only grows.
    pub version: u64,
    /// The P-256 keys, at least one in use.
    pub keys: Vec<GrantKey>,
    /// The hybrid keys: once one is in use, P-256 alone is refused. Absent
    /// from a core that has none: a former vault then reads the set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hybrid_keys: Vec<HybridGrantKey>,
}

impl GrantKeys {
    /// Why this set is refused, if it is.
    ///
    /// # Errors
    ///
    /// The reason, in French.
    pub fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_GRANT_KEYS).contains(&self.keys.len()) {
            return Err("jeu de clés de vérification des grants : de 1 à 16 clés admises");
        }
        let distinct: BTreeSet<_> = self
            .keys
            .iter()
            .map(|k| k.public_key.0.to_bytes())
            .collect();
        if distinct.len() != self.keys.len() {
            return Err("jeu de clés de vérification des grants : clé en double");
        }
        if self.hybrid_keys.len() > MAX_HYBRID_GRANT_KEYS {
            return Err("jeu de clés de vérification des grants : 4 clés hybrides au plus");
        }
        let distinct: BTreeSet<_> = self
            .hybrid_keys
            .iter()
            .map(|k| k.public_key.0.id())
            .collect();
        if distinct.len() != self.hybrid_keys.len() {
            return Err("jeu de clés de vérification des grants : clé hybride en double");
        }
        if self.keys.iter().all(|k| k.retire_at.is_some()) {
            return Err("jeu de clés de vérification des grants : aucune clé en service");
        }
        Ok(())
    }

    /// SHA-256 of the set, whatever the order of its keys: what the
    /// administrators of the core and of the vault compare.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut keys: Vec<_> = self
            .keys
            .iter()
            .map(|k| (k.public_key.0.to_bytes(), k.retire_at.unwrap_or(0)))
            .collect();
        keys.sort_unstable();
        let mut hybrid: Vec<_> = self
            .hybrid_keys
            .iter()
            .map(|k| (k.public_key.0.id(), k.retire_at.unwrap_or(0)))
            .collect();
        hybrid.sort_unstable();
        let mut hasher = sha256::Hasher::new();
        // Unchanged for a set without hybrid key: already confirmed.
        hasher.update(if hybrid.is_empty() {
            KEY_SET_DOMAIN
        } else {
            HYBRID_KEY_SET_DOMAIN
        });
        hasher.update(&self.version.to_be_bytes());
        if !hybrid.is_empty() {
            hasher.update(&(keys.len() as u64).to_be_bytes());
        }
        for (key, retire_at) in keys {
            hasher.update(&key);
            hasher.update(&retire_at.to_be_bytes());
        }
        for (id, retire_at) in hybrid {
            hasher.update(&id);
            hasher.update(&retire_at.to_be_bytes());
        }
        hasher.finish()
    }
}

/// Who asks to be paired, and what it gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Claim {
    /// The core.
    Core {
        /// What verifies its grants.
        grant_keys: GrantKeys,
    },
    /// A gateway agent.
    Agent {
        /// Its identifier at the core.
        agent: Id,
        /// Its gateway group.
        group: Id,
        /// What the secrets released to it will be encrypted to.
        envelope_key: EnvelopeKey,
    },
}

impl Claim {
    /// A digest of the claim, for the transcript.
    fn digest(&self) -> [u8; 32] {
        match self {
            Self::Core { grant_keys } => {
                sha256::digest_concat(&[b"core\0", &grant_keys.fingerprint()])
            }
            Self::Agent {
                agent,
                group,
                envelope_key,
            } => sha256::digest_concat(&[
                b"agent\0",
                &agent.to_bytes(),
                &group.to_bytes(),
                &envelope_key.sha256(),
            ]),
        }
    }
}

/// What the token proves and the new key signs in a pairing. The nonce and
/// the certificate of the vault bind it to one connection to one vault.
pub fn pair_transcript(
    nonce: &[u8; 32],
    vault_certificate: &[u8; 32],
    token_id: &[u8; 16],
    claim: &Claim,
    public_key: &VerifyingKey,
) -> Vec<u8> {
    [
        PAIR_DOMAIN,
        nonce,
        vault_certificate,
        token_id,
        &claim.digest(),
        &public_key.to_bytes(),
    ]
    .concat()
}

/// What the new key signs in a renewal, bound to one connection of the
/// certificate it replaces.
pub fn renew_transcript(
    nonce: &[u8; 32],
    vault_certificate: &[u8; 32],
    client_certificate: &[u8; 32],
    public_key: &VerifyingKey,
) -> Vec<u8> {
    [
        RENEW_DOMAIN,
        nonce,
        vault_certificate,
        client_certificate,
        &public_key.to_bytes(),
    ]
    .concat()
}

/// Signs a transcript.
///
/// # Errors
///
/// If the library fails.
pub fn sign(
    key: &SigningKey,
    transcript: &[u8],
) -> Result<Bytes<{ p256::SIGNATURE_LEN }>, ostena_crypto::CryptoError> {
    key.sign(transcript).map(|s| Bytes(s.to_bytes()))
}

/// Whether `signature` is the one of `key` over `transcript`.
pub fn verify(
    key: &VerifyingKey,
    transcript: &[u8],
    signature: &Bytes<{ p256::SIGNATURE_LEN }>,
) -> bool {
    key.verify(transcript, &Signature::from_bytes(&signature.0))
        .is_ok()
}

/// The only request of the pairing exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PairRequest {
    /// Pair this client.
    Pair {
        /// [`PROTOCOL`].
        protocol: u16,
        /// Which token.
        token_id: Bytes<16>,
        /// Who asks.
        claim: Claim,
        /// The new key of the client, for its certificate.
        public_key: PublicKey,
        /// HMAC-SHA-256 of [`pair_transcript`] under the secret of the
        /// token, which is never sent.
        proof: Bytes<32>,
        /// Signature of the same bytes by the new key.
        signature: Bytes<{ p256::SIGNATURE_LEN }>,
    },
}

/// The requests of a paired client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PeerRequest {
    /// What the vault knows of this client.
    Status {},
    /// A new certificate, for a new key.
    Renew {
        /// The new key.
        public_key: PublicKey,
        /// Its signature of [`renew_transcript`].
        signature: Bytes<{ p256::SIGNATURE_LEN }>,
    },
    /// The core announces the keys that verify its grants.
    GrantKeys {
        /// The whole set.
        grant_keys: GrantKeys,
    },
    /// The core says which agents it revoked.
    RevokeAgents {
        /// Their identifiers; those the vault does not know are ignored.
        agents: Vec<Id>,
    },
    /// The core says which sessions are over: their secret may be changed.
    SessionsEnded {
        /// The identifiers of their grants; those of no secret released are
        /// ignored.
        grants: Vec<Id>,
    },
    /// An agent asks for the secret of a session.
    Release {
        /// The request.
        request: ReleaseRequest,
    },
    /// The core carries the request of an agent that cannot reach the
    /// vault.
    Relay {
        /// The request.
        carried: Carried,
    },
    /// Show a password to a person: a core that the administrator of the
    /// vault confirmed only (ADR-0038, section 13).
    Checkout {
        /// The signed order.
        order: CheckoutOrder,
    },
    /// Where accounts stand; the same cores only.
    Accounts {
        /// Those of the core, by their names there.
        accounts: Vec<AccountRef>,
    },
    /// Change their passwords without waiting for the date, but never under
    /// a session; the same cores only (ADR-0059).
    Change {
        /// Those of the core, by their names there.
        accounts: Vec<AccountRef>,
    },
}

/// Role of a paired client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// The core.
    Core,
    /// A gateway agent.
    Agent,
}

impl Role {
    /// Its name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Agent => "agent",
        }
    }
}

/// A set of grant keys, as the vault recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySetState {
    /// Its version.
    pub version: u64,
    /// [`GrantKeys::fingerprint`].
    pub fingerprint: Bytes<32>,
}

/// What the vault answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Answer {
    /// First message of every connection.
    Hello {
        /// [`PROTOCOL`].
        protocol: u16,
        /// Random, for the transcripts.
        nonce: Bytes<32>,
    },
    /// The client is paired.
    Paired {
        /// Its identifier: the one of the agent, or one drawn for a core.
        id: Id,
        /// Its certificate, PEM.
        certificate: String,
        /// Start of its validity (Unix seconds).
        not_before: u64,
        /// End of its validity (Unix seconds).
        not_after: u64,
    },
    /// The certificate that replaces the one of this connection.
    Renewed {
        /// PEM.
        certificate: String,
        /// Start of its validity (Unix seconds).
        not_before: u64,
        /// End of its validity (Unix seconds).
        not_after: u64,
    },
    /// Answer to `status`.
    State {
        /// Its identifier.
        id: Id,
        /// Its role.
        role: Role,
        /// Whether an administrator of the vault validated it; an agent
        /// needs no validation.
        confirmed: bool,
        /// End of validity of the certificate of this connection.
        not_after: u64,
        /// The grant keys recorded; a core only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_keys: Option<KeySetState>,
    },
    /// The secret of a session, for one agent only.
    Released {
        /// Its sheet.
        secret: Id,
        /// Its version.
        version: u32,
        /// The secret, encrypted to the envelope key of the agent and bound
        /// to all the rest ([`release::Purpose`]).
        envelope: Blob,
        /// Where it may be presented.
        destinations: Vec<Destination>,
    },
    /// A password for the page of a person.
    Shown {
        /// Its sheet.
        secret: Id,
        /// Its version.
        version: u32,
        /// When it is changed, Unix seconds.
        rotates_at: u64,
        /// The password, encrypted to the page.
        envelope: Blob,
    },
    /// The accounts asked about, in the same order.
    Accounts {
        /// One each.
        states: Vec<AccountState>,
    },
    /// What became of the changes ordered, in the same order.
    Changes {
        /// One each.
        outcomes: Vec<ChangeOutcome>,
    },
    /// Done, nothing to say.
    Done {},
    /// Refused; the connection goes on unless the vault closes it.
    Refused {
        /// `VLT-E` or `GRT-E` (the grant of a release) and three digits.
        code: String,
        /// For the operator.
        message: String,
    },
}

/// A message that can be received: its rules beyond its shape.
pub trait Message: Serialize + DeserializeOwned + PartialEq {
    /// Checks the bounds of the values.
    ///
    /// # Errors
    ///
    /// The reason of the refusal, in French.
    fn check(&self) -> Result<(), &'static str>;
}

fn protocol(version: u16) -> Result<(), &'static str> {
    if version == PROTOCOL {
        Ok(())
    } else {
        Err("version de protocole inconnue")
    }
}

impl Message for PairRequest {
    fn check(&self) -> Result<(), &'static str> {
        let Self::Pair {
            protocol: version,
            claim,
            ..
        } = self;
        protocol(*version)?;
        match claim {
            Claim::Core { grant_keys } => grant_keys.check(),
            Claim::Agent { .. } => Ok(()),
        }
    }
}

impl Message for PeerRequest {
    fn check(&self) -> Result<(), &'static str> {
        match self {
            Self::Status {} | Self::Renew { .. } => Ok(()),
            Self::GrantKeys { grant_keys, .. } => grant_keys.check(),
            Self::RevokeAgents { agents } if (1..=MAX_REVOKED_AGENTS).contains(&agents.len()) => {
                Ok(())
            }
            Self::RevokeAgents { .. } => Err("de 1 à 256 agents admis"),
            Self::SessionsEnded { grants } if (1..=MAX_ENDED_SESSIONS).contains(&grants.len()) => {
                Ok(())
            }
            Self::SessionsEnded { .. } => Err("de 1 à 256 sessions admises"),
            Self::Release { request } => request.check(),
            Self::Relay { carried } => carried.check(),
            Self::Checkout { order } => order.check(),
            Self::Accounts { accounts } | Self::Change { accounts } => {
                checkout::check_accounts(accounts)
            }
        }
    }
}

impl Message for Carried {
    fn check(&self) -> Result<(), &'static str> {
        Self::check(self)
    }
}

fn certificate(pem: &str, not_before: u64, not_after: u64) -> Result<(), &'static str> {
    let plain = pem
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n'));
    if pem.len() > 8 * 1024 || !plain || !pem.starts_with("-----BEGIN CERTIFICATE-----\n") {
        return Err("certificat PEM attendu");
    }
    if not_after <= not_before {
        return Err("validité incohérente");
    }
    Ok(())
}

impl Message for Answer {
    fn check(&self) -> Result<(), &'static str> {
        match self {
            Self::Hello {
                protocol: version, ..
            } => protocol(*version),
            Self::Paired {
                certificate: pem,
                not_before,
                not_after,
                ..
            }
            | Self::Renewed {
                certificate: pem,
                not_before,
                not_after,
            } => certificate(pem, *not_before, *not_after),
            Self::State { .. } | Self::Done {} => Ok(()),
            Self::Released {
                envelope,
                destinations,
                ..
            } => release::check_released(envelope, destinations),
            Self::Shown { envelope, .. } => checkout::check_shown(envelope),
            Self::Accounts { states } if (1..=MAX_ACCOUNTS).contains(&states.len()) => Ok(()),
            Self::Changes { outcomes } if (1..=MAX_ACCOUNTS).contains(&outcomes.len()) => Ok(()),
            Self::Accounts { .. } | Self::Changes { .. } => Err("de 1 à 16 comptes admis"),
            Self::Refused { code, message } => {
                let digits = code
                    .strip_prefix("VLT-E")
                    .or_else(|| code.strip_prefix("GRT-E"))
                    .unwrap_or_default();
                if digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("code de refus inconnu");
                }
                // Shown on the terminal of the operator.
                if message.len() > 1024 || message.chars().any(char::is_control) {
                    return Err("texte de refus trop long ou avec des caractères de contrôle");
                }
                Ok(())
            }
        }
    }
}

/// Decodes and checks a message.
///
/// # Errors
///
/// The reason of the refusal.
pub fn decode<M: Message>(bytes: &[u8]) -> Result<M, String> {
    if bytes.len() > MAX_MESSAGE {
        return Err("message trop long".into());
    }
    let message: M = serde_json::from_slice(bytes).map_err(|e| format!("JSON refusé : {e}"))?;
    message.check()?;
    Ok(message)
}

/// Encodes a message.
///
/// # Errors
///
/// It is out of bounds.
pub fn encode<M: Message>(message: &M) -> Result<Vec<u8>, String> {
    message.check()?;
    let bytes = serde_json::to_vec(message).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_MESSAGE {
        return Err("message trop long".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use ostena_crypto::hybrid::envelope::RecipientKey;
    use proptest::prelude::*;

    use super::*;

    fn key() -> PublicKey {
        PublicKey(SigningKey::generate().unwrap().0.verifying_key())
    }

    fn set(retire: &[Option<u64>]) -> GrantKeys {
        GrantKeys {
            version: 3,
            keys: retire
                .iter()
                .map(|&retire_at| GrantKey {
                    public_key: key(),
                    retire_at,
                })
                .collect(),
            hybrid_keys: vec![],
        }
    }

    fn agent() -> Claim {
        Claim::Agent {
            agent: Id::from_bytes([1; 16]),
            group: Id::from_bytes([2; 16]),
            envelope_key: EnvelopeKey(RecipientKey::generate().unwrap().0.public_key().clone()),
        }
    }

    fn pair(claim: Claim) -> PairRequest {
        PairRequest::Pair {
            protocol: PROTOCOL,
            token_id: Bytes([3; 16]),
            claim,
            public_key: key(),
            proof: Bytes([4; 32]),
            signature: Bytes([5; 64]),
        }
    }

    fn round_trip<M: Message + fmt::Debug>(message: &M) {
        let bytes = encode(message).unwrap();
        assert_eq!(&decode::<M>(&bytes).unwrap(), message);
        // One more field, anywhere at the top: refused.
        let mut text = String::from_utf8(bytes).unwrap();
        text.insert_str(1, "\"more\":1,");
        assert!(decode::<M>(text.as_bytes()).is_err(), "{text}");
    }

    #[test]
    fn the_largest_messages_fit() {
        round_trip(&pair(agent()));
        round_trip(&pair(Claim::Core {
            grant_keys: set(&[None; MAX_GRANT_KEYS]),
        }));
        round_trip(&PeerRequest::RevokeAgents {
            agents: vec![Id::from_bytes([255; 16]); MAX_REVOKED_AGENTS],
        });
        round_trip(&PeerRequest::Status {});
        round_trip(&PeerRequest::GrantKeys {
            grant_keys: set(&[None, Some(u64::MAX)]),
        });
        round_trip(&Answer::Done {});
        round_trip(&Answer::State {
            id: Id::from_bytes([1; 16]),
            role: Role::Core,
            confirmed: false,
            not_after: 7,
            grant_keys: Some(KeySetState {
                version: 1,
                fingerprint: Bytes([9; 32]),
            }),
        });
    }

    #[test]
    fn a_set_of_grant_keys_is_bounded_distinct_and_in_use() {
        assert!(set(&[None]).check().is_ok());
        assert!(set(&[]).check().is_err());
        assert!(set(&[None; MAX_GRANT_KEYS + 1]).check().is_err());
        assert!(set(&[Some(1)]).check().is_err());
        let mut twice = set(&[None]);
        twice.keys.push(twice.keys[0]);
        assert!(twice.check().is_err());
        assert!(encode(&PeerRequest::GrantKeys { grant_keys: twice }).is_err());
    }

    #[test]
    fn the_fingerprint_of_a_set_ignores_the_order_only() {
        let one = set(&[None, Some(5)]);
        let mut other = one.clone();
        other.keys.reverse();
        assert_eq!(one.fingerprint(), other.fingerprint());
        other.version += 1;
        assert_ne!(one.fingerprint(), other.fingerprint());
        other.version -= 1;
        other.keys[0].retire_at = None;
        assert_ne!(one.fingerprint(), other.fingerprint());
        other.keys.pop();
        assert_ne!(one.fingerprint(), other.fingerprint());
    }

    /// Without a hybrid key, a set reads and is confirmed as before; with
    /// one, its fingerprint covers it.
    #[test]
    fn a_hybrid_key_counts_in_the_set() {
        let hybrid = |retire_at| HybridGrantKey {
            public_key: HybridPublicKey(
                hybrid::SigningKey::generate()
                    .unwrap()
                    .0
                    .verifying_key()
                    .clone(),
            ),
            retire_at,
        };
        let classical = set(&[None]);
        let text = serde_json::to_string(&classical).unwrap();
        assert!(!text.contains("hybrid_keys"));

        let mut both = classical.clone();
        both.hybrid_keys = vec![hybrid(None), hybrid(Some(5))];
        both.check().unwrap();
        let text = serde_json::to_string(&both).unwrap();
        assert_eq!(serde_json::from_str::<GrantKeys>(&text).unwrap(), both);
        assert_ne!(both.fingerprint(), classical.fingerprint());
        let mut other = both.clone();
        other.hybrid_keys.reverse();
        assert_eq!(both.fingerprint(), other.fingerprint());
        other.hybrid_keys[0].retire_at = None;
        assert_ne!(both.fingerprint(), other.fingerprint());
        other.hybrid_keys.pop();
        assert_ne!(both.fingerprint(), other.fingerprint());

        both.hybrid_keys = vec![both.hybrid_keys[0].clone(); 2];
        assert!(both.check().is_err(), "twice the same");
        both.hybrid_keys = (0..=MAX_HYBRID_GRANT_KEYS).map(|_| hybrid(None)).collect();
        assert!(both.check().is_err(), "too many");
    }

    #[test]
    fn a_transcript_depends_on_each_of_its_parts() {
        let (claim, public) = (agent(), key().0);
        let base = pair_transcript(&[1; 32], &[2; 32], &[3; 16], &claim, &public);
        let mut moved = claim.clone();
        if let Claim::Agent { group, .. } = &mut moved {
            *group = Id::from_bytes([9; 16]);
        }
        for other in [
            pair_transcript(&[9; 32], &[2; 32], &[3; 16], &claim, &public),
            pair_transcript(&[1; 32], &[9; 32], &[3; 16], &claim, &public),
            pair_transcript(&[1; 32], &[2; 32], &[9; 16], &claim, &public),
            pair_transcript(&[1; 32], &[2; 32], &[3; 16], &moved, &public),
            pair_transcript(&[1; 32], &[2; 32], &[3; 16], &agent(), &public),
            pair_transcript(&[1; 32], &[2; 32], &[3; 16], &claim, &key().0),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn refused_messages() {
        for text in [
            r#"{"type":"release"}"#,
            r#"{"type":"status","type":"status"}"#,
            r#"{"type":"revoke-agents","agents":[]}"#,
            r#"{"type":"status"} {}"#,
            "[]",
            "",
        ] {
            assert!(decode::<PeerRequest>(text.as_bytes()).is_err(), "{text}");
        }
        for text in [
            r#"{"type":"released"}"#,
            r#"{"type":"refused","code":"XXX-E001","message":"m"}"#,
            r#"{"type":"refused","code":"VLT-E0011","message":"m"}"#,
            r#"{"type":"refused","code":"GRT-E1","message":"m"}"#,
            "{\"type\":\"refused\",\"code\":\"VLT-E001\",\"message\":\"\\u001b[2J\"}",
            r#"{"type":"renewed","certificate":"x","not_before":1,"not_after":2}"#,
            r#"{"type":"hello","protocol":2,"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        ] {
            assert!(decode::<Answer>(text.as_bytes()).is_err(), "{text}");
        }
        let long = vec![b' '; MAX_MESSAGE + 1];
        assert!(decode::<PeerRequest>(&long).is_err());
    }

    proptest! {
        #[test]
        fn prop_decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            crate::fuzz(&bytes);
        }

        #[test]
        fn prop_a_changed_byte_never_reads_as_the_same_request(
            at in any::<prop::sample::Index>(),
            to in any::<u8>(),
        ) {
            let message = PeerRequest::RevokeAgents { agents: vec![Id::from_bytes([7; 16])] };
            let mut bytes = encode(&message).unwrap();
            let at = at.index(bytes.len());
            prop_assume!(bytes[at] != to);
            bytes[at] = to;
            crate::fuzz(&bytes);
            prop_assert!(decode::<PeerRequest>(&bytes).map_or(true, |m| m != message));
        }
    }
}
