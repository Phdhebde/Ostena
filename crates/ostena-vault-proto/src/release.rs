//! The release of a secret against a grant (ADR-0038, sections 5 and 6):
//! what an agent signs, what the vault encrypts, on the direct path and
//! through the core.
//!
//! **What the relay cannot do.** The request is signed by the key of the
//! certificate of the agent at the vault, over all of it. The secret comes
//! back in a hybrid envelope for the key that this agent gave with its
//! token. The associated data of the envelope name the agent, the grant,
//! the secret, its version, the nonce of the request **and the
//! destinations**: these are sent in clear next to it, and a relay that
//! changed them would have the secret presented to a machine of its
//! choice.
//!
//! An envelope does not say who made it. A relay may put a value of its own
//! in one, bound to destinations of its own: it then has its own value
//! presented where it chose, and learns nothing.

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::{RecipientKey, RecipientPublicKey};
use ostena_crypto::p256::{self, SigningKey, VerifyingKey};
use ostena_crypto::tls::{self, CertificateDer, Identity};
use ostena_crypto::{CryptoError, pki, sha256};
use serde::{Deserialize, Serialize};

use crate::destination::{Destination, MAX_DESTINATIONS};
use crate::error::LinkError;
use crate::id::Id;
use crate::message::{
    Answer, Blob, Bytes, Claim, PROTOCOL, PairRequest, PublicKey, pair_transcript,
    renew_transcript, sign, verify,
};
use crate::token::PairingToken;

/// Lengths of a signed grant (ADR-0004), in v2 then in v3, in double
/// signature.
pub const GRANT_LENS: [usize; 2] = [184, 3501];
/// Longest account, in bytes.
pub const MAX_ACCOUNT: usize = 1024;
/// Longest certificate of a client, in bytes.
const MAX_CERTIFICATE: usize = 2048;
/// Longest envelope: the longest secret of a vault (4096 bytes) in one.
const MAX_ENVELOPE: usize = 6 * 1024;

const RELEASE_DOMAIN: &[u8] = b"ostena/vault/release/v1\0";
const RELEASE_SSH_DOMAIN: &[u8] = b"ostena/vault/release-ssh/v1\0";
const SSH_KEY_DOMAIN: &[u8] = b"ostena/vault/ssh-key/v1\0";
const ENVELOPE_DOMAIN: &[u8] = b"ostena/vault/envelope/v1\0";
const DESTINATIONS_DOMAIN: &[u8] = b"ostena/vault/destinations/v1\0";

/// The key that a session authenticates with on an SSH target: made by the
/// agent for this session, never written, certified by the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionKey {
    /// Its public half.
    pub public_key: PublicKey,
    /// Signature of the request by this key: the agent holds it.
    pub possession: Bytes<{ p256::SIGNATURE_LEN }>,
}

/// An agent asks for the secret of the session that a grant opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRequest {
    /// Certificate of the agent at the vault, DER.
    pub certificate: Blob,
    /// The signed grant, as the core gave it.
    pub grant: Blob,
    /// The login session the grant is bound to.
    pub login_session: Id,
    /// The account on the target.
    pub account: String,
    /// Random: the answer is bound to it.
    pub nonce: Bytes<32>,
    /// The key to certify: SSH sessions only, which receive a certificate
    /// and no secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<Box<SessionKey>>,
    /// Signature of all the above by the key of the certificate.
    pub signature: Bytes<{ p256::SIGNATURE_LEN }>,
}

fn transcript(
    domain: &[u8],
    certificate: &[u8; 32],
    grant: &[u8],
    login_session: Id,
    account: &str,
    nonce: &[u8; 32],
    key: &[u8],
) -> Vec<u8> {
    [
        domain,
        certificate,
        &sha256::digest(grant),
        &login_session.to_bytes(),
        &(account.len() as u64).to_be_bytes(),
        account.as_bytes(),
        nonce,
        key,
    ]
    .concat()
}

impl ReleaseRequest {
    /// The request of the agent `identity` for a password, signed.
    ///
    /// # Errors
    ///
    /// [`LinkError::Crypto`].
    pub fn new(
        identity: &Identity,
        grant: &[u8],
        login_session: Id,
        account: &str,
    ) -> Result<Self, LinkError> {
        Self::signed(identity, grant, login_session, account, None)
    }

    /// The request of the agent `identity` for a certificate of `key`,
    /// signed by both.
    ///
    /// # Errors
    ///
    /// [`LinkError::Crypto`].
    pub fn for_ssh(
        identity: &Identity,
        grant: &[u8],
        login_session: Id,
        account: &str,
        key: &SigningKey,
    ) -> Result<Self, LinkError> {
        Self::signed(identity, grant, login_session, account, Some(key))
    }

    fn signed(
        identity: &Identity,
        grant: &[u8],
        login_session: Id,
        account: &str,
        key: Option<&SigningKey>,
    ) -> Result<Self, LinkError> {
        let mut request = Self {
            certificate: Blob(identity.certificate().to_vec()),
            grant: Blob(grant.to_vec()),
            login_session,
            account: account.to_owned(),
            nonce: Bytes(ostena_crypto::rand::array()?),
            session_key: None,
            signature: Bytes([0; p256::SIGNATURE_LEN]),
        };
        if let Some(key) = key {
            let public = key.verifying_key();
            request.session_key = Some(Box::new(SessionKey {
                public_key: PublicKey(public),
                possession: sign(key, &request.transcript(SSH_KEY_DOMAIN, Some(&public)))?,
            }));
        }
        let transcript = request.to_sign();
        request.signature = Bytes(identity.sign(&transcript)?.to_bytes());
        Ok(request)
    }

    fn transcript(&self, domain: &[u8], key: Option<&VerifyingKey>) -> Vec<u8> {
        transcript(
            domain,
            &self.certificate_sha256(),
            &self.grant.0,
            self.login_session,
            &self.account,
            &self.nonce.0,
            key.map(VerifyingKey::to_bytes)
                .as_ref()
                .map_or(&[], |k| &k[..]),
        )
    }

    /// What the key of the certificate signs.
    fn to_sign(&self) -> Vec<u8> {
        match &self.session_key {
            None => self.transcript(RELEASE_DOMAIN, None),
            Some(key) => self.transcript(RELEASE_SSH_DOMAIN, Some(&key.public_key.0)),
        }
    }

    /// SHA-256 of the certificate it names.
    pub fn certificate_sha256(&self) -> [u8; 32] {
        sha256::digest(&self.certificate.0)
    }

    /// Whether the key of the certificate signed it, and the key to certify
    /// too if there is one. The certificate itself is to be looked up by
    /// [`Self::certificate_sha256`].
    pub fn is_signed(&self) -> bool {
        let possessed = self.session_key.as_ref().is_none_or(|key| {
            let transcript = self.transcript(SSH_KEY_DOMAIN, Some(&key.public_key.0));
            verify(&key.public_key.0, &transcript, &key.possession)
        });
        possessed
            && key_of(&self.certificate.0)
                .is_some_and(|key| verify(&key, &self.to_sign(), &self.signature))
    }

    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_CERTIFICATE).contains(&self.certificate.0.len()) {
            return Err("certificat trop long ou vide");
        }
        if !GRANT_LENS.contains(&self.grant.0.len()) {
            return Err("grant de longueur inattendue");
        }
        if !(1..=MAX_ACCOUNT).contains(&self.account.len()) {
            return Err("compte trop long ou vide");
        }
        Ok(())
    }
}

/// The key a certificate certifies.
fn key_of(certificate: &[u8]) -> Option<VerifyingKey> {
    pki::vault::public_key(&CertificateDer::from(certificate))
}

/// What an envelope is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Purpose<'a> {
    /// The agent.
    pub agent: Id,
    /// Identifier of the grant.
    pub jti: [u8; 16],
    /// The sheet of the secret.
    pub secret: Id,
    /// Its version.
    pub version: u32,
    /// Nonce of the request.
    pub nonce: [u8; 32],
    /// Where the secret may be presented.
    pub destinations: &'a [Destination],
}

impl Purpose<'_> {
    /// The associated data of the envelope.
    fn associated(&self) -> Result<Vec<u8>, CryptoError> {
        // Compact JSON of a strict type: one text for one list.
        let list = serde_json::to_vec(self.destinations).map_err(|_| CryptoError::Encrypt)?;
        Ok([
            ENVELOPE_DOMAIN,
            &self.agent.to_bytes(),
            &self.jti,
            &self.secret.to_bytes(),
            &self.version.to_be_bytes(),
            &self.nonce,
            &sha256::digest_concat(&[DESTINATIONS_DOMAIN, &list]),
        ]
        .concat())
    }

    /// Encrypts `value` for this purpose: the vault side.
    ///
    /// # Errors
    ///
    /// [`CryptoError`].
    pub fn seal(
        &self,
        to: &RecipientPublicKey,
        value: &SecretBytes,
    ) -> Result<Answer, CryptoError> {
        Ok(Answer::Released {
            secret: self.secret,
            version: self.version,
            envelope: Blob(to.seal(value, &self.associated()?)?),
            destinations: self.destinations.to_vec(),
        })
    }
}

/// A secret released to this agent. No `Debug`.
pub struct Released {
    /// Its sheet.
    pub secret: Id,
    /// Its version.
    pub version: u32,
    /// Its value.
    pub value: SecretBytes,
    /// Where it may be presented: to compare before any use.
    pub destinations: Vec<Destination>,
}

/// Opens the answer to `request`, the one of `agent` for the grant `jti`.
///
/// # Errors
///
/// The refusal of the vault, or [`LinkError::Unreachable`] for an answer
/// that is not one to this request.
pub fn open(
    answer: Answer,
    key: &RecipientKey,
    agent: Id,
    jti: [u8; 16],
    request: &ReleaseRequest,
) -> Result<Released, LinkError> {
    let Answer::Released {
        secret,
        version,
        envelope,
        destinations,
    } = answer
    else {
        return Err(refusal(answer));
    };
    let purpose = Purpose {
        agent,
        jti,
        secret,
        version,
        nonce: request.nonce.0,
        destinations: &destinations,
    };
    let value = key.open(&envelope.0, &purpose.associated()?).map_err(|_| {
        LinkError::Unreachable("enveloppe illisible, ou qui n'est pas pour cette demande".into())
    })?;
    Ok(Released {
        secret,
        version,
        value,
        destinations,
    })
}

/// The error of an answer that is not the one expected.
pub(crate) fn refusal(answer: Answer) -> LinkError {
    match answer {
        Answer::Refused { code, message } => LinkError::refused(code, message),
        _ => LinkError::Unreachable("réponse inattendue".into()),
    }
}

pub(crate) fn check_released(
    envelope: &Blob,
    destinations: &[Destination],
) -> Result<(), &'static str> {
    if !(1..=MAX_ENVELOPE).contains(&envelope.0.len()) {
        return Err("enveloppe trop longue ou vide");
    }
    if !(1..=MAX_DESTINATIONS).contains(&destinations.len())
        || destinations.iter().any(|d| d.check().is_err())
    {
        return Err("destinations invalides");
    }
    Ok(())
}

// ---------------------------------------------------------------- relay

/// What a core carries to the vault for an agent that cannot reach it. The
/// core is not believed on any of it: each request proves its own origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "for", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Carried {
    /// A secret for a session.
    Release {
        /// The request.
        request: ReleaseRequest,
    },
    /// A new certificate.
    Renew {
        /// The certificate in use, DER.
        certificate: Blob,
        /// The new key.
        public_key: PublicKey,
        /// Signature of [`relayed_renewal`] by the new key.
        signature: Bytes<{ p256::SIGNATURE_LEN }>,
        /// Signature of the same bytes by the key of the certificate in
        /// use: no connection proves it here.
        current: Bytes<{ p256::SIGNATURE_LEN }>,
    },
    /// A pairing, by the token of this agent. Boxed: the largest.
    Pair {
        /// The request, over [`relayed_pairing`].
        request: Box<PairRequest>,
    },
}

impl Carried {
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        match self {
            Self::Release { request } => request.check(),
            Self::Renew { certificate, .. } => {
                if (1..=MAX_CERTIFICATE).contains(&certificate.0.len()) {
                    Ok(())
                } else {
                    Err("certificat trop long ou vide")
                }
            }
            Self::Pair { request } => {
                let PairRequest::Pair { claim, .. } = &**request;
                match claim {
                    Claim::Agent { .. } => crate::message::Message::check(&**request),
                    Claim::Core { .. } => Err("un core s'appaire lui-même"),
                }
            }
        }
    }

    /// SHA-256 of the certificate in use it names; none for a pairing.
    pub fn certificate_sha256(&self) -> Option<[u8; 32]> {
        match self {
            Self::Release { request } => Some(request.certificate_sha256()),
            Self::Renew { certificate, .. } => Some(sha256::digest(&certificate.0)),
            Self::Pair { .. } => None,
        }
    }

    /// A renewal for `key` of the certificate of `identity` at the vault of
    /// `authority`.
    ///
    /// # Errors
    ///
    /// [`LinkError::Crypto`].
    pub fn renew(
        authority: &[u8; 32],
        identity: &Identity,
        key: &SigningKey,
    ) -> Result<Self, LinkError> {
        let public = key.verifying_key();
        let present = tls::fingerprint(identity.certificate());
        let transcript = relayed_renewal(authority, &present, &public);
        Ok(Self::Renew {
            certificate: Blob(identity.certificate().to_vec()),
            public_key: PublicKey(public),
            signature: sign(key, &transcript)?,
            current: Bytes(identity.sign(&transcript)?.to_bytes()),
        })
    }

    /// Whether both keys signed a renewal; `true` for the others, which
    /// carry their own proof.
    pub fn renewal_is_signed(&self, authority: &[u8; 32]) -> bool {
        let Self::Renew {
            certificate,
            public_key,
            signature,
            current,
        } = self
        else {
            return true;
        };
        let present = sha256::digest(&certificate.0);
        let transcript = relayed_renewal(authority, &present, &public_key.0);
        verify(&public_key.0, &transcript, signature)
            && key_of(&certificate.0).is_some_and(|key| verify(&key, &transcript, current))
    }

    /// The pairing of an agent by `token`, for `key`.
    ///
    /// # Errors
    ///
    /// [`LinkError::Crypto`].
    pub fn pair(
        authority: &[u8; 32],
        token: &PairingToken,
        claim: Claim,
        key: &SigningKey,
    ) -> Result<Self, LinkError> {
        let public = key.verifying_key();
        let transcript = relayed_pairing(authority, &token.id(), &claim, &public);
        Ok(Self::Pair {
            request: Box::new(PairRequest::Pair {
                protocol: PROTOCOL,
                token_id: Bytes(token.id()),
                proof: token.prove(&transcript)?,
                signature: sign(key, &transcript)?,
                claim,
                public_key: PublicKey(public),
            }),
        })
    }
}

/// In place of the nonce of a connection, which is random: none here.
pub const NO_CONNECTION: [u8; 32] = [0; 32];

/// [`renew_transcript`] without a connection: bound to the authority of the
/// vault, not to one certificate of its listener.
pub fn relayed_renewal(
    authority: &[u8; 32],
    certificate: &[u8; 32],
    public_key: &VerifyingKey,
) -> Vec<u8> {
    renew_transcript(&NO_CONNECTION, authority, certificate, public_key)
}

/// [`pair_transcript`] without a connection. The token is used once: a
/// replay is a second use.
pub fn relayed_pairing(
    authority: &[u8; 32],
    token_id: &[u8; 16],
    claim: &Claim,
    public_key: &VerifyingKey,
) -> Vec<u8> {
    pair_transcript(&NO_CONNECTION, authority, token_id, claim, public_key)
}

#[cfg(test)]
mod tests {
    use ostena_crypto::pki::Validity;
    use ostena_crypto::pki::vault::{VaultAuthority, VaultClient};

    use super::*;
    use crate::message::{PeerRequest, decode, encode};

    const VALIDITY: Validity = Validity {
        not_before: 1_700_000_000,
        not_after: 1_900_000_000,
    };

    fn identity() -> Identity {
        let (authority, _) = VaultAuthority::generate("v", VALIDITY).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let der = authority
            .issue_client(&key.verifying_key(), VaultClient::Agent, "a", VALIDITY)
            .unwrap();
        Identity::new(vec![der], pkcs8).unwrap()
    }

    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }

    fn destinations(host: &str) -> Vec<Destination> {
        vec![Destination::parse(&format!("{host}:3389,pki-name={host}")).unwrap()]
    }

    #[test]
    fn a_request_is_signed_over_each_of_its_fields() {
        let request = ReleaseRequest::new(&identity(), &[7; GRANT_LENS[1]], id(1), "svc").unwrap();
        assert!(request.is_signed());
        let changed = |change: &dyn Fn(&mut ReleaseRequest)| {
            let mut other = request.clone();
            change(&mut other);
            other.is_signed()
        };
        let other = Blob(identity().certificate().to_vec());
        assert!(!changed(&|r| r.certificate = other.clone()));
        assert!(!changed(&|r| r.certificate = Blob(vec![0x30])));
        assert!(!changed(&|r| r.grant.0[3] ^= 1));
        assert!(!changed(&|r| r.login_session = id(2)));
        assert!(!changed(&|r| r.account.push('x')));
        assert!(!changed(&|r| r.nonce.0[0] ^= 1));
        assert!(!changed(&|r| r.signature.0[9] ^= 1));
    }

    #[test]
    fn a_request_for_a_certificate_proves_the_key_to_certify() {
        let (key, _) = SigningKey::generate().unwrap();
        let (thief, _) = SigningKey::generate().unwrap();
        let ask = |key: &SigningKey| {
            ReleaseRequest::for_ssh(&identity(), &[7; GRANT_LENS[1]], id(1), "svc", key).unwrap()
        };
        let request = ask(&key);
        assert!(request.is_signed());
        let read: ReleaseRequest =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(read, request);
        let changed = |change: &dyn Fn(&mut ReleaseRequest)| {
            let mut other = request.clone();
            change(&mut other);
            other.is_signed()
        };
        // Neither removed nor replaced on the way, and one proof serves one
        // request.
        assert!(!changed(&|r| r.session_key = None));
        assert!(!changed(&|r| r.session_key = ask(&thief).session_key));
        assert!(!changed(&|r| r.nonce.0[0] ^= 1));
        // Nor does an agent have the key of another certified for itself.
        let identity = identity();
        let stolen = ReleaseRequest {
            session_key: ask(&key).session_key,
            ..ReleaseRequest::new(&identity, &[7; GRANT_LENS[1]], id(1), "svc").unwrap()
        };
        let signature = identity.sign(&stolen.to_sign()).unwrap();
        let stolen = ReleaseRequest {
            signature: Bytes(signature.to_bytes()),
            ..stolen
        };
        assert!(!stolen.is_signed());
        // A request for a password is what it was before.
        let text = serde_json::to_string(
            &ReleaseRequest::new(&identity, &[7; GRANT_LENS[1]], id(1), "svc").unwrap(),
        )
        .unwrap();
        assert!(!text.contains("session_key"));
    }

    #[test]
    fn an_answer_opens_only_as_it_was_made() {
        let (key, _) = RecipientKey::generate().unwrap();
        let (thief, _) = RecipientKey::generate().unwrap();
        let request = ReleaseRequest::new(&identity(), &[7; GRANT_LENS[1]], id(1), "svc").unwrap();
        let list = destinations("srv1.corp.example");
        let purpose = Purpose {
            agent: id(3),
            jti: [4; 16],
            secret: id(5),
            version: 2,
            nonce: request.nonce.0,
            destinations: &list,
        };
        let value = SecretBytes::from(b"s3cret".to_vec());
        let answer = purpose.seal(key.public_key(), &value).unwrap();
        // It survives the wire.
        let answer: Answer = decode(&encode(&answer).unwrap()).unwrap();
        let read = open(answer.clone(), &key, id(3), [4; 16], &request).unwrap();
        // SECRET-EXPOSURE: throwaway test value.
        #[expect(clippy::disallowed_methods)]
        let same = read.value.expose_secret() == b"s3cret";
        assert!(same && read.destinations == list && (read.secret, read.version) == (id(5), 2));

        let code = |answer: Answer, key: &RecipientKey, agent, jti, request: &ReleaseRequest| {
            open(answer, key, agent, jti, request)
                .err()
                .map(|e| e.code().to_owned())
        };
        let refused = Some("VLT-E012".to_owned());
        assert_eq!(
            code(answer.clone(), &thief, id(3), [4; 16], &request),
            refused
        );
        assert_eq!(
            code(answer.clone(), &key, id(9), [4; 16], &request),
            refused
        );
        assert_eq!(
            code(answer.clone(), &key, id(3), [9; 16], &request),
            refused
        );
        let mut late = request.clone();
        late.nonce.0[0] ^= 1;
        assert_eq!(code(answer.clone(), &key, id(3), [4; 16], &late), refused);
        // The destinations are sent in clear: a relay cannot change them.
        for change in [
            |s: &mut Id, _: &mut u32, _: &mut Vec<Destination>| *s = Id::from_bytes([6; 16]),
            |_: &mut Id, v: &mut u32, _: &mut Vec<Destination>| *v = 1,
            |_: &mut Id, _: &mut u32, d: &mut Vec<Destination>| {
                *d = destinations("attacker.example");
            },
        ] {
            let mut other = answer.clone();
            if let Answer::Released {
                secret,
                version,
                destinations,
                ..
            } = &mut other
            {
                change(secret, version, destinations);
            }
            assert_eq!(code(other, &key, id(3), [4; 16], &request), refused);
        }
        let no = Answer::Refused {
            code: "GRT-E008".into(),
            message: "grant expiré".into(),
        };
        assert_eq!(
            code(no, &key, id(3), [4; 16], &request),
            Some("GRT-E008".to_owned())
        );
    }

    #[test]
    fn the_largest_answer_fits() {
        let (key, _) = RecipientKey::generate().unwrap();
        let label = "a".repeat(63);
        let host = |n: usize| format!("{label}.{label}.{label}.{}{n:02}", "b".repeat(59));
        let list: Vec<_> = (0..MAX_DESTINATIONS)
            .flat_map(|n| destinations(&host(n)))
            .collect();
        let purpose = Purpose {
            agent: id(3),
            jti: [4; 16],
            secret: id(5),
            version: u32::MAX,
            nonce: [1; 32],
            destinations: &list,
        };
        let value = SecretBytes::from(vec![b'x'; ostena_crypto::vault::MAX_SECRET]);
        let answer = purpose.seal(key.public_key(), &value).unwrap();
        assert_eq!(decode::<Answer>(&encode(&answer).unwrap()).unwrap(), answer);
    }

    #[test]
    fn a_relayed_renewal_is_signed_by_both_keys() {
        let identity = identity();
        let (key, _) = SigningKey::generate().unwrap();
        let carried = Carried::renew(&[1; 32], &identity, &key).unwrap();
        assert!(carried.renewal_is_signed(&[1; 32]));
        assert!(!carried.renewal_is_signed(&[2; 32]), "another vault");
        let Carried::Renew {
            certificate,
            public_key,
            signature,
            current,
        } = carried
        else {
            unreachable!()
        };
        // The new key signs in place of the one in use: a thief of nothing.
        let forged = Carried::Renew {
            certificate: certificate.clone(),
            public_key,
            signature,
            current: signature,
        };
        assert!(!forged.renewal_is_signed(&[1; 32]));
        let other = Carried::Renew {
            certificate,
            public_key: PublicKey(SigningKey::generate().unwrap().0.verifying_key()),
            signature,
            current,
        };
        assert!(!other.renewal_is_signed(&[1; 32]));
    }

    #[test]
    fn a_core_carries_the_requests_of_an_agent_only() {
        let (key, _) = SigningKey::generate().unwrap();
        let token = PairingToken::generate().unwrap();
        let claim = Claim::Agent {
            agent: id(1),
            group: id(2),
            envelope_key: crate::message::EnvelopeKey(
                RecipientKey::generate().unwrap().0.public_key().clone(),
            ),
        };
        let pair = Carried::pair(&[1; 32], &token, claim, &key).unwrap();
        for carried in [
            Carried::Release {
                request: ReleaseRequest::new(&identity(), &[7; GRANT_LENS[1]], id(1), "svc")
                    .unwrap(),
            },
            Carried::renew(&[1; 32], &identity(), &key).unwrap(),
            pair,
        ] {
            let relay = PeerRequest::Relay { carried };
            assert_eq!(
                decode::<PeerRequest>(&encode(&relay).unwrap()).unwrap(),
                relay
            );
        }
        for text in [
            r#"{"type":"relay","carried":{"for":"status"}}"#,
            r#"{"type":"relay","carried":{"for":"revoke-agents","agents":[]}}"#,
            r#"{"type":"relay"}"#,
        ] {
            assert!(decode::<PeerRequest>(text.as_bytes()).is_err(), "{text}");
        }
    }
}
