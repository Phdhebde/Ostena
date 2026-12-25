//! Replays the cargo-fuzz corpus (`fuzz/corpus/vault_protocol`) on the stable
//! toolchain. `OSTENA_WRITE_CORPUS=1` writes its first files again.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::PathBuf;

use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::Validity;
use ostena_crypto::pki::vault::{VaultAuthority, VaultClient};
use ostena_crypto::tls::Identity;
use ostena_vault_proto::Id;
use ostena_vault_proto::destination::Destination;
use ostena_vault_proto::message::{
    Answer, Blob, Bytes, Claim, EnvelopeKey, GrantKey, GrantKeys, KeySetState, Message, PROTOCOL,
    PairRequest, PeerRequest, PublicKey, Role, decode, encode,
};
use ostena_vault_proto::release::{Carried, GRANT_LENS, ReleaseRequest};
use ostena_vault_proto::token::PairingToken;

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/vault_protocol")
}

fn key() -> PublicKey {
    PublicKey(SigningKey::generate().unwrap().0.verifying_key())
}

fn identity() -> Identity {
    let validity = Validity {
        not_before: 1_700_000_000,
        not_after: 1_900_000_000,
    };
    let (authority, _) = VaultAuthority::generate("v", validity).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let certificate = authority
        .issue_client(&key.verifying_key(), VaultClient::Agent, "a", validity)
        .unwrap();
    Identity::new(vec![certificate], pkcs8).unwrap()
}

/// One message of each kind.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let id = Id::from_bytes([7; 16]);
    let grant_keys = GrantKeys {
        version: 2,
        keys: [None, Some(1_900_000_000)]
            .map(|retire_at| GrantKey {
                public_key: key(),
                retire_at,
            })
            .to_vec(),
        hybrid_keys: vec![],
    };
    let pair = |claim| {
        encode(&PairRequest::Pair {
            protocol: PROTOCOL,
            token_id: Bytes([1; 16]),
            claim,
            public_key: key(),
            proof: Bytes([2; 32]),
            signature: Bytes([3; 64]),
        })
    };
    let envelope = RecipientKey::generate().unwrap().0;
    let refused = Answer::Refused {
        code: "VLT-E011".into(),
        message: "jeton refusé".into(),
    };
    let state = Answer::State {
        id,
        role: Role::Core,
        confirmed: true,
        not_after: 1_900_000_000,
        grant_keys: Some(KeySetState {
            version: 2,
            fingerprint: Bytes([4; 32]),
        }),
    };
    let paired = Answer::Paired {
        id,
        certificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
        not_before: 1,
        not_after: 2,
    };
    let hello = Answer::Hello {
        protocol: PROTOCOL,
        nonce: Bytes([5; 32]),
    };
    [
        (
            "pair-core",
            pair(Claim::Core {
                grant_keys: grant_keys.clone(),
            }),
        ),
        (
            "pair-agent",
            pair(Claim::Agent {
                agent: id,
                group: id,
                envelope_key: EnvelopeKey(envelope.public_key().clone()),
            }),
        ),
        ("status", encode(&PeerRequest::Status {})),
        (
            "renew",
            encode(&PeerRequest::Renew {
                public_key: key(),
                signature: Bytes([3; 64]),
            }),
        ),
        ("grant-keys", encode(&PeerRequest::GrantKeys { grant_keys })),
        (
            "revoke-agents",
            encode(&PeerRequest::RevokeAgents { agents: vec![id] }),
        ),
        (
            "sessions-ended",
            encode(&PeerRequest::SessionsEnded { grants: vec![id] }),
        ),
        ("hello", encode(&hello)),
        ("paired", encode(&paired)),
        ("state", encode(&state)),
        ("done", encode(&Answer::Done {})),
        ("refused", encode(&refused)),
        (
            "token",
            Ok(b"ostena-vault-pair-v1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_vec()),
        ),
    ]
    .into_iter()
    .map(|(name, bytes)| (name, bytes.unwrap()))
    .chain(release_seeds(id, &envelope))
    .collect()
}

/// Those of the release of a secret, direct and through the core.
fn release_seeds(id: Id, envelope: &RecipientKey) -> Vec<(&'static str, Vec<u8>)> {
    let identity = identity();
    let request = ReleaseRequest::new(&identity, &[6; GRANT_LENS[0]], id, "CORP\\svc").unwrap();
    let (session, _) = SigningKey::generate().unwrap();
    let ssh =
        ReleaseRequest::for_ssh(&identity, &[6; GRANT_LENS[0]], id, "root", &session).unwrap();
    let carried_pair = Carried::pair(
        &[1; 32],
        &PairingToken::generate().unwrap(),
        Claim::Agent {
            agent: id,
            group: id,
            envelope_key: EnvelopeKey(envelope.public_key().clone()),
        },
        &SigningKey::generate().unwrap().0,
    );
    let carried_renewal =
        Carried::renew(&[1; 32], &identity, &SigningKey::generate().unwrap().0).unwrap();
    let relay = |carried| encode(&PeerRequest::Relay { carried });
    let released = Answer::Released {
        secret: id,
        version: 3,
        envelope: Blob(vec![8; 1300]),
        destinations: vec![
            Destination::parse("srv1.corp.example:3389,pki-name=srv1.corp.example").unwrap(),
            Destination::parse(&format!(
                "[fd00::7]:5900,certificate-sha256={}",
                "ab".repeat(32)
            ))
            .unwrap(),
        ],
    };
    // A web application (`spki-sha256`).
    let released_web = Answer::Released {
        secret: id,
        version: 1,
        envelope: Blob(vec![8; 1300]),
        destinations: vec![
            Destination::parse(&format!("10.20.0.7:443,spki-sha256={}", "ab".repeat(32))).unwrap(),
        ],
    };
    [
        (
            "release",
            encode(&PeerRequest::Release {
                request: request.clone(),
            }),
        ),
        ("relay-release", relay(Carried::Release { request })),
        (
            "release-ssh",
            encode(&PeerRequest::Release {
                request: ssh.clone(),
            }),
        ),
        (
            "relay-release-ssh",
            relay(Carried::Release { request: ssh }),
        ),
        ("relay-renew", relay(carried_renewal)),
        ("relay-pair", relay(carried_pair.unwrap())),
        ("released", encode(&released)),
        ("released-web", encode(&released_web)),
    ]
    .into_iter()
    .map(|(name, bytes)| (name, bytes.unwrap()))
    .collect()
}

fn reads<M: Message>(data: &[u8]) -> usize {
    usize::from(decode::<M>(data).is_ok())
}

#[test]
fn replay_vault_protocol_corpus() {
    if std::env::var_os("OSTENA_WRITE_CORPUS").is_some() {
        std::fs::create_dir_all(corpus()).unwrap();
        for (name, bytes) in seeds() {
            std::fs::write(corpus().join(name), bytes).unwrap();
        }
    }
    let mut valid = 0;
    for entry in std::fs::read_dir(corpus()).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        ostena_vault_proto::fuzz(&data);
        valid += reads::<PairRequest>(&data) + reads::<PeerRequest>(&data) + reads::<Answer>(&data);
    }
    assert!(valid >= 20, "each kind of message is in the corpus");
}
