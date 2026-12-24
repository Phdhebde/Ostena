//! Replays the cargo-fuzz corpus (`fuzz/corpus/vault_protocol`) on the stable
//! toolchain. `OSTENA_WRITE_CORPUS=1` writes its first files again.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::PathBuf;

use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::p256::SigningKey;
use ostena_vault_proto::Id;
use ostena_vault_proto::message::{
    Answer, Bytes, Claim, EnvelopeKey, GrantKey, GrantKeys, KeySetState, Message, PROTOCOL,
    PairRequest, PeerRequest, PublicKey, Role, decode, encode,
};

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/vault_protocol")
}

fn key() -> PublicKey {
    PublicKey(SigningKey::generate().unwrap().0.verifying_key())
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
    assert!(valid >= 11, "each kind of message is in the corpus");
}
