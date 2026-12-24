use ostena_crypto::p256::SigningKey;

use super::*;

fn key() -> SigningKey {
    SigningKey::generate().unwrap().0
}

fn trusting(key: &SigningKey) -> TrustedKeys {
    let mut keys = TrustedKeys::new();
    keys.insert(key.verifying_key()).unwrap();
    keys
}

fn unsigned() -> UnsignedHead {
    UnsignedHead {
        chain_id: ChainId::from_bytes([0x22; 16]),
        head_no: 2,
        record_seq: 9,
        record_hash: [0x33; 32],
        prev_head_hash: [0x44; 32],
        time_ms: 0x0102_0304_0506_0708,
        heartbeat_secs: 0x0a0b_0c0d,
    }
}

#[test]
fn layout_is_fixed() {
    let key = key();
    let head = unsigned().sign(&key).unwrap();
    let bytes = head.encode();
    assert_eq!(bytes.len(), 182);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1..17], [0x22; 16]);
    assert_eq!(bytes[17..25], 2u64.to_be_bytes());
    assert_eq!(bytes[25..33], 9u64.to_be_bytes());
    assert_eq!(bytes[33..65], [0x33; 32]);
    assert_eq!(bytes[65..97], [0x44; 32]);
    assert_eq!(bytes[97..105], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(bytes[105..109], [0x0a, 0x0b, 0x0c, 0x0d]);
    assert_eq!(bytes[109], 2);
    assert_eq!(bytes[110..118], Kid::of(&key.verifying_key()).to_bytes());
    // The signature covers the domain prefix and the 118 first bytes.
    let mut message = b"ostena-audit-head-v1\0".to_vec();
    message.extend_from_slice(&bytes[..118]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[118..]);
    assert!(
        key.verifying_key()
            .verify(&message, &Signature::from_bytes(&signature))
            .is_ok()
    );
    // The hash covers the domain prefix, the TBS and the signature.
    let mut hashed = b"ostena-audit-head-hash-v1\0".to_vec();
    hashed.extend_from_slice(&bytes);
    assert_eq!(head.hash(), ostena_crypto::sha256::digest(&hashed));
}

#[test]
fn sign_decode_verify_round_trip() {
    let key = key();
    let head = unsigned().sign(&key).unwrap();
    let decoded = Head::decode(&head.encode()).unwrap();
    assert_eq!(decoded, head);
    assert_eq!(decoded.fields(), &unsigned());
    assert!(decoded.verify(&trusting(&key)).is_ok());
    let text = head.to_text();
    assert_eq!(text.len(), TEXT_PREFIX.len() + 364);
    assert!(text.starts_with("ostena-audit-head-v1:"));
    assert_eq!(Head::from_text(&text).unwrap(), head);
}

#[test]
fn any_changed_byte_breaks_the_signature_or_the_format() {
    let key = key();
    let keys = trusting(&key);
    let bytes = unsigned().sign(&key).unwrap().encode();
    for i in 0..HEAD_LEN {
        let mut changed = bytes.clone();
        changed[i] ^= 0x01;
        let verdict = Head::decode(&changed).and_then(|h| h.verify(&keys));
        assert!(verdict.is_err(), "byte {i}");
    }
}

#[test]
fn unknown_kid_and_bad_signature_are_distinct() {
    let key = key();
    let head = unsigned().sign(&key).unwrap();
    let other = trusting(&self::key());
    assert_eq!(
        head.verify(&other),
        Err(AuditError::UnknownKid {
            head_no: 2,
            kid: Kid::of(&key.verifying_key())
        })
    );
    let mut bytes = head.encode();
    bytes[HEAD_LEN - 1] ^= 0x01;
    assert_eq!(
        Head::decode(&bytes).unwrap().verify(&trusting(&key)),
        Err(AuditError::BadSignature { head_no: 2 })
    );
}

#[test]
fn refuses_other_versions_algorithms_and_lengths() {
    let bytes = unsigned().sign(&key()).unwrap().encode();
    let mut v3 = bytes.clone();
    v3[0] = 3;
    assert_eq!(Head::decode(&v3).unwrap_err().code(), "AUD-E002");
    for alg in [0u8, 1, 3, 0xff] {
        let mut other = bytes.clone();
        other[109] = alg;
        assert_eq!(Head::decode(&other).unwrap_err().code(), "AUD-E002");
    }
    assert_eq!(Head::decode(&bytes[..181]).unwrap_err().code(), "AUD-E003");
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Head::decode(&longer).unwrap_err().code(), "AUD-E003");
    assert_eq!(Head::decode(&[]).unwrap_err().code(), "AUD-E003");
}

#[test]
fn refuses_inconsistent_fields() {
    let key = key();
    let cases = [
        UnsignedHead {
            head_no: 0,
            ..unsigned()
        },
        UnsignedHead {
            head_no: 1,
            ..unsigned()
        },
        UnsignedHead {
            prev_head_hash: ZERO_DIGEST,
            ..unsigned()
        },
        UnsignedHead {
            record_seq: 0,
            ..unsigned()
        },
        UnsignedHead {
            heartbeat_secs: 0,
            ..unsigned()
        },
    ];
    for case in cases {
        assert_eq!(case.sign(&key).unwrap_err().code(), "AUD-E003", "{case:?}");
        // The same fields, encoded by hand, are refused by the decoder.
        let mut bytes = unsigned().sign(&key).unwrap().encode();
        bytes[..HEAD_TBS_LEN].copy_from_slice(&case.tbs(Kid::of(&key.verifying_key()), V1));
        assert_eq!(Head::decode(&bytes).unwrap_err().code(), "AUD-E003");
    }
    let first = UnsignedHead {
        head_no: 1,
        prev_head_hash: ZERO_DIGEST,
        ..unsigned()
    };
    assert!(first.sign(&key).is_ok());
}

#[test]
fn text_form_is_strict() {
    let text = unsigned().sign(&key()).unwrap().to_text();
    let digits = &text[TEXT_PREFIX.len()..];
    for bad in [
        digits.to_owned(),
        format!("OSTENA-AUDIT-HEAD-V1:{digits}"),
        format!("{TEXT_PREFIX}{}", digits.to_uppercase()),
        format!("{TEXT_PREFIX}{}", &digits[2..]),
        format!("{text}00"),
        format!("{text}\n"),
        format!(" {text}"),
    ] {
        assert_eq!(
            Head::from_text(&bad).unwrap_err().code(),
            "AUD-E003",
            "{bad}"
        );
    }
}

#[test]
fn after_links_to_the_previous_head() {
    let key = key();
    let chain = ChainId::from_bytes([1; 16]);
    let first = UnsignedHead::after(None, chain, 1, [7; 32], 10, 60);
    assert_eq!((first.head_no, first.prev_head_hash), (1, ZERO_DIGEST));
    let first = first.sign(&key).unwrap();
    let second = UnsignedHead::after(Some(&first), chain, 2, [8; 32], 20, 60);
    assert_eq!((second.head_no, second.prev_head_hash), (2, first.hash()));
}

#[test]
fn trusted_keys_are_bounded_and_deduplicated() {
    let mut keys = TrustedKeys::new();
    assert!(keys.is_empty());
    let first = key().verifying_key();
    keys.insert(first).unwrap();
    keys.insert(first).unwrap();
    assert_eq!(keys.len(), 1);
    for _ in 1..MAX_TRUSTED_KEYS {
        keys.insert(key().verifying_key()).unwrap();
    }
    assert_eq!(keys.len(), MAX_TRUSTED_KEYS);
    assert_eq!(
        keys.insert(key().verifying_key()),
        Err(AuditError::TooManyKeys)
    );
    keys.insert(first).unwrap();
    assert_eq!(keys.get(Kid::of(&first)), Some(&first.into()));
}

fn hybrid_key() -> hybrid::SigningKey {
    hybrid::SigningKey::generate().unwrap().0
}

fn trusting_hybrid(key: &hybrid::SigningKey) -> TrustedKeys {
    let mut keys = TrustedKeys::new();
    keys.insert(key.verifying_key().clone()).unwrap();
    keys
}

#[test]
fn a_hybrid_head_round_trips_in_both_forms() {
    let key = hybrid_key();
    let head = unsigned().sign_hybrid(&key).unwrap();
    assert!(head.is_hybrid());
    let bytes = head.encode();
    assert_eq!((bytes.len(), bytes[0], bytes[109]), (HEAD_V2_LEN, 2, 3));
    let decoded = Head::decode(&bytes).unwrap();
    assert_eq!(decoded, head);
    assert_eq!(decoded.fields(), &unsigned());
    decoded.verify(&trusting_hybrid(&key)).unwrap();
    let text = head.to_text();
    assert_eq!(text.len(), TEXT_V2_PREFIX.len() + 6998);
    assert!(Head::is_text(&text));
    assert_eq!(Head::from_text(&text).unwrap(), head);
    // Each prefix announces its own version.
    let digits = &text[TEXT_V2_PREFIX.len()..];
    assert!(Head::from_text(&format!("{TEXT_PREFIX}{digits}")).is_err());
    // The hash is over the whole encoding, in a domain of its own.
    let mut hashed = b"ostena-audit-head-hash-v2\0".to_vec();
    hashed.extend_from_slice(&bytes);
    assert_eq!(head.hash(), ostena_crypto::sha256::digest(&hashed));
}

#[test]
fn a_changed_byte_breaks_a_hybrid_head() {
    let key = hybrid_key();
    let keys = trusting_hybrid(&key);
    let bytes = unsigned().sign_hybrid(&key).unwrap().encode();
    // Every byte signed and of the header, then both halves by samples.
    for i in (0..HEAD_TBS_LEN + 16)
        .chain((HEAD_TBS_LEN + 16..HEAD_V2_LEN).step_by(97))
        .chain(HEAD_V2_LEN - 64..HEAD_V2_LEN)
    {
        let mut changed = bytes.clone();
        changed[i] ^= 0x01;
        let verdict = Head::decode(&changed).and_then(|h| h.verify(&keys));
        assert!(verdict.is_err(), "byte {i}");
    }
    assert_eq!(
        Head::decode(&bytes[..HEAD_LEN]).unwrap_err().code(),
        "AUD-E003"
    );
}

#[test]
fn a_key_only_verifies_heads_of_its_version() {
    let (classical, hybrid) = (key(), hybrid_key());
    let head = unsigned().sign(&classical).unwrap();
    // A kid that names a key of the other kind.
    let mut keys = TrustedKeys::new();
    keys.keys
        .push((head.kid(), hybrid.verifying_key().clone().into()));
    assert_eq!(
        head.verify(&keys),
        Err(AuditError::BadSignature { head_no: 2 })
    );
    let head = unsigned().sign_hybrid(&hybrid).unwrap();
    let mut keys = TrustedKeys::new();
    keys.keys
        .push((head.kid(), classical.verifying_key().into()));
    assert_eq!(
        head.verify(&keys),
        Err(AuditError::BadSignature { head_no: 2 })
    );
}

#[test]
fn a_chain_only_goes_from_classical_to_hybrid() {
    let classical = HeadSigningKey::from(Arc::new(key()));
    let hybrid = HeadSigningKey::from(Arc::new(hybrid_key()));
    let v1 = unsigned().sign_with(&classical).unwrap();
    let v2 = unsigned().sign_with(&hybrid).unwrap();
    assert!(!v1.is_hybrid() && v2.is_hybrid());
    assert!(classical.may_follow(None) && classical.may_follow(Some(&v1)));
    assert!(hybrid.may_follow(None) && hybrid.may_follow(Some(&v1)));
    assert!(hybrid.may_follow(Some(&v2)));
    assert!(!classical.may_follow(Some(&v2)));
}

#[test]
fn an_announced_key_is_read_back() {
    use crate::event::{ChainTip, EventKind};
    use crate::record::{ActorKind, Outcome};

    let keys = [
        HeadSigningKey::from(Arc::new(key())),
        HeadSigningKey::from(Arc::new(hybrid_key())),
    ];
    for key in keys.map(|k| k.verifying_key()) {
        let event = Event::new(
            EventKind::AuditSigningStarted,
            Outcome::Success,
            ActorKind::Core,
            "core",
        );
        let mut tip = ChainTip::empty(ChainId::from_bytes([1; 16]));
        let body = tip.append(key.announce(event), 1).unwrap().body;
        let mut record = Record::decode(&body).unwrap();
        assert_eq!(
            record.field(field::KID),
            Some(&Value::Bytes(key.kid().to_bytes().to_vec()))
        );
        assert_eq!(HeadVerifyingKey::announced(&record), Some(key));
        // A key without its last piece is no key.
        record.fields.pop();
        record.fields.retain(|f| f.name != field::HYBRID_PUBLIC[7]);
        record.fields.retain(|f| f.name != field::P256_PUBLIC);
        assert_eq!(HeadVerifyingKey::announced(&record), None);
    }
}
