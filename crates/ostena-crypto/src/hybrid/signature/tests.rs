use std::sync::LazyLock;

use proptest::prelude::*;

use super::*;

static KEY: LazyLock<(SigningKey, SecretBytes)> = LazyLock::new(|| SigningKey::generate().unwrap());
static OTHER: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::generate().unwrap().0);

fn bytes(secret: &SecretBytes) -> Vec<u8> {
    // SECRET-EXPOSURE: test assertion on a throwaway value.
    #[expect(clippy::disallowed_methods)]
    let v = secret.expose_secret().to_vec();
    v
}

fn refused(key: &VerifyingKey, context: &[u8], message: &[u8], signature: &Signature) {
    assert_eq!(
        key.verify(context, message, signature),
        Err(CryptoError::BadSignature)
    );
}

/// What a holder of the given halves can sign under the identity `id`.
fn sign_as(id: &[u8; 32], pq: &SigningKey, classical: &SigningKey, message: &[u8]) -> Signature {
    let mut signed = framed(id, b"use", message).unwrap();
    let mut half = Box::new([0u8; PQ_SIGNATURE_LEN]);
    pq.pq.sign(&signed, &mut half[..]).unwrap();
    signed.extend_from_slice(&half[..]);
    Signature {
        pq: half,
        classical: classical.classical.sign(&signed).unwrap(),
    }
}

#[test]
fn round_trip_and_binding() {
    let (key, encoded) = &*KEY;
    let public = key.verifying_key();
    let signature = key.sign(b"use", b"message").unwrap();
    assert_eq!(signature.to_bytes().len(), SIGNATURE_LEN);
    public.verify(b"use", b"message", &signature).unwrap();
    let again = SigningKey::from_bytes(encoded).unwrap();
    assert_eq!(again.verifying_key(), public);

    refused(public, b"use", b"messagf", &signature);
    refused(public, b"other", b"message", &signature);
    // The context does not slide into the message.
    refused(public, b"usem", b"essage", &signature);
    refused(public, b"us", b"emessage", &signature);
    refused(OTHER.verifying_key(), b"use", b"message", &signature);
}

#[test]
fn one_valid_half_is_not_enough() {
    let (key, _) = &*KEY;
    let public = key.verifying_key();
    let id = public.id();
    public
        .verify(b"use", b"m", &sign_as(&id, key, key, b"m"))
        .unwrap();
    // ECDSA broken, ML-DSA not; then the reverse. The forger signs with
    // the other half exactly what the verifier expects.
    refused(public, b"use", b"m", &sign_as(&id, &OTHER, key, b"m"));
    refused(public, b"use", b"m", &sign_as(&id, key, &OTHER, b"m"));
    // The ECDSA half covers the ML-DSA one: halves of two valid signatures
    // of the same message do not mix (ML-DSA signatures are randomised).
    let (a, b) = (
        key.sign(b"use", b"m").unwrap(),
        key.sign(b"use", b"m").unwrap(),
    );
    assert_ne!(a.pq, b.pq);
    refused(
        public,
        b"use",
        b"m",
        &Signature {
            pq: a.pq,
            classical: b.classical,
        },
    );
}

#[test]
fn halves_of_two_keys_do_not_make_a_third() {
    let (key, _) = &*KEY;
    let signature = key.sign(b"use", b"m").unwrap();
    // A key that keeps the ML-DSA half, then the ECDSA half.
    for mixed in [
        VerifyingKey::from_parts(&key.public.pq, OTHER.public.classical),
        VerifyingKey::from_parts(&OTHER.public.pq, key.public.classical),
    ] {
        assert_ne!(mixed.id(), key.public.id());
        refused(&mixed, b"use", b"m", &signature);
    }
}

#[test]
fn components_do_not_verify_alone() {
    let (key, _) = &*KEY;
    let signature = key.sign(b"use", b"m").unwrap();
    let pq = ParsedPublicKey::new(&ML_DSA_65, &key.public.pq[..]).unwrap();
    assert!(pq.verify_sig(b"m", &signature.pq[..]).is_err());
    let pair = [b"m", &signature.pq[..]].concat();
    for message in [&b"m"[..], &pair] {
        assert!(
            key.public
                .classical
                .verify(message, &signature.classical)
                .is_err()
        );
    }
}

#[test]
fn context_limit() {
    let (key, _) = &*KEY;
    let signature = key.sign(&[7; MAX_CONTEXT_LEN], b"m").unwrap();
    let public = key.verifying_key();
    public
        .verify(&[7; MAX_CONTEXT_LEN], b"m", &signature)
        .unwrap();
    assert_eq!(
        key.sign(&[7; MAX_CONTEXT_LEN + 1], b"m").err(),
        Some(CryptoError::Signing)
    );
    refused(public, &[7; MAX_CONTEXT_LEN + 1], b"m", &signature);
}

type Decoder<'a> = &'a dyn Fn(&[u8]) -> bool;

#[test]
fn decoding_is_strict() {
    let (key, encoded) = &*KEY;
    let public = key.verifying_key().to_bytes();
    assert_eq!(public.len(), PUBLIC_KEY_LEN);
    assert!(VerifyingKey::from_bytes(&public).is_ok_and(|k| k == *key.verifying_key()));
    let signature = key.sign(b"", b"").unwrap().to_bytes();
    let private = bytes(encoded);
    assert_eq!(private.len(), PRIVATE_KEY_LEN);
    let verifying = |b: &[u8]| VerifyingKey::from_bytes(b).is_ok();
    let signing = |b: &[u8]| SigningKey::from_bytes(&SecretBytes::from(b.to_vec())).is_ok();
    let signed = |b: &[u8]| Signature::from_bytes(b).is_ok();
    let decoders: [(&[u8], Decoder); 3] = [
        (&public, &verifying),
        (&private, &signing),
        (&signature, &signed),
    ];
    for (i, (valid, decode)) in decoders.iter().enumerate() {
        assert!(decode(valid));
        assert!(!decode(&valid[..valid.len() - 1]));
        assert!(!decode(&[valid, &[0][..]].concat()));
        for at in 0..HEADER_LEN {
            let mut altered = valid.to_vec();
            altered[at] ^= 1;
            assert!(!decode(&altered));
        }
        for (j, (other, _)) in decoders.iter().enumerate() {
            assert_eq!(decode(other), i == j);
        }
    }
    let mut off_curve = public.clone();
    off_curve[PUBLIC_KEY_LEN - 1] ^= 1;
    assert!(!verifying(&off_curve));
    for scalar in [[0u8; 32], [0xff; 32]] {
        let mut altered = private.clone();
        altered[HEADER_LEN + SEED_LEN..].copy_from_slice(&scalar);
        assert!(!signing(&altered));
    }
}

/// Frozen signatures: one made by this module, one by an independent
/// implementation of the module documentation (Go 1.27 standard library:
/// crypto/mldsa, crypto/ecdsa).
#[test]
fn vectors_verify() {
    use crate::hybrid::fuzz::{CONTEXT, MESSAGE};
    let key = SigningKey::from_bytes(&SecretBytes::from(
        include_bytes!("../../../tests/vectors/hybrid/signing-key.bin").to_vec(),
    ))
    .unwrap();
    let public = VerifyingKey::from_bytes(include_bytes!(
        "../../../tests/vectors/hybrid/verifying-key.bin"
    ))
    .unwrap();
    assert_eq!(*key.verifying_key(), public);
    for signature in [
        &include_bytes!("../../../tests/vectors/hybrid/signature.bin")[..],
        include_bytes!("../../../tests/vectors/hybrid/signature-go.bin"),
    ] {
        let signature = Signature::from_bytes(signature).unwrap();
        public.verify(CONTEXT, MESSAGE, &signature).unwrap();
        refused(&public, CONTEXT, b"", &signature);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn round_trips_and_refuses_changes(
        context in prop::collection::vec(any::<u8>(), 0..40),
        message in prop::collection::vec(any::<u8>(), 0..300),
        at in any::<prop::sample::Index>(),
        bit in 0u8..8,
        cut in any::<prop::sample::Index>(),
    ) {
        let (key, _) = &*KEY;
        let encoded = key.sign(&context, &message).unwrap().to_bytes();
        let signature = Signature::from_bytes(&encoded).unwrap();
        prop_assert_eq!(signature.to_bytes(), encoded.clone());
        prop_assert!(key.verifying_key().verify(&context, &message, &signature).is_ok());

        let mut altered = encoded.clone();
        altered[at.index(encoded.len())] ^= 1 << bit;
        prop_assert!(
            Signature::from_bytes(&altered)
                .and_then(|s| key.verifying_key().verify(&context, &message, &s))
                .is_err()
        );
        prop_assert!(Signature::from_bytes(&encoded[..cut.index(encoded.len())]).is_err());
        let mut other = message.clone();
        other.push(0);
        prop_assert!(key.verifying_key().verify(&context, &other, &signature).is_err());
    }
}
