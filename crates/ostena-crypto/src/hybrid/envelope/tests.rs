use std::sync::LazyLock;

use proptest::prelude::*;

use super::*;

static KEY: LazyLock<(RecipientKey, SecretBytes)> =
    LazyLock::new(|| RecipientKey::generate().unwrap());

fn bytes(secret: &SecretBytes) -> Vec<u8> {
    // SECRET-EXPOSURE: test assertion on a throwaway value.
    #[expect(clippy::disallowed_methods)]
    let v = secret.expose_secret().to_vec();
    v
}

fn secret(value: &[u8]) -> SecretBytes {
    SecretBytes::from(value.to_vec())
}

fn refused(key: &RecipientKey, envelope: &[u8], aad: &[u8]) {
    assert_eq!(key.open(envelope, aad).err(), Some(CryptoError::Decrypt));
}

#[test]
fn round_trip_and_binding() {
    let (key, encoded) = &*KEY;
    let sealed = key.public_key().seal(&secret(b"s3cret"), b"row-1").unwrap();
    assert_eq!(sealed.len(), OVERHEAD + 6);
    assert_eq!(bytes(&key.open(&sealed, b"row-1").unwrap()), b"s3cret");

    // The key loaded from its encoding is the same.
    let again = RecipientKey::from_bytes(encoded).unwrap();
    assert_eq!(again.public_key(), key.public_key());
    assert_eq!(bytes(&again.open(&sealed, b"row-1").unwrap()), b"s3cret");

    // Another associated data, another recipient: refused.
    refused(key, &sealed, b"row-2");
    refused(key, &sealed, b"");
    let (other, _) = RecipientKey::generate().unwrap();
    refused(&other, &sealed, b"row-1");

    // Everything is fresh each time.
    let second = key.public_key().seal(&secret(b"s3cret"), b"row-1").unwrap();
    let (ct, point) = (HEADER_LEN, HEADER_LEN + CT_LEN);
    assert_ne!(sealed[ct..point], second[ct..point]);
    assert_ne!(sealed[point..], second[point..]);

    // Components of two valid envelopes, of the same secret and associated
    // data, do not mix.
    for range in [
        ct..point,
        point..point + POINT_LEN,
        point + POINT_LEN..sealed.len(),
    ] {
        let mut mixed = sealed.clone();
        mixed[range.clone()].copy_from_slice(&second[range]);
        refused(key, &mixed, b"row-1");
    }
}

#[test]
fn any_flipped_byte_or_truncation_is_refused() {
    let (key, _) = &*KEY;
    let sealed = key.public_key().seal(&secret(b"x"), b"").unwrap();
    for i in 0..sealed.len() {
        let mut altered = sealed.clone();
        altered[i] ^= 1;
        refused(key, &altered, b"");
        refused(key, &sealed[..i], b"");
    }
    let mut longer = sealed;
    longer.push(0);
    refused(key, &longer, b"");
}

#[test]
fn size_limits() {
    let (key, _) = &*KEY;
    let largest = vec![9u8; MAX_SECRET_LEN];
    for plain in [&[][..], &largest] {
        let sealed = key.public_key().seal(&secret(plain), b"").unwrap();
        assert_eq!(bytes(&key.open(&sealed, b"").unwrap()), plain);
    }
    assert_eq!(
        key.public_key()
            .seal(&secret(&vec![9u8; MAX_SECRET_LEN + 1]), b""),
        Err(CryptoError::Encrypt)
    );
    refused(key, &vec![0u8; OVERHEAD + MAX_SECRET_LEN + 1], b"");
}

/// An attacker who broke one algorithm knows one shared secret only: the
/// key derived with a wrong other half does not open the envelope.
#[test]
fn both_shared_secrets_are_needed() {
    let (key, _) = &*KEY;
    let sealed = key.public_key().seal(&secret(b"s3cret"), b"").unwrap();
    let (ct, rest) = sealed[HEADER_LEN..].split_at(CT_LEN);
    let (point, body) = rest.split_at(POINT_LEN);
    let pq = key.kem.decapsulate(Ciphertext::from(ct)).unwrap();
    let t = agree(
        &key.ecdh,
        UnparsedPublicKey::new(&ECDH_P256, point),
        (),
        |s| Ok(s.to_vec()),
    )
    .unwrap();
    let opens = |pq: &[u8], t: &[u8], ct: &[u8], point: &[u8], to: &RecipientPublicKey| {
        let (aead, nonce) = combine(pq, t, ct, point, to).unwrap();
        aead.open_in_place(nonce, Aad::empty(), &mut body.to_vec())
            .is_ok()
    };
    let to = key.public_key();
    assert!(opens(pq.as_ref(), &t, ct, point, to));
    assert!(!opens(&[0; 32], &t, ct, point, to));
    assert!(!opens(pq.as_ref(), &[0; 32], ct, point, to));
    assert!(!opens(&t, pq.as_ref(), ct, point, to));

    // With both secrets right, each ciphertext and each public key still
    // counts.
    let flip = |x: &[u8]| {
        let mut x = x.to_vec();
        x[40] ^= 1;
        x
    };
    assert!(!opens(pq.as_ref(), &t, &flip(ct), point, to));
    assert!(!opens(pq.as_ref(), &t, ct, &flip(point), to));
    let mut other = to.clone();
    other.kem[40] ^= 1;
    assert!(!opens(pq.as_ref(), &t, ct, point, &other));
    let mut other = to.clone();
    other.point[40] ^= 1;
    assert!(!opens(pq.as_ref(), &t, ct, point, &other));

    // Fields of another length are refused, not concatenated.
    assert_eq!(
        combine(&pq.as_ref()[1..], &t, ct, point, to).err(),
        Some(CryptoError::Derivation)
    );
}

#[test]
fn public_key_decoding_is_strict() {
    let encoded = KEY.0.public_key().to_bytes();
    assert_eq!(encoded.len(), PUBLIC_KEY_LEN);
    assert!(RecipientPublicKey::from_bytes(&encoded).is_ok_and(|k| k == *KEY.0.public_key()));
    let refused = |bytes: &[u8]| {
        assert_eq!(
            RecipientPublicKey::from_bytes(bytes),
            Err(CryptoError::InvalidKey)
        );
    };
    refused(&encoded[..encoded.len() - 1]);
    refused(&[&encoded[..], &[0]].concat());
    refused(&bytes(&KEY.1));
    // A coefficient at q or above (not canonical), at both positions.
    let mut altered = encoded.clone();
    altered[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&[0x01, 0x0d]);
    refused(&altered);
    let mut altered = encoded.clone();
    altered[HEADER_LEN + DK_VECTOR_LEN - 1] = 0xff;
    refused(&altered);
    // A point off the curve, another point format.
    let mut altered = encoded.clone();
    altered[PUBLIC_KEY_LEN - 1] ^= 1;
    refused(&altered);
    let mut altered = encoded;
    altered[HEADER_LEN + EK_LEN] = 0x06;
    refused(&altered);
}

#[test]
fn modulus_check() {
    // Two coefficients per 3 bytes, least significant bits first.
    let pack = |a: u16, b: u16| {
        let [a0, a1] = a.to_le_bytes();
        let [b0, b1] = (b << 4).to_le_bytes();
        [a0, a1 | b0, b1]
    };
    for x in 0..4096 {
        assert_eq!(reduced(&pack(x, 0)), x < 3329, "{x}");
        assert_eq!(reduced(&pack(0, x)), x < 3329, "{x}");
    }
}

#[test]
fn private_key_decoding_is_strict() {
    let encoded = bytes(&KEY.1);
    assert_eq!(encoded.len(), PRIVATE_KEY_LEN);
    let refused = |bytes: &[u8], what: &str| {
        assert_eq!(
            RecipientKey::from_bytes(&secret(bytes)).err(),
            Some(CryptoError::InvalidKey),
            "{what}"
        );
    };
    refused(&encoded[..encoded.len() - 1], "short");
    refused(&[&encoded[..], &[0]].concat(), "long");
    refused(&KEY.0.public_key().to_bytes(), "public key");
    for (at, what) in [
        (0, "magic"),
        (4, "version"),
        (5, "kind"),
        (7, "suite"),
        (HEADER_LEN + 600, "secret vector"),
        (HEADER_LEN + DK_VECTOR_LEN + 600, "encapsulation key"),
        (HEADER_LEN + DK_VECTOR_LEN + EK_LEN + 5, "hash of the key"),
    ] {
        let mut altered = encoded.clone();
        altered[at] ^= 1;
        refused(&altered, what);
    }
    for scalar in [[0u8; 32], [0xff; 32]] {
        let mut altered = encoded.clone();
        altered[HEADER_LEN + DK_LEN..].copy_from_slice(&scalar);
        refused(&altered, "scalar");
    }
}

/// Frozen envelopes: one made by this module, one by an independent
/// implementation of the module documentation (Go 1.27 standard library:
/// crypto/mlkem, crypto/ecdh, crypto/hkdf, AES-GCM).
#[test]
fn vectors_open() {
    let key = RecipientKey::from_bytes(&secret(include_bytes!(
        "../../../tests/vectors/hybrid/recipient-private.bin"
    )))
    .unwrap();
    assert_eq!(
        key.public_key().to_bytes(),
        include_bytes!("../../../tests/vectors/hybrid/recipient-public.bin")
    );
    for envelope in [
        &include_bytes!("../../../tests/vectors/hybrid/envelope.bin")[..],
        include_bytes!("../../../tests/vectors/hybrid/envelope-go.bin"),
    ] {
        assert_eq!(
            bytes(&key.open(envelope, crate::hybrid::fuzz::AAD).unwrap()),
            b"vector secret"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn round_trips(plain in prop::collection::vec(any::<u8>(), 0..300), aad in prop::collection::vec(any::<u8>(), 0..80)) {
        let sealed = KEY.0.public_key().seal(&secret(&plain), &aad).unwrap();
        prop_assert_eq!(sealed.len(), OVERHEAD + plain.len());
        prop_assert_eq!(bytes(&KEY.0.open(&sealed, &aad).unwrap()), plain);
    }

    #[test]
    fn altered_is_refused(
        plain in prop::collection::vec(any::<u8>(), 0..64),
        aad in prop::collection::vec(any::<u8>(), 0..32),
        at in any::<prop::sample::Index>(),
        bit in 0u8..8,
        cut in any::<prop::sample::Index>(),
    ) {
        let sealed = KEY.0.public_key().seal(&secret(&plain), &aad).unwrap();
        let mut altered = sealed.clone();
        altered[at.index(sealed.len())] ^= 1 << bit;
        prop_assert!(KEY.0.open(&altered, &aad).is_err());
        prop_assert!(KEY.0.open(&sealed[..cut.index(sealed.len())], &aad).is_err());
        let mut other = aad.clone();
        other.push(0);
        prop_assert!(KEY.0.open(&sealed, &other).is_err());
    }
}
