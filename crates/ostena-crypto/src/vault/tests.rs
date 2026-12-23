use proptest::prelude::*;

use super::*;
use crate::sealed::Sharing;

const VAULT: [u8; 16] = [7; 16];

fn binding() -> Binding {
    Binding {
        vault: VAULT,
        secret: [9; 16],
        version: 2,
        kind: 1,
    }
}

fn unseal() -> RootSecret {
    let sharing = Sharing::vault(5, 3).unwrap();
    RootSecret::generate_shared(sharing).unwrap().0
}

fn secret(text: &[u8]) -> SecretBytes {
    SecretBytes::from(text.to_vec())
}

fn plain(bytes: &SecretBytes) -> Vec<u8> {
    // SECRET-EXPOSURE: test assertion on a throwaway value.
    #[expect(clippy::disallowed_methods)]
    let v = bytes.expose_secret().to_vec();
    v
}

#[test]
fn a_master_key_opens_with_its_unseal_secret_and_vault_only() {
    let root = unseal();
    let (key, sealed) = MasterKey::generate(&root, VAULT).unwrap();
    assert_eq!(sealed.len(), SEALED_KEY_LEN);
    assert_eq!(kid(&sealed), Some(key.kid()));
    let again = MasterKey::open(&sealed, &root, VAULT).unwrap();
    let ciphertext = key.seal(&secret(b"pw"), &binding()).unwrap();
    assert_eq!(
        plain(&again.open_secret(&ciphertext, &binding()).unwrap()),
        b"pw"
    );
    assert!(MasterKey::open(&sealed, &unseal(), VAULT).is_err());
    assert!(MasterKey::open(&sealed, &root, [8; 16]).is_err());
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert!(MasterKey::open(&bad, &root, VAULT).is_err(), "byte {i}");
    }
}

#[test]
fn resealing_keeps_the_key_and_locks_the_former_secret_out() {
    let (old, new) = (unseal(), unseal());
    let (key, sealed) = MasterKey::generate(&old, VAULT).unwrap();
    let resealed = MasterKey::reseal(&sealed, &old, &new, VAULT).unwrap();
    assert_eq!(
        MasterKey::open(&resealed, &new, VAULT).unwrap().kid(),
        key.kid()
    );
    assert!(MasterKey::open(&resealed, &old, VAULT).is_err());
    assert!(MasterKey::reseal(&sealed, &new, &old, VAULT).is_err());
}

#[test]
fn every_byte_and_every_field_of_the_binding_is_authenticated() {
    let (key, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
    let sealed = key.seal(&secret(b"hunter2"), &binding()).unwrap();
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x80;
        assert!(key.open_secret(&bad, &binding()).is_err(), "byte {i}");
        assert!(key.open_secret(&sealed[..i], &binding()).is_err());
    }
    let b = binding();
    for moved in [
        Binding {
            vault: [0; 16],
            ..b
        },
        Binding {
            secret: [0; 16],
            ..b
        },
        Binding { version: 3, ..b },
        Binding { kind: 2, ..b },
    ] {
        assert!(key.open_secret(&sealed, &moved).is_err(), "{moved:?}");
        let (other, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
        assert!(key.rewrap(&other, &sealed, &moved).is_err(), "{moved:?}");
    }
}

/// The body of one version under the data key of another: refused.
#[test]
fn halves_of_two_versions_do_not_mix() {
    let (key, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
    let one = key.seal(&secret(b"one"), &binding()).unwrap();
    let two = key.seal(&secret(b"two"), &binding()).unwrap();
    let mixed = [&one[..BODY], &two[BODY..]].concat();
    assert!(key.open_secret(&mixed, &binding()).is_err());
}

#[test]
fn rewrapping_moves_the_secret_to_the_new_key_only() {
    let root = unseal();
    let (old, _) = MasterKey::generate(&root, VAULT).unwrap();
    let (new, _) = MasterKey::generate(&root, VAULT).unwrap();
    let sealed = old.seal(&secret(b"hunter2"), &binding()).unwrap();
    let moved = old.rewrap(&new, &sealed, &binding()).unwrap();
    assert_eq!(kid(&moved), Some(new.kid()));
    assert_eq!(moved[BODY..], sealed[BODY..]);
    assert_eq!(
        plain(&new.open_secret(&moved, &binding()).unwrap()),
        b"hunter2"
    );
    assert!(old.open_secret(&moved, &binding()).is_err());
}

#[test]
fn the_length_of_a_password_does_not_show() {
    let (key, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
    let len = |n: usize| key.seal(&secret(&vec![b'x'; n]), &binding()).unwrap().len();
    assert_eq!(len(1), len(62));
    assert_eq!(len(63), len(62) + PAD);
    for bad in [0, MAX_SECRET + 1, 70_000] {
        assert_eq!(
            key.seal(&secret(&vec![b'x'; bad]), &binding()).err(),
            Some(CryptoError::Encrypt)
        );
    }
}

#[test]
fn a_tag_covers_the_sheet_and_its_owner() {
    let (key, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
    let tag = key.tag(VAULT, [1; 16], b"{}");
    assert!(key.verify_tag(VAULT, [1; 16], b"{}", &tag));
    assert!(!key.verify_tag(VAULT, [2; 16], b"{}", &tag));
    assert!(!key.verify_tag([0; 16], [1; 16], b"{}", &tag));
    assert!(!key.verify_tag(VAULT, [1; 16], b"{ }", &tag));
    assert!(!key.verify_tag(VAULT, [1; 16], b"{}", &tag[..31]));
}

#[test]
fn another_version_or_suite_is_refused() {
    let (key, _) = MasterKey::generate(&unseal(), VAULT).unwrap();
    let sealed = key.seal(&secret(b"x"), &binding()).unwrap();
    assert_eq!(sealed[..3], [1, 0x02, 0x01]);
    for i in 0..3 {
        let mut bad = sealed.clone();
        bad[i] ^= 2;
        assert_eq!(kid(&bad), None);
    }
    assert_eq!(kid(&sealed[..HEADER_LEN - 1]), None);
}

proptest! {
    #[test]
    fn any_secret_round_trips(
        text in proptest::collection::vec(any::<u8>(), 1..300),
        version in any::<u32>(),
        id in any::<[u8; 16]>(),
    ) {
        let (_, key) = fuzz::keys();
        let b = Binding { version, secret: id, ..binding() };
        let sealed = key.seal(&secret(&text), &b).unwrap();
        prop_assert_eq!(plain(&key.open_secret(&sealed, &b).unwrap()), text);
        prop_assert_eq!((sealed.len() - BODY - aead::OVERHEAD) % PAD, 0);
    }

    #[test]
    fn padding_is_strict(data in proptest::collection::vec(any::<u8>(), 0..200)) {
        let (unseal, key) = fuzz::keys();
        fuzz::decode(&data, &unseal, &key, [&[], &[0; BODY]]);
    }
}
