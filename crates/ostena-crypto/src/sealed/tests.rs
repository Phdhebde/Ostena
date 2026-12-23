use super::*;

fn secret(text: &str) -> SecretBytes {
    SecretBytes::from(text.as_bytes().to_vec())
}

fn reparse(share: &Share) -> Share {
    Share::parse(&secret(&share.to_text())).unwrap()
}

fn plain(bytes: &SecretBytes) -> Vec<u8> {
    // SECRET-EXPOSURE: test assertion on a throwaway value.
    #[expect(clippy::disallowed_methods)]
    let v = bytes.expose_secret().to_vec();
    v
}

#[test]
fn any_two_shares_open_the_seal() {
    let (root, shares) = RootSecret::generate().unwrap();
    let sealed = seal(&secret("pkcs8 bytes"), &root).unwrap();
    for (a, b) in [(0, 1), (0, 2), (1, 2), (1, 0), (2, 0)] {
        let rebuilt = RootSecret::combine(&[reparse(&shares[a]), reparse(&shares[b])]).unwrap();
        assert_eq!(plain(&open(&sealed, &rebuilt).unwrap()), b"pkcs8 bytes");
    }
    // All three work too.
    let all: Vec<Share> = shares.iter().map(reparse).collect();
    assert!(open(&sealed, &RootSecret::combine(&all).unwrap()).is_ok());
}

#[test]
fn one_share_alone_is_refused() {
    let (_, shares) = RootSecret::generate().unwrap();
    for share in &shares {
        assert_eq!(
            RootSecret::combine(&[reparse(share)]).err(),
            Some(SealError::NotEnoughShares)
        );
    }
    assert_eq!(
        RootSecret::combine(&[]).err(),
        Some(SealError::NotEnoughShares)
    );
}

#[test]
fn the_same_share_twice_is_refused() {
    let (_, shares) = RootSecret::generate().unwrap();
    assert_eq!(
        RootSecret::combine(&[reparse(&shares[0]), reparse(&shares[0])]).err(),
        Some(SealError::NotEnoughShares)
    );
}

#[test]
fn shares_of_another_root_do_not_open() {
    let (root, shares) = RootSecret::generate().unwrap();
    let (_, others) = RootSecret::generate().unwrap();
    let sealed = seal(&secret("key"), &root).unwrap();
    let mixed = RootSecret::combine(&[reparse(&shares[0]), reparse(&others[1])]).unwrap();
    assert_eq!(open(&sealed, &mixed).err(), Some(SealError::Open));
}

#[test]
fn shares_are_56_base32_characters_with_ids_1_to_3() {
    let (_, shares) = RootSecret::generate().unwrap();
    let ids: Vec<u8> = shares.iter().map(Share::id).collect();
    assert_eq!(ids, vec![1, 2, 3]);
    for share in &shares {
        let text = share.to_text();
        let chars: String = text.chars().filter(|c| *c != '-').collect();
        assert_eq!(chars.len(), SHARE_CHARS);
        assert!(chars.bytes().all(|c| ALPHABET.contains(&c)));
        // Typed back in lower case, with spaces: accepted.
        let typed = text.to_lowercase().replace('-', " ");
        assert_eq!(Share::parse(&secret(&typed)).unwrap().id(), share.id());
    }
}

#[test]
fn transcription_mistakes_are_caught() {
    let (_, shares) = RootSecret::generate().unwrap();
    let text: Vec<u8> = shares[0].to_text().into_bytes();
    // Every single-character substitution is caught by the checksum (or the
    // alphabet), whatever the position.
    for i in (0..text.len()).filter(|&i| text[i] != b'-') {
        let mut bad = text.clone();
        bad[i] = if bad[i] == b'Z' { b'Y' } else { b'Z' };
        assert_eq!(
            Share::parse(&SecretBytes::from(bad)).err(),
            Some(SealError::Share),
            "position {i}"
        );
    }
    for bad in ["", "ABC", &"U".repeat(56), &"A".repeat(57), &"A".repeat(55)] {
        assert_eq!(Share::parse(&secret(bad)).err(), Some(SealError::Share));
    }
}

#[test]
fn tampering_is_refused() {
    let (root, _) = RootSecret::generate().unwrap();
    let sealed = seal(&secret("key"), &root).unwrap();
    for i in [0, 9, 20, 35, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert!(open(&bad, &root).is_err(), "byte {i}");
    }
    assert_eq!(open(&sealed[..30], &root).err(), Some(SealError::Format));
    let mut weak = sealed.clone();
    weak[8..12].copy_from_slice(&1000u32.to_be_bytes());
    assert_eq!(open(&weak, &root).err(), Some(SealError::Format));
    let mut v1 = sealed.clone();
    v1[..8].copy_from_slice(b"OSTSEAL1");
    assert_eq!(open(&v1, &root).err(), Some(SealError::Format));
}

#[test]
fn crc_matches_the_ccitt_reference() {
    // CRC-16/CCITT-FALSE check value.
    assert_eq!(crc16(b"123456789".iter()), 0x29b1);
}

#[test]
fn secret_is_256_bits_and_shares_56_characters() {
    // PG-083 v3.00 RecoPQTailleCléSym: at least 192 bits; 256 bits like AES-256.
    assert_eq!(SECRET_LEN * 8, 256);
    assert_eq!(SHARE_CHARS, 56);
}

/// The unseal secret of the vault: three shares of five, whichever, and
/// never two; a share of the root is not one of the vault, nor the reverse.
#[test]
fn the_vault_sharing_has_its_own_threshold_and_domain() {
    let sharing = Sharing::vault(5, 3).unwrap();
    let (root, shares) = RootSecret::generate_shared(sharing).unwrap();
    assert_eq!(shares.len(), 5);
    let again = |i: usize| sharing.parse(&secret(&shares[i].to_text())).unwrap();
    for a in 0..5 {
        for b in 0..5 {
            for c in 0..5 {
                let set = [again(a), again(b), again(c)];
                let combined = RootSecret::combine_shared(sharing, &set);
                if a == b || b == c || a == c {
                    assert_eq!(combined.err(), Some(SealError::NotEnoughShares));
                } else {
                    assert_eq!(plain(combined.unwrap().bytes()), plain(root.bytes()));
                }
            }
        }
    }
    let two = [again(0), again(1)];
    assert_eq!(
        RootSecret::combine_shared(sharing, &two).err(),
        Some(SealError::NotEnoughShares)
    );
    // Two shares taken for a 2-of-5 sharing give another secret.
    let wrong = RootSecret::combine_shared(Sharing::vault(5, 2).unwrap(), &two).unwrap();
    assert_ne!(plain(wrong.bytes()), plain(root.bytes()));

    let (_, of_root) = RootSecret::generate().unwrap();
    assert!(sharing.parse(&secret(&of_root[0].to_text())).is_err());
    assert!(Share::parse(&secret(&shares[0].to_text())).is_err());
    for (shares, threshold) in [(5, 1), (2, 3), (17, 3), (0, 0)] {
        assert!(Sharing::vault(shares, threshold).is_none());
    }
}

/// The root keeps its format: the checksum domain of its shares is the
/// one of the ceremonies already held.
#[test]
fn shares_of_the_root_keep_their_format() {
    let body: Vec<u8> = std::iter::once(1).chain(0..32).collect();
    let sum = crc16(b"ostena-root-share-v1".iter().chain(&body)).to_be_bytes();
    let share = Share(SecretBytes::from([&body[..], &sum].concat()));
    assert_eq!(Share::parse(&secret(&share.to_text())).unwrap().id(), 1);
}
