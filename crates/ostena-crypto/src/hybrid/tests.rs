use super::*;

const KINDS: [Kind; 6] = [
    Kind::RecipientPublic,
    Kind::RecipientPrivate,
    Kind::Envelope,
    Kind::Verifying,
    Kind::Signing,
    Kind::Signature,
];

#[test]
fn headers_are_fixed_and_distinct() {
    assert_eq!(Kind::Envelope.header(), *b"OSTH\x01\x03\x00\x01");
    assert_eq!(Kind::Signature.header(), *b"OSTH\x01\x06\x01\x01");
    for a in KINDS {
        for b in KINDS {
            assert_eq!(a.body(&b.header()).is_some(), a == b);
        }
    }
}

#[test]
fn another_version_kind_suite_or_length_is_refused() {
    for kind in KINDS {
        let header = kind.header();
        assert_eq!(kind.body(&header), Some(&[][..]));
        for cut in 0..HEADER_LEN {
            assert_eq!(kind.body(&header[..cut]), None);
        }
        for i in 0..HEADER_LEN {
            for bit in 0..8 {
                let mut altered = header;
                altered[i] ^= 1 << bit;
                assert_eq!(kind.body(&altered), None);
            }
        }
    }
    assert_eq!(two::<1, 2>(&[1, 2, 3]), Some((&[1], &[2, 3])));
    assert_eq!(two::<1, 2>(&[1, 2]), None);
    assert_eq!(two::<1, 2>(&[1, 2, 3, 4]), None);
}
