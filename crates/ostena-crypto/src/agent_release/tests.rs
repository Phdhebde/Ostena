use proptest::prelude::*;

use super::*;
use crate::hybrid::signature::SigningKey;
use crate::release_key::KeyUse;

fn package(name: &str, size: u64) -> Package {
    Package {
        platform: Platform::of_package(name).unwrap(),
        name: name.into(),
        size,
    }
}

fn whole() -> Description {
    Description::new(
        "1.2.0~rc.1",
        1_798_000_000,
        vec![
            package("ostena-agent-1.2.0-x64.msi", 7),
            package("ostena_1.2.0~rc.1_amd64.deb", 5),
            package("ostena-agent_1.2.0~rc.1_amd64.deb", 3),
        ],
    )
    .unwrap()
}

fn signed(key: &SigningKey) -> Head {
    Head::sign(&whole(), &[[1; 32], [2; 32], [3; 32]], key).unwrap()
}

#[test]
fn a_description_is_canonical() {
    let text = whole().encode();
    assert_eq!(
        text,
        "ostena-agents-v1\nversion: 1.2.0~rc.1\nserial: 1798000000\n\
         debian-amd64 3 ostena-agent_1.2.0~rc.1_amd64.deb\n\
         debian-amd64 5 ostena_1.2.0~rc.1_amd64.deb\n\
         windows-x64 7 ostena-agent-1.2.0-x64.msi\n"
    );
    assert_eq!(Description::decode(text.as_bytes()), Ok(whole()));
    for wrong in [
        text.replace("serial: 1", "serial: 01"),
        text.replace("serial: 1798000000", "serial: 0"),
        text.replace("agents-v1", "update-v1"),
        text.replace("version: 1", "version: v1"),
        text.replace("amd64 3 ", "amd64 0 "),
        text.replace("windows-x64 7", "debian-amd64 7"),
        text.replace("windows-x64 7", "windows-x64 268435457"),
        text.replace("ostena-agent-1.2.0-x64", "../ostena-agent-1.2.0"),
        // Without one of the two packages of Debian.
        text.replace("debian-amd64 5 ostena_1.2.0~rc.1_amd64.deb\n", ""),
        text.lines().rev().collect::<Vec<_>>().join("\n") + "\n",
        text.trim_end().to_owned(),
        format!("{text}\n"),
        "ostena-agents-v1\nversion: 1\nserial: 1\n".to_owned(),
    ] {
        assert!(Description::decode(wrong.as_bytes()).is_err(), "{wrong}");
    }
}

#[test]
fn a_signed_file_is_read_back() {
    let (key, _) = SigningKey::generate().unwrap();
    let head = signed(&key);
    let mut file = head.encode();
    let start = file.len();
    file.extend_from_slice(b"packages");
    let (read, at) = Head::decode(&file).unwrap();
    assert_eq!((&read, at), (&head, start));
    let release = read.verify(&[key.verifying_key().clone()]).unwrap();
    assert_eq!(release, read.unverified().unwrap());
    let located: Vec<_> = release
        .located()
        .map(|(p, d, at)| (p.name.as_str(), d[0], at))
        .collect();
    assert_eq!(
        located,
        [
            ("ostena-agent_1.2.0~rc.1_amd64.deb", 1, 0),
            ("ostena_1.2.0~rc.1_amd64.deb", 2, 3),
            ("ostena-agent-1.2.0-x64.msi", 3, 8),
        ]
    );
    assert_eq!(release.packages_len(), 15);
}

#[test]
fn another_key_or_another_content_is_refused() {
    let (key, _) = SigningKey::generate().unwrap();
    let (other, _) = SigningKey::generate().unwrap();
    let trusted = [key.verifying_key().clone()];
    let head = signed(&key);
    assert!(matches!(
        head.verify(&[other.verifying_key().clone()]),
        Err(AgentReleaseError::Release(ReleaseError::UnknownKey(_)))
    ));
    assert!(matches!(
        head.verify(&[]),
        Err(AgentReleaseError::Release(ReleaseError::TrustedKeys))
    ));
    let mut newer = head.clone();
    newer.description = String::from_utf8(newer.description)
        .unwrap()
        .replace("1798000000", "1799000000")
        .into_bytes();
    assert!(matches!(
        newer.verify(&trusted),
        Err(AgentReleaseError::Manifest(_))
    ));
    let mut resigned = head.clone();
    resigned.manifest = signed(&other).manifest;
    resigned.manifest.reverse();
    assert!(matches!(
        resigned.verify(&trusted),
        Err(AgentReleaseError::Release(ReleaseError::BadSignature))
    ));
}

/// A manifest signed for something else, even by the right key, is not an
/// update of the agents.
#[test]
fn the_manifest_of_another_deliverable_is_refused() {
    let (key, _) = SigningKey::generate().unwrap();
    let trusted = [key.verifying_key().clone()];
    let description = whole().encode().into_bytes();
    let entry = |name: &str| Entry::new(name, [1; 32]).unwrap();
    let own = Entry::new(DESCRIPTION, crate::sha256::digest(&description)).unwrap();
    let packages = || whole().packages.into_iter().map(|p| entry(&p.name));
    let mut more: Vec<Entry> = packages().collect();
    more.extend([own.clone(), entry("ostena.exe")]);
    let fewer: Vec<Entry> = packages().skip(1).chain([own]).collect();
    for entries in [packages().collect(), more, fewer] {
        let manifest = Manifest::new(entries).unwrap();
        let head = Head {
            signature: release::sign(&manifest, &key).unwrap().to_text(),
            manifest: manifest.encode().into_bytes(),
            description: description.clone(),
        };
        assert!(matches!(
            head.verify(&trusted),
            Err(AgentReleaseError::Manifest(_))
        ));
    }
}

#[test]
fn a_truncated_head_is_refused() {
    let (key, _) = SigningKey::generate().unwrap();
    let file = signed(&key).encode();
    for end in [0, 10, 30, 60, file.len() - 1] {
        assert!(Head::decode(&file[..end]).is_err(), "{end}");
    }
    for line in [
        "ostena-agents-file-v1 1 1 1 1\nabc",
        "ostena-agents-file-v1 01 1 1\nabc",
        "ostena-agents-file-v1 99999999 1 1\nabc",
        "ostena-agents-file-v1 1 1\nabc",
        "ostena-agents-file-v2 1 1 1\nabc",
    ] {
        assert!(Head::decode(line.as_bytes()).is_err(), "{line}");
    }
}

/// The keys of the binary are readable, and none is a test key.
#[test]
fn published_keys_are_publication_keys() {
    for key in published_keys().unwrap() {
        assert_eq!(key.key_use(), KeyUse::Publication);
    }
}

proptest! {
    #[test]
    fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Description::decode(&bytes);
        let _ = Head::decode(&bytes);
    }

    #[test]
    fn a_head_is_canonical(
        lens in (0u8..20, 0u8..20, 0u8..20),
        rest in proptest::collection::vec(0u8..128, 0..80),
    ) {
        let mut file = format!("{MAGIC} {} {} {}\n", lens.0, lens.1, lens.2).into_bytes();
        file.extend_from_slice(&rest);
        if let Ok((head, at)) = Head::decode(&file) {
            prop_assert_eq!(head.encode(), &file[..at]);
        }
    }
}
