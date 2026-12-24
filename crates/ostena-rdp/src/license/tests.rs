use std::sync::atomic::{AtomicU32, Ordering};

use proptest::prelude::*;

use super::*;

const FARM: &str = "rds.corp.example";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        Self(std::env::temp_dir().join(format!(
            "ostena-rdp-license-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn names(&self) -> Vec<String> {
        fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn info(blob: &[u8]) -> LicenseInformation {
    LicenseInformation {
        version: 0x0006_0000,
        scope: "microsoft.com".into(),
        company_name: "Microsoft Corporation".into(),
        product_id: "A02".into(),
        license_info: blob.to_vec(),
    }
}

fn license(blob: &[u8]) -> StoredLicense {
    StoredLicense::from_issued(&info(blob)).unwrap()
}

fn files(dir: &Dir) -> LicenseFiles {
    let key = HmacKey::new(&HmacKey::generate().unwrap()).unwrap();
    LicenseFiles::new(dir.0.clone(), key)
}

#[test]
fn an_issued_licence_is_captured_then_presented() {
    let first = Licenses::new(None);
    assert_eq!(first.get_license(info(b"")).unwrap(), None);
    assert!(!first.presented());
    first.store_license(info(b"\x01\x02licence")).unwrap();
    let second = Licenses::new(first.issued());
    // Another licence server, or another product: not presented.
    let mut other = info(b"");
    other.scope = "other".into();
    assert_eq!(second.get_license(other).unwrap(), None);
    second.mark_refused();
    assert!(!second.presented() && !second.refused());
    // An older or newer server, a name with its nul character: presented.
    let mut same = info(b"");
    same.version = 0x000a_0000;
    same.scope.push('\0');
    assert_eq!(
        second.get_license(same).unwrap().unwrap(),
        b"\x01\x02licence"
    );
    second.mark_refused();
    assert!(second.presented() && second.refused());
}

#[test]
fn a_licence_out_of_bounds_is_not_kept() {
    assert!(StoredLicense::from_issued(&info(&vec![7; MAX_LICENSE])).is_some());
    let mut long = info(b"x");
    long.company_name = "c".repeat(MAX_FIELD + 1);
    let mut control = info(b"x");
    control.scope = "a\nb".into();
    for bad in [info(b""), info(&vec![7; MAX_LICENSE + 1]), long, control] {
        assert!(StoredLicense::from_issued(&bad).is_none());
        let cache = Licenses::new(None);
        cache.store_license(bad).unwrap();
        assert_eq!(cache.issued(), None);
        assert!(cache.outcome().out_of_bounds);
    }
}

#[test]
fn the_debug_form_has_no_licence() {
    let text = format!("{:?}", Licenses::new(Some(license(b"SECRETBLOB"))));
    assert!(text.contains("bytes: 10"), "{text}");
    assert!(
        !text.contains("83, 69") && !text.contains("SECRET"),
        "{text}"
    );
    assert!(!text.contains("microsoft"), "{text}");
}

#[test]
fn files_are_per_farm_and_replaced() {
    let dir = Dir::new();
    let files = files(&dir);
    // Nothing yet, not even the directory.
    assert_eq!(files.load(FARM), None);
    assert!(!files.forget(FARM, &license(b"one")).unwrap());
    files.save(FARM, &license(b"one")).unwrap();
    files.save("other.corp.example", &license(b"two")).unwrap();
    assert_eq!(files.load(FARM), Some(license(b"one")));
    assert_eq!(files.load("other.corp.example"), Some(license(b"two")));
    files.save(FARM, &license(b"three")).unwrap();
    assert_eq!(files.load(FARM), Some(license(b"three")));
    let names = dir.names();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.iter().all(|n| !n.contains("corp")), "{names:?}");
    // Only the licence that was refused is dropped, not a newer one.
    assert!(!files.forget(FARM, &license(b"one")).unwrap());
    assert!(files.forget(FARM, &license(b"three")).unwrap());
    assert_eq!(files.load(FARM), None);
}

#[cfg(unix)]
#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new();
    let files = files(&dir);
    files.save(FARM, &license(b"one")).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.0), 0o700);
    assert_eq!(mode(&files.path(FARM)), 0o600);
}

/// Truncated, altered at any byte, lengthened, too large, of another farm,
/// of another agent, or not a file: no licence, and the next one is kept.
#[test]
fn an_unusable_file_counts_as_none() {
    let dir = Dir::new();
    let files = files(&dir);
    files.save(FARM, &license(b"one")).unwrap();
    let path = files.path(FARM);
    let good = fs::read(&path).unwrap();
    let mut bad: Vec<Vec<u8>> = (0..good.len()).map(|n| good[..n].to_vec()).collect();
    for i in 0..good.len() {
        let mut altered = good.clone();
        altered[i] ^= 1;
        bad.push(altered);
    }
    bad.push([&good[..], b"\0"].concat());
    bad.push(vec![0; MAX_FILE + 1]);
    for bytes in bad {
        fs::write(&path, &bytes).unwrap();
        assert_eq!(files.load(FARM), None, "{} bytes", bytes.len());
    }
    fs::write(&path, &good).unwrap();
    assert!(files.load(FARM).is_some());
    fs::copy(&path, files.path("other")).unwrap();
    assert_eq!(files.load("other"), None);
    let stranger = LicenseFiles::new(
        dir.0.clone(),
        HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
    );
    fs::copy(&path, stranger.path(FARM)).unwrap();
    assert_eq!(stranger.load(FARM), None);
    // What an interrupted write left does not prevent the next one.
    fs::write(path.with_extension(TEMPORARY), b"half").unwrap();
    fs::write(&path, b"broken").unwrap();
    files.save(FARM, &license(b"two")).unwrap();
    assert_eq!(files.load(FARM), Some(license(b"two")));
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(files.load(FARM), None);
    assert!(files.save(FARM, &license(b"two")).is_err());
}

#[test]
fn the_oldest_file_leaves_when_there_are_too_many() {
    let dir = Dir::new();
    let files = files(&dir);
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    for n in 0..MAX_FILES {
        let farm = format!("farm{n}");
        files.save(&farm, &license(b"x")).unwrap();
        let age = Duration::from_secs(u64::try_from(n).unwrap());
        fs::File::options()
            .write(true)
            .open(files.path(&farm))
            .unwrap()
            .set_modified(start + age)
            .unwrap();
    }
    // A renewal takes no room.
    files.save("farm5", &license(b"y")).unwrap();
    assert!(files.load("farm0").is_some());
    files.save("one more", &license(b"x")).unwrap();
    assert_eq!(dir.names().len(), MAX_FILES);
    assert_eq!(files.load("farm0"), None);
    for kept in ["farm1", "farm5", "one more"] {
        assert!(files.load(kept).is_some(), "{kept}");
    }
}

proptest! {
    #[test]
    fn a_licence_within_bounds_is_read_back(
        version in any::<u32>(),
        fields in prop::array::uniform3("[^\\p{Cc}]{0,40}"),
        blob in prop::collection::vec(any::<u8>(), 1..600),
        extra in prop::collection::vec(any::<u8>(), 1..9),
    ) {
        let [scope, company_name, product_id] = fields;
        let issued = StoredLicense::from_issued(&LicenseInformation {
            version, scope, company_name, product_id, license_info: blob,
        }).unwrap();
        let body = issued.encode();
        prop_assert_eq!(StoredLicense::decode(&body), Some(issued));
        for cut in 0..body.len() {
            prop_assert_eq!(StoredLicense::decode(&body[..cut]), None);
        }
        prop_assert_eq!(StoredLicense::decode(&[body, extra].concat()), None);
    }

    /// Whatever is read is within the bounds, and written the same.
    #[test]
    fn arbitrary_bytes_are_read_strictly(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        if let Some(read) = StoredLicense::decode(&bytes) {
            prop_assert_eq!(read.encode(), bytes);
        }
    }
}
