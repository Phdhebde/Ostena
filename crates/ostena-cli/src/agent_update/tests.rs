use std::cell::{Cell, RefCell};
use std::io::Cursor;

use ostena_crypto::agent_release::{Description, Head, Package};
use ostena_crypto::hybrid::signature::SigningKey;
use ostena_crypto::sha256;

use super::engine::{Host, apply, check, copy_verified};
use super::*;

const PLATFORM: Platform = Platform::WindowsX64;
const MSI: &str = "ostena-agent-1.0.0-x64.msi";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-agu-{name}-{}", std::process::id()));
        renew_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build(serial: u64) -> Build {
    Build {
        version: "1.0.0".into(),
        serial,
    }
}

fn head(key: &SigningKey, serial: u64, content: &[u8]) -> Head {
    let package = Package {
        platform: PLATFORM,
        name: MSI.into(),
        size: content.len() as u64,
    };
    let description = Description::new("1.0.0", serial, vec![package]).unwrap();
    Head::sign(&description, &[sha256::digest(content)], key).unwrap()
}

/// A machine whose tools do what the test says.
struct Fake {
    installed: Cell<u64>,
    /// What installing does: the serial then in place, or an error.
    install: Result<u64, &'static str>,
    restore: Result<u64, &'static str>,
    /// The serials whose agent comes back.
    healthy: Vec<u64>,
    seen: RefCell<Vec<u8>>,
}

impl Fake {
    fn new(install: Result<u64, &'static str>, healthy: &[u64]) -> Self {
        Self {
            installed: Cell::new(10),
            install,
            restore: Ok(10),
            healthy: healthy.to_vec(),
            seen: RefCell::default(),
        }
    }

    fn set(&self, done: Result<u64, &'static str>) -> Result<(), String> {
        self.installed.set(done.map_err(str::to_owned)?);
        Ok(())
    }

    /// Offers the serial 20.
    fn run(&self, name: &str) -> Result<(), Failure> {
        let dir = Dir::new(name);
        let (key, _) = SigningKey::generate().unwrap();
        let head = head(&key, 20, b"new");
        let release = check(
            &head,
            &[key.verifying_key().clone()],
            PLATFORM,
            &build(self.installed.get()),
        )?;
        apply(
            self,
            &release,
            PLATFORM,
            &mut |_, _| Ok(Box::new(Cursor::new(b"new"))),
            &dir.0,
        )
    }
}

impl Host for Fake {
    fn installed(&self) -> Result<Build, Failure> {
        Ok(build(self.installed.get()))
    }
    fn save(&self, dir: &Path) -> Result<Vec<PathBuf>, Failure> {
        Ok(vec![dir.join("previous")])
    }
    fn install(&self, packages: &[PathBuf]) -> Result<(), String> {
        *self.seen.borrow_mut() = fs::read(&packages[0]).unwrap();
        self.set(self.install)
    }
    fn restore(&self, saved: &[PathBuf]) -> Result<(), String> {
        assert!(saved[0].ends_with("previous"));
        self.set(self.restore)
    }
    fn healthy(&self) -> Result<(), String> {
        if self.healthy.contains(&self.installed.get()) {
            Ok(())
        } else {
            Err("pas relié".into())
        }
    }
    fn say(&self, _: &str) {}
}

#[test]
fn an_update_that_comes_back_stays() {
    let host = Fake::new(Ok(20), &[10, 20]);
    assert_eq!(host.run("good"), Ok(()));
    assert_eq!(host.installed.get(), 20);
    assert_eq!(*host.seen.borrow(), b"new");
}

#[test]
fn a_failure_puts_the_previous_version_back() {
    // The package is refused by the system.
    let host = Fake::new(Err("dpkg"), &[10, 20]);
    assert_eq!(host.run("refused").unwrap_err().code, Code::InstallFailed);
    assert_eq!(host.installed.get(), 10);
    // It installs, and the agent does not come back.
    let host = Fake::new(Ok(20), &[10]);
    assert_eq!(host.run("silent").unwrap_err().code, Code::NotConnected);
    assert_eq!(host.installed.get(), 10);
    // It is not the build that was signed.
    let host = Fake::new(Ok(19), &[10, 19, 20]);
    assert_eq!(host.run("other").unwrap_err().code, Code::InstallFailed);
    assert_eq!(host.installed.get(), 10);
}

#[test]
fn a_failure_that_cannot_be_undone_says_so() {
    let mut host = Fake::new(Ok(20), &[10]);
    host.restore = Err("disque plein");
    let e = host.run("stuck").unwrap_err();
    assert_eq!(e.code, Code::NotRestored);
    assert!(e.detail.contains("disque plein"), "{e}");
    // Put back, and not connected either.
    let host = Fake::new(Ok(20), &[]);
    assert_eq!(host.run("dark").unwrap_err().code, Code::NotRestored);
    // The tools failed, and changed nothing: the machine is as it was.
    let mut host = Fake::new(Err("occupé"), &[10]);
    host.restore = Err("occupé");
    assert_eq!(host.run("busy").unwrap_err().code, Code::InstallFailed);
}

#[test]
fn what_is_offered_is_checked() {
    let (key, _) = SigningKey::generate().unwrap();
    let (other, _) = SigningKey::generate().unwrap();
    let trusted = [key.verifying_key().clone()];
    let offered = head(&key, 20, b"new");
    let code = |head: &Head, platform, installed| {
        check(head, &trusted, platform, &build(installed))
            .map_or_else(|e| e.code.as_str(), |_| "ok")
    };
    assert_eq!(code(&offered, PLATFORM, 19), "ok");
    // The same, or an older one, is never installed again.
    assert_eq!(code(&offered, PLATFORM, 20), "AGU-E006");
    assert_eq!(code(&offered, PLATFORM, 21), "AGU-E006");
    assert_eq!(code(&offered, Platform::DebianAmd64, 19), "AGU-E008");
    assert_eq!(code(&head(&other, 20, b"new"), PLATFORM, 19), "AGU-E003");
    // The description of another release, under this signature.
    let mixed = Head {
        description: head(&key, 30, b"new").description,
        ..offered
    };
    assert_eq!(code(&mixed, PLATFORM, 19), "AGU-E003");
}

#[test]
fn a_package_is_copied_only_as_signed() {
    let dir = Dir::new("copy");
    let package = Package {
        platform: PLATFORM,
        name: MSI.into(),
        size: 3,
    };
    let digest = sha256::digest(b"new");
    let copy = |content: &[u8], to: &str| {
        copy_verified(&package, &digest, content, &dir.0.join(to)).map_err(|e| e.code)
    };
    assert_eq!(copy(b"new", "a"), Ok(()));
    // In a signed file, the next package follows.
    assert_eq!(copy(b"new and more", "b"), Ok(()));
    assert_eq!(fs::read(dir.0.join("b")).unwrap(), b"new");
    assert_eq!(copy(b"ne", "c"), Err(Code::Altered));
    assert_eq!(copy(b"old", "d"), Err(Code::Altered));
}

#[test]
fn a_release_file_is_read_as_written() {
    assert_eq!(
        Build::parse("version: 1.0.0\nserial: 12\n"),
        Some(build(12))
    );
    for wrong in [
        "",
        "version: 1.0.0\n",
        "version: 1.0.0\nserial: x\n",
        "version: $(id)\nserial: 12\n",
        "version: 1.0.0\nserial: 12\nmore\n",
    ] {
        assert_eq!(Build::parse(wrong), None, "{wrong}");
    }
}

#[test]
fn only_known_keys_are_trusted() {
    let dir = Dir::new("keys");
    let config = dir.0.join("ostena.toml");
    let code = |config: &Path| trusted(config).map_or_else(|e| e.code.as_str(), |_| "ok");
    let public = |key_use| {
        let (key, _) = SigningKey::generate().unwrap();
        let key = ReleaseKey::declare(&key, key_use).unwrap();
        let path = dir.0.join(format!("{}.key", release::hex(&key.kid())));
        fs::write(&path, key.to_text()).unwrap();
        (path, release::hex(&key.fingerprint()))
    };
    let trust = |path: &Path, print: &str| {
        try_trust_key(&config, path, Some(print)).map_or_else(|e| e.code.as_str(), |_| "ok")
    };
    // Without a configuration, a machine is in production.
    assert_eq!(code(&config), "AGU-E001");
    let (test, print) = public(KeyUse::Test);
    assert_eq!(trust(&test, &print), "AGU-E002");
    let (real, print) = public(KeyUse::Publication);
    assert_eq!(trust(&real, &"0".repeat(64)), "AGU-E002");
    assert_eq!(code(&config), "AGU-E001");
    if cfg!(windows) {
        // The rights of a temporary directory are not those of an agent.
        return;
    }
    assert_eq!(trust(&real, &print.to_uppercase()), "ok");
    assert_eq!(trust(&real, &print), "ok");
    assert_eq!(code(&config), "ok");
    // A test key that got there some other way refuses everything.
    fs::copy(&test, keys_dir(&config).join("test.pub")).unwrap();
    assert_eq!(code(&config), "AGU-E002");
    fs::write(keys_dir(&config).join("test.pub"), "x").unwrap();
    assert_eq!(code(&config), "AGU-E002");
}
