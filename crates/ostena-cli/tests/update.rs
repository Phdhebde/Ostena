//! `ostena update` with the real binary (ADR-0017): a bundle as `cargo xtask
//! offline-bundle` makes it, signed, then every refusal, on the root of a
//! system made for the test. `apt-get` is a script that tells what it was
//! given; `dpkg` and `tar` are the ones of the machine.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use ostena_crypto::release::hex;
use ostena_crypto::sha256;

const OSTENA: &str = env!("CARGO_BIN_EXE_ostena");

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[track_caller]
fn ok(out: &Output) -> String {
    assert!(out.status.success(), "{}", text(out));
    text(out)
}

#[track_caller]
fn refused(out: &Output, code: &str) {
    assert!(
        !out.status.success() && text(out).contains(code),
        "{code} expected: {}",
        text(out)
    );
}

/// A machine, in a directory, and a release desk beside it.
struct Lab {
    dir: PathBuf,
    root: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Lab {
    /// In production, as any machine without a configuration.
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ostena-update-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("root");
        for sub in ["etc/ostena", "run", "var/lib/dpkg", "usr/share/ostena"] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        fs::write(root.join("var/lib/dpkg/status"), "").unwrap();
        fs::create_dir_all(dir.join("bin")).unwrap();
        let apt = dir.join("bin/apt-get");
        fs::write(
            &apt,
            "#!/bin/sh\necho \"$*\" >> \"$APT_LOG\"\n\
             cat \"${2#Dir::Etc::sourcelist=}\" >> \"$APT_LOG\"\n\
             case \" $* \" in *' broken '*) exit 100 ;; esac\n",
        )
        .unwrap();
        fs::set_permissions(&apt, fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, root }
    }

    fn mode(&self, mode: &str) {
        fs::write(
            self.root.join("etc/ostena/core.toml"),
            format!("mode = \"{mode}\"\n"),
        )
        .unwrap();
    }

    fn installed(&self, version: &str, serial: u64) {
        fs::write(
            self.root.join("usr/share/ostena/release"),
            format!("version: {version}\nserial: {serial}\n"),
        )
        .unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        // The laxest umask: what it creates must still be its own.
        Command::new("sh")
            .args(["-c", "umask 0; exec \"$0\" \"$@\"", OSTENA])
            .args(args)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    s(&self.dir.join("bin")),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("APT_LOG", self.dir.join("apt.log"))
            .output()
            .unwrap()
    }

    /// `ostena update …` on this machine.
    fn update(&self, args: &[&str]) -> Output {
        let (options, last) = match args.iter().position(|a| *a == "--") {
            Some(at) => args.split_at(at),
            None => (args, &[][..]),
        };
        self.run(&[&["update"], options, &["--root", s(&self.root)], last].concat())
    }

    /// Draws the key `name`; returns its fingerprint.
    fn key(&self, name: &str, key_use: &str) -> String {
        let at = |suffix: &str| self.dir.join(format!("{name}.{suffix}"));
        let out = ok(&self.run(&[
            "release",
            "key",
            "new",
            "--use",
            key_use,
            "--key-out",
            s(&at("key")),
            "--public-out",
            s(&at("pub")),
        ]));
        out.lines()
            .find_map(|l| l.strip_prefix("Empreinte SHA-256 : "))
            .unwrap()
            .to_owned()
    }

    fn pin(&self, name: &str, key_use: &str) {
        let fingerprint = self.key(name, key_use);
        let public = self.dir.join(format!("{name}.pub"));
        ok(&self.update(&[
            "key",
            "add",
            s(&public),
            "--fingerprint",
            &fingerprint.to_uppercase(),
        ]));
    }

    /// A bundle of `version`, signed by the key `key`: its manifest.
    fn bundle(&self, version: &str, serial: u64, key: &str) -> PathBuf {
        let name = format!("ostena-bundle-{version}-debian12-amd64");
        let out = self.dir.join(format!("out-{version}-{serial}-{key}"));
        let stage = out.join(&name);
        fs::create_dir_all(stage.join("debs")).unwrap();
        let mut sums = String::new();
        for (file, content) in [
            ("Packages", format!("Package: ostena\nVersion: {version}\n")),
            ("debs/ostena.deb", format!("binary {version}")),
        ] {
            fs::write(stage.join(file), &content).unwrap();
            let digest = hex(&sha256::digest(content.as_bytes()));
            sums += &[&digest, "  ", file, "\n"].concat();
        }
        fs::write(stage.join("SHA256SUMS"), &sums).unwrap();
        let tar = out.join(format!("{name}.tar"));
        ok(&Command::new("tar")
            .args(["--mode=u=rwX,go=rX", "-cf", s(&tar), "-C", s(&out), &name])
            .output()
            .unwrap());
        let update = out.join(format!("{name}.update"));
        fs::write(
            &update,
            format!(
                "ostena-update-v1\nversion: {version}\nserial: {serial}\nsums: {}\n",
                hex(&sha256::digest(sums.as_bytes()))
            ),
        )
        .unwrap();
        let manifest = out.join(format!("{name}.manifest"));
        self.sign(key, &manifest, &[&tar, &update]);
        manifest
    }

    fn sign(&self, key: &str, manifest: &Path, files: &[&Path]) {
        let key = self.dir.join(format!("{key}.key"));
        let mut args = vec!["release", "sign", "--key", s(&key), "--out", s(manifest)];
        args.extend(files.iter().map(|f| s(f)));
        ok(&self.run(&args));
    }

    fn history(&self) -> String {
        fs::read_to_string(self.root.join("var/lib/ostena-update/history.jsonl"))
            .unwrap_or_default()
    }
}

/// Replaces the content of a file by `change` of it.
fn alter(path: &Path, change: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = fs::read(path).unwrap();
    change(&mut bytes);
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_signed_bundle_is_opened_then_given_to_apt_alone() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    lab.installed("1.0.0", 10);
    let manifest = lab.bundle("1.1.0", 20, "release");
    let to = lab.dir.join("bundle");
    ok(&lab.update(&["verify", s(&manifest)]));
    assert!(!to.exists());
    ok(&lab.update(&["open", s(&manifest), "--to", s(&to)]));
    refused(
        &lab.update(&["open", s(&manifest), "--to", s(&to)]),
        "UPD-E008",
    );
    ok(&lab.update(&["apt", s(&to), "--", "upgrade", "-y"]));
    let log = fs::read_to_string(lab.dir.join("apt.log")).unwrap();
    assert_eq!(log.matches("[trusted=yes]").count(), 2, "{log}");
    assert!(log.contains("Dir::Etc::sourceparts=- update\n"), "{log}");
    assert!(
        log.contains("Dir::Etc::sourceparts=- upgrade -y\n"),
        "{log}"
    );
    // No source outlives the command.
    assert_eq!(fs::read_dir(lab.root.join("run")).unwrap().count(), 0);
    // The code of apt-get is the one of the command.
    let out = lab.update(&["apt", s(&to), "--", "install", "broken"]);
    assert_eq!(out.status.code(), Some(100), "{}", text(&out));
    let history = lab.history();
    for event in [
        "key_added",
        "update.opened",
        "update.apt_done",
        "update.apt_failed",
    ] {
        assert!(history.contains(event), "{event}: {history}");
    }
    // Without pinning anything, on another machine.
    ok(&lab.run(&[
        "release",
        "verify",
        s(&manifest),
        "--key",
        s(&lab.dir.join("release.pub")),
    ]));
}

#[test]
fn nothing_altered_truncated_or_signed_by_another_is_opened() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    lab.key("other", "publication");
    let to = lab.dir.join("bundle");
    let refuse = |manifest: &Path, code: &str| {
        refused(&lab.update(&["open", s(manifest), "--to", s(&to)]), code);
        assert!(!to.exists() && !lab.dir.join("bundle.partiel").exists());
    };
    let manifest = lab.bundle("1.1.0", 20, "other");
    refuse(&manifest, "REL-E003");

    let signature = |m: &Path| m.with_extension("manifest.sig");
    let mut serial = 30;
    let mut fresh = || {
        serial += 1;
        lab.bundle("1.1.0", serial, "release")
    };
    // The manifest and its signature.
    for change in [
        (|b: &mut Vec<u8>| b.truncate(b.len() / 2)) as fn(&mut Vec<u8>),
        |b| b.clear(),
        |b| b[40] ^= 1,
        |b| b.push(b'\n'),
    ] {
        let manifest = fresh();
        alter(&manifest, change);
        refuse(&manifest, "UPD-E004");
        let manifest = fresh();
        alter(&signature(&manifest), change);
        refuse(&manifest, "UPD-E004");
    }
    let manifest = fresh();
    fs::remove_file(signature(&manifest)).unwrap();
    refuse(&manifest, "UPD-E004");
    // The signature of another version.
    let (one, two) = (fresh(), fresh());
    fs::copy(signature(&one), signature(&two)).unwrap();
    refuse(&two, "REL-E004");
    // The files it lists.
    for extension in ["tar", "update"] {
        for change in [
            (|b: &mut Vec<u8>| b.truncate(b.len() - 1)) as fn(&mut Vec<u8>),
            |b| b[30] ^= 1,
            |b| b.push(0),
        ] {
            let manifest = fresh();
            alter(&manifest.with_extension(extension), change);
            refuse(&manifest, "UPD-E006");
        }
        let manifest = fresh();
        fs::remove_file(manifest.with_extension(extension)).unwrap();
        refuse(&manifest, "UPD-E006");
    }
    // A manifest of ours that is not the one of a bundle.
    let manifest = lab.dir.join("binaries.manifest");
    lab.sign("release", &manifest, &[&lab.dir.join("release.pub")]);
    refuse(&manifest, "UPD-E004");
}

#[test]
fn an_unpacked_bundle_changed_since_never_reaches_apt() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let manifest = lab.bundle("1.1.0", 20, "release");
    let to = lab.dir.join("bundle");
    let deb = to.join("debs/ostena.deb");
    let changes: [(&str, &dyn Fn()); 7] = [
        ("UPD-E006", &|| alter(&deb, |b| b[0] ^= 1)),
        ("UPD-E006", &|| fs::remove_file(&deb).unwrap()),
        ("UPD-E006", &|| {
            fs::write(to.join("debs/more.deb"), "x").unwrap();
        }),
        ("UPD-E006", &|| {
            alter(&to.join("SHA256SUMS"), |b| b[0] ^= 1);
        }),
        ("UPD-E004", &|| {
            alter(&to.join("ostena-release.manifest"), |b| b[40] ^= 1);
        }),
        ("UPD-E009", &|| {
            fs::set_permissions(&deb, fs::Permissions::from_mode(0o666)).unwrap();
        }),
        ("UPD-E009", &|| {
            let aside = lab.dir.join("aside.deb");
            fs::copy(&deb, &aside).unwrap();
            fs::remove_file(&deb).unwrap();
            std::os::unix::fs::symlink(&aside, &deb).unwrap();
        }),
    ];
    for (code, change) in changes {
        let _ = fs::remove_dir_all(&to);
        ok(&lab.update(&["open", s(&manifest), "--to", s(&to)]));
        change();
        refused(&lab.update(&["apt", s(&to), "--", "upgrade"]), code);
    }
    assert!(!lab.dir.join("apt.log").exists(), "apt-get was run");
}

#[test]
fn an_older_version_is_refused_unless_asked_for_and_logged() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let newer = lab.bundle("1.1.0", 20, "release");
    let older = lab.bundle("1.0.0", 10, "release");
    let to = lab.dir.join("bundle");
    // The version alone, or the serial alone, is enough to refuse.
    for (version, serial) in [("1.1.0", 5), ("1.0.0", 11), ("1.0.1~rc.1", 10)] {
        lab.installed(version, serial);
        refused(
            &lab.update(&["open", s(&older), "--to", s(&to)]),
            "UPD-E007",
        );
    }
    lab.installed("1.1.0", 20);
    ok(&lab.update(&["verify", s(&newer)]));
    refused(
        &lab.update(&["verify", s(&older), "--allow-rollback", " "]),
        "UPD-E007",
    );
    assert!(!lab.history().contains("rollback"));
    let allowed = ["--allow-rollback", "panne du portail"];
    ok(&lab.update(&[&["open", s(&older), "--to", s(&to)][..], &allowed].concat()));
    let history = lab.history();
    assert!(
        history.contains("update.rollback_allowed") && history.contains("panne du portail"),
        "{history}"
    );
    // Asked for again at the installation.
    refused(&lab.update(&["apt", s(&to), "--", "install"]), "UPD-E007");
    ok(&lab.update(&[&["apt", s(&to)][..], &allowed, &["--", "install"]].concat()));

    // A package from before the serials: its version alone.
    fs::remove_file(lab.root.join("usr/share/ostena/release")).unwrap();
    fs::write(
        lab.root.join("var/lib/dpkg/status"),
        "Package: ostena\nStatus: install ok installed\nMaintainer: x\nArchitecture: amd64\n\
         Version: 1.0.5\nDescription: x\n\n",
    )
    .unwrap();
    refused(&lab.update(&["verify", s(&older)]), "UPD-E007");
    ok(&lab.update(&["verify", s(&newer)]));
}

#[test]
fn a_test_key_never_updates_a_machine_in_production() {
    let lab = Lab::new();
    let fingerprint = lab.key("test", "test");
    let public = lab.dir.join("test.pub");
    let add = ["key", "add", s(&public), "--fingerprint", &fingerprint];
    // No configuration, a broken one, or none that says « development ».
    refused(&lab.update(&add), "UPD-E003");
    for mode in ["production", "\"", "autre"] {
        lab.mode(mode);
        refused(&lab.update(&add), "UPD-E003");
    }
    // Given out as a publication key: it did not sign that.
    let text = fs::read_to_string(&public).unwrap();
    let forged = lab.dir.join("forged.pub");
    fs::write(&forged, text.replace(":test:", ":publication:")).unwrap();
    refused(
        &lab.update(&["key", "add", s(&forged), "--fingerprint", &fingerprint]),
        "UPD-E002",
    );

    lab.mode("development");
    ok(&lab.update(&add));
    let manifest = lab.bundle("1.1.0", 20, "test");
    ok(&lab.update(&["verify", s(&manifest)]));
    // One role in production is enough.
    fs::write(
        lab.root.join("etc/ostena/ostena.toml"),
        "mode = \"production\"\n",
    )
    .unwrap();
    refused(&lab.update(&["verify", s(&manifest)]), "UPD-E003");
    // Nor beside a publication key.
    lab.pin("release", "publication");
    let manifest = lab.bundle("1.2.0", 30, "release");
    refused(&lab.update(&["verify", s(&manifest)]), "UPD-E003");
}

/// Pinned by a version before the double signature: refused, and said how to
/// go on, rather than passed over.
#[test]
fn a_pinned_key_in_ecdsa_alone_is_refused() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let manifest = lab.bundle("1.1.0", 20, "release");
    let former = lab
        .root
        .join("etc/ostena/release-keys/0123456789abcdef.pub");
    fs::write(&former, "ostena-release-key-v1:publication:AA:AA\n").unwrap();
    fs::set_permissions(&former, fs::Permissions::from_mode(0o644)).unwrap();
    let out = lab.update(&["verify", s(&manifest)]);
    refused(&out, "UPD-E002");
    assert!(text(&out).contains("hybride"), "{}", text(&out));
    fs::remove_file(&former).unwrap();
    ok(&lab.update(&["verify", s(&manifest)]));
}

#[test]
fn a_key_is_pinned_by_its_fingerprint_or_by_the_one_before() {
    let lab = Lab::new();
    let old = lab.key("old", "publication");
    lab.key("new", "publication");
    let (old_pub, new_pub) = (lab.dir.join("old.pub"), lab.dir.join("new.pub"));
    let manifest = lab.bundle("1.1.0", 20, "new");
    refused(&lab.update(&["verify", s(&manifest)]), "UPD-E001");
    refused(
        &lab.update(&["key", "add", s(&new_pub), "--fingerprint", &old]),
        "UPD-E010",
    );
    // Nothing typed.
    refused(&lab.update(&["key", "add", s(&new_pub)]), "UPD-E010");
    ok(&lab.update(&["key", "add", s(&old_pub), "--fingerprint", &old]));
    refused(&lab.update(&["verify", s(&manifest)]), "REL-E003");

    let approve = |key: &str, next: &str| {
        let out = lab.dir.join(format!("{next}-by-{key}"));
        ok(&lab.run(&[
            "release",
            "key",
            "approve",
            "--key",
            s(&lab.dir.join(format!("{key}.key"))),
            "--next",
            s(&lab.dir.join(format!("{next}.pub"))),
            "--out",
            s(&out),
        ]));
        out
    };
    lab.key("stranger", "publication");
    for wrong in [approve("stranger", "new"), approve("old", "stranger")] {
        refused(
            &lab.update(&["key", "add", s(&new_pub), "--approval", s(&wrong)]),
            "UPD-E010",
        );
    }
    let approval = approve("old", "new");
    ok(&lab.update(&["key", "add", s(&new_pub), "--approval", s(&approval)]));
    ok(&lab.update(&["verify", s(&manifest)]));

    // The former key leaves, never the last one.
    ok(&lab.update(&["key", "remove", &old[..16]]));
    let list = ok(&lab.update(&["key", "list"]));
    assert!(!list.contains(&old[..16]), "{list}");
    refused(
        &lab.update(&["key", "remove", list.split_whitespace().next().unwrap()]),
        "seule clé",
    );
    let former = lab.bundle("1.2.0", 30, "old");
    refused(&lab.update(&["verify", s(&former)]), "REL-E003");

    // A file anybody can change pins nothing.
    let keys = lab.root.join("etc/ostena/release-keys");
    let file = fs::read_dir(&keys).unwrap().next().unwrap().unwrap().path();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
    refused(&lab.update(&["verify", s(&manifest)]), "UPD-E009");
}

/// Another account swaps the archive once it is verified: what tar extracts
/// before its digest is known is out of the reach of every other account,
/// then gone (PT-M4-01). `tar` is a script that swaps, extracts and tells.
#[test]
fn an_archive_swapped_after_its_check_is_never_reachable() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let manifest = lab.bundle("1.1.0", 20, "release");
    let (archive, seen) = (manifest.with_extension("tar"), lab.dir.join("seen"));
    let to = lab.dir.join("bundle");
    let tar = lab.dir.join("bin/tar");
    // The arguments of `open`: the directory is the last one.
    fs::write(
        &tar,
        format!(
            "#!/bin/sh\nfor dir; do :; done\nPATH=/usr/bin:/bin\ntar \"$@\"\ncode=$?\n\
             stat -c %a \"$dir\" > {seen}\nfind \"$dir\" -type f | wc -l >> {seen}\nexit $code\n",
            seen = s(&seen)
        ),
    )
    .unwrap();
    fs::set_permissions(&tar, fs::Permissions::from_mode(0o755)).unwrap();

    ok(&lab.update(&["open", s(&manifest), "--to", s(&to)]));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let during = fs::read_to_string(&seen).unwrap();
    assert_eq!(during, "700\n3\n", "while its digest is not known");
    // Once it is verified, `_apt` reads it.
    assert_eq!(mode(&to), 0o755);
    assert_eq!(mode(&to.join("debs/ostena.deb")), 0o644);
    fs::remove_dir_all(&to).unwrap();

    // Swapped by the first reader after the check: dpkg, that compares the
    // versions, runs between the two.
    lab.installed("1.0.0", 10);
    let other = lab.bundle("9.9.9", 99, "release").with_extension("tar");
    let dpkg = lab.dir.join("bin/dpkg");
    fs::write(
        &dpkg,
        format!(
            "#!/bin/sh\ncp {} {}\nPATH=/usr/bin:/bin\nexec dpkg \"$@\"\n",
            s(&other),
            s(&archive)
        ),
    )
    .unwrap();
    fs::set_permissions(&dpkg, fs::Permissions::from_mode(0o755)).unwrap();
    refused(
        &lab.update(&["open", s(&manifest), "--to", s(&to)]),
        "UPD-E006",
    );
    assert_eq!(fs::read_to_string(&seen).unwrap(), "700\n3\n");
    assert!(!to.exists() && !lab.dir.join("bundle.partiel").exists());
}

/// A bundle verified in a directory whose parent another account can write:
/// it could be replaced as a whole before apt reads it (PT-M4-02).
#[test]
fn a_bundle_that_a_parent_directory_can_swap_never_reaches_apt() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let manifest = lab.bundle("1.1.0", 20, "release");
    let parent = lab.dir.join("shared");
    let to = parent.join("below/bundle");
    fs::create_dir_all(parent.join("below")).unwrap();
    ok(&lab.update(&["open", s(&manifest), "--to", s(&to)]));
    let set = |mode| fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
    let again = parent.join("below/again");
    for mode in [0o777, 0o775, 0o757] {
        set(mode);
        refused(
            &lab.update(&["open", s(&manifest), "--to", s(&again)]),
            "UPD-E009",
        );
        refused(&lab.update(&["apt", s(&to), "--", "upgrade"]), "UPD-E009");
    }
    assert!(!lab.dir.join("apt.log").exists(), "apt-get was run");
    // As /tmp: nobody renames there what is not theirs.
    for mode in [0o1777, 0o755] {
        set(mode);
        ok(&lab.update(&["apt", s(&to), "--", "upgrade"]));
    }
}

/// Files of two authentic versions, mixed (test grid of M4, D8.2).
#[test]
fn two_authentic_versions_do_not_mix() {
    let lab = Lab::new();
    lab.pin("release", "publication");
    let to = lab.dir.join("bundle");
    for extension in ["tar", "update"] {
        let one = lab.bundle("1.1.0", 20, "release");
        let two = lab.bundle("1.2.0", 30, "release");
        fs::copy(one.with_extension(extension), two.with_extension(extension)).unwrap();
        refused(&lab.update(&["open", s(&two), "--to", s(&to)]), "UPD-E006");
        assert!(!to.exists());
        fs::remove_dir_all(two.parent().unwrap()).unwrap();
        fs::remove_dir_all(one.parent().unwrap()).unwrap();
    }
    // Unpacked, a file of the other.
    let (one, two) = (
        lab.bundle("1.1.0", 20, "release"),
        lab.bundle("1.2.0", 30, "release"),
    );
    let other = lab.dir.join("other");
    ok(&lab.update(&["open", s(&one), "--to", s(&other)]));
    for file in ["debs/ostena.deb", "SHA256SUMS", "ostena-release.update"] {
        let _ = fs::remove_dir_all(&to);
        ok(&lab.update(&["open", s(&two), "--to", s(&to)]));
        fs::copy(other.join(file), to.join(file)).unwrap();
        refused(&lab.update(&["apt", s(&to), "--", "upgrade"]), "UPD-E006");
    }
    assert!(!lab.dir.join("apt.log").exists(), "apt-get was run");
}
