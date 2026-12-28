//! The installer on Debian: `dpkg` alone, without any source of packages.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use super::engine::{Host, tail};
use super::run::Health;
use super::{Build, Code, Failure, create_dir, io_error, write_new};

/// The two packages of the agent, in the order they are installed.
const PACKAGES: [&str; 2] = ["ostena", "ostena-agent"];
/// What shares the package `ostena`: the machine is then updated by the
/// bundle (ADR-0017).
const OTHERS: [&str; 3] = ["ostena-core", "ostena-vault", "ostena-witness"];
const INFO: &str = "/var/lib/dpkg/info";
/// How long another package manager is waited for.
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// Whether the agent is alone on this machine and comes from its packages.
/// Read by the agent itself: no command, only files that everyone reads.
pub(super) fn packaged() -> Result<(), String> {
    let list = |name: &str| Path::new(INFO).join(format!("{name}.list")).exists();
    if let Some(other) = OTHERS.iter().find(|p| list(p)) {
        return Err(format!(
            "cette machine porte aussi {other} : elle se met à jour par le bundle (`ostena update`)"
        ));
    }
    if !PACKAGES.iter().all(|p| list(p)) {
        return Err("cet agent n'a pas été installé par les paquets Debian".into());
    }
    Ok(())
}

pub(super) struct Debian {
    pub health: Health,
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    // Messages in English, and nothing asked.
    command
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(std::process::Stdio::null());
    command
}

fn output(command: &mut Command) -> Result<Output, String> {
    command
        .output()
        .map_err(|e| format!("{} : {e}", command.get_program().display()))
}

/// `dpkg -i`, once no other package manager is at work.
fn dpkg_install(packages: &[PathBuf]) -> Result<(), String> {
    let end = Instant::now() + LOCK_WAIT;
    loop {
        let out = output(command("dpkg").arg("-i").arg("--").args(packages))?;
        if out.status.success() {
            return Ok(());
        }
        let said = tail(&[out.stdout, out.stderr].concat());
        if said.contains("lock") && said.contains("another process") && Instant::now() < end {
            std::thread::sleep(Duration::from_secs(3));
            continue;
        }
        return Err(format!("dpkg : {said}"));
    }
}

/// The control file of an installed package, from its entry in the status
/// file: without the fields that only `dpkg` adds.
fn control_of(status: &str) -> String {
    let mut out = String::new();
    let mut kept = true;
    for line in status.lines().filter(|l| !l.is_empty()) {
        // A line that starts with a space goes on with the field above.
        if !line.starts_with(' ') {
            kept = !["Status:", "Conffiles:", "Config-Version:"]
                .iter()
                .any(|field| line.starts_with(field));
        }
        if kept {
            let _ = writeln!(out, "{line}");
        }
    }
    out
}

/// Makes the package `name` again from what is installed, as `dpkg-repack`
/// does: Debian keeps no copy of an installed package.
fn repack(name: &str, dir: &Path) -> Result<PathBuf, Failure> {
    let failed = |e: String| Failure::new(Code::Io, format!("copie du paquet {name} : {e}"));
    let info = |what: &str| Path::new(INFO).join(format!("{name}.{what}"));
    let root = dir.join(name);
    let control = root.join("DEBIAN");
    create_dir(&control)?;
    let status = output(command("dpkg-query").args(["-s", "--", name])).map_err(failed)?;
    if !status.status.success() {
        return Err(failed(tail(&status.stderr)));
    }
    write_new(
        &control.join("control"),
        control_of(&String::from_utf8_lossy(&status.stdout)).as_bytes(),
    )?;
    let copy = |from: &Path, to: &Path| fs::copy(from, to).map(drop).map_err(io_error(from));
    for script in ["preinst", "postinst", "prerm", "postrm", "md5sums"] {
        if info(script).exists() {
            copy(&info(script), &control.join(script))?;
        }
    }
    let list = info("list");
    let listed = fs::read_to_string(&list).map_err(io_error(&list))?;
    for path in listed.lines().map(Path::new) {
        let Ok(relative) = path.strip_prefix("/") else {
            continue;
        };
        let to = root.join(relative);
        let meta = fs::symlink_metadata(path).map_err(io_error(path))?;
        if meta.is_dir() {
            create_dir(&to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(meta.permissions().mode()))
                .map_err(io_error(&to))?;
        } else if meta.is_file() {
            copy(path, &to)?;
        } else {
            return Err(failed(format!("{} n'est pas un fichier", path.display())));
        }
    }
    let deb = dir.join(format!("{name}.deb"));
    let built = output(
        command("dpkg-deb")
            .args(["--root-owner-group", "-Zgzip", "-z1", "--build"])
            .arg(&root)
            .arg(&deb),
    )
    .map_err(failed)?;
    let _ = fs::remove_dir_all(&root);
    if built.status.success() {
        Ok(deb)
    } else {
        Err(failed(tail(&built.stderr)))
    }
}

impl Host for Debian {
    fn installed(&self) -> Result<Build, Failure> {
        let path = Path::new("/usr/share/ostena/release");
        Build::read(path)?
            .ok_or_else(|| Failure::new(Code::Unsupported, format!("{} absent", path.display())))
    }

    fn save(&self, dir: &Path) -> Result<Vec<PathBuf>, Failure> {
        PACKAGES.iter().map(|name| repack(name, dir)).collect()
    }

    fn install(&self, packages: &[PathBuf]) -> Result<(), String> {
        dpkg_install(packages)
    }

    fn restore(&self, saved: &[PathBuf]) -> Result<(), String> {
        dpkg_install(saved)
    }

    fn healthy(&self) -> Result<(), String> {
        self.health.wait()
    }

    fn say(&self, text: &str) {
        super::run::log(None, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_control_file_is_the_one_of_the_package() {
        let status = "Package: ostena\nStatus: install ok installed\nPriority: optional\n\
                      Version: 1.0\nConffiles:\n /etc/a 0123\n /etc/b 4567\n\
                      Description: short\n long\n .\n more\n";
        assert_eq!(
            control_of(status),
            "Package: ostena\nPriority: optional\nVersion: 1.0\n\
             Description: short\n long\n .\n more\n"
        );
    }
}
