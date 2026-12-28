//! The installer on Windows: Windows Installer, from a copy of this program
//! so that the package can replace `ostena.exe`.

use std::cell::OnceCell;
use std::fs;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::engine::Host;
use super::run::{Health, RunArgs, log};
use super::{Build, Code, Failure, create_dir, io_error, program_dir, work_dir};

/// The products installed for the whole machine.
const PRODUCTS: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products";
/// The product of packaging/windows/ostena-agent.wxs.
const PRODUCT_NAME: &str = "Ostena gateway agent";
/// The copy of this program that installs.
const COPY: &str = "ostena-update.exe";
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
/// Done, the machine is to be restarted to delete a file in use.
const REBOOT_REQUIRED: i32 = 3010;
/// Windows Installer is already installing something.
const ALREADY_RUNNING: i32 = 1618;
/// Every file is written: Windows Installer would keep one of the same
/// version, then delete it with the previous product.
const ALL_FILES: &str = "REINSTALLMODE=amus";
const BUSY_WAIT: Duration = Duration::from_secs(120);

pub(super) fn log_file(config: &Path) -> PathBuf {
    work_dir(config).join("update.log")
}

/// A program of Windows, by its full path.
fn system(program: &str) -> Command {
    let root = std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), PathBuf::from);
    let mut command = Command::new(root.join("System32").join(program));
    command.stdin(Stdio::null());
    command
}

/// Starts a copy of this program that installs, and does not wait for it.
pub(super) fn detach(config: &Path, file: Option<&Path>) -> Result<(), Failure> {
    let work = work_dir(config);
    create_dir(&work)?;
    let copy = work.join(COPY);
    let own = std::env::current_exe().map_err(|e| Failure::new(Code::Io, e.to_string()))?;
    fs::copy(&own, &copy).map_err(|e| {
        // Its program is in use as long as it runs.
        if e.raw_os_error() == Some(32) {
            Failure::new(Code::Busy, "une autre mise à jour est en cours")
        } else {
            io_error(&copy)(e)
        }
    })?;
    let mut command = Command::new(&copy);
    command
        .args(["agent", "update-run", "--config"])
        .arg(config)
        .arg("--program-dir")
        .arg(program_dir());
    if let Some(file) = file {
        command.arg("--file").arg(file);
    }
    command
        .current_dir(&work)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(io_error(&copy))?;
    Ok(())
}

/// The installed product, as Windows Installer recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Product {
    /// `{…}`.
    code: String,
    /// The copy of its MSI that Windows keeps.
    package: PathBuf,
}

/// The text `name` of the output of `reg query`. Windows Installer writes
/// `UninstallString` as an expandable one.
fn value<'a>(output: &'a str, name: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?.trim_start();
        let text = rest
            .strip_prefix("REG_SZ")
            .or_else(|| rest.strip_prefix("REG_EXPAND_SZ"))?;
        Some(text.trim())
    })
}

/// The key of the product called `name`, in the output of
/// `reg query … /s /v DisplayName`.
fn key_of<'a>(output: &'a str, name: &str) -> Option<&'a str> {
    let mut key = None;
    for line in output.lines().map(str::trim_end) {
        if line.starts_with("HKEY_") {
            key = Some(line);
        } else if value(line, "DisplayName") == Some(name) {
            return key;
        }
    }
    None
}

fn product_from(properties: &str) -> Option<Product> {
    let uninstall = value(properties, "UninstallString")?;
    let start = uninstall.find('{')?;
    let end = uninstall.find('}')?;
    Some(Product {
        code: uninstall.get(start..=end)?.to_owned(),
        package: PathBuf::from(value(properties, "LocalPackage")?),
    })
}

fn reg(args: &[&str]) -> Result<String, Failure> {
    let out = system("reg.exe")
        .arg("query")
        .args(args)
        .output()
        .map_err(|e| Failure::new(Code::Io, format!("reg.exe : {e}")))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn product() -> Result<Option<Product>, Failure> {
    let names = reg(&[PRODUCTS, "/s", "/v", "DisplayName"])?;
    let Some(key) = key_of(&names, PRODUCT_NAME) else {
        return Ok(None);
    };
    let product = product_from(&reg(&[key])?);
    product.map(Some).ok_or_else(|| {
        Failure::new(
            Code::Io,
            format!("produit installé illisible dans le registre : {key}"),
        )
    })
}

pub(super) struct Msi {
    health: Health,
    config: PathBuf,
    /// Holds `ostena.exe` and `release`.
    program: PathBuf,
    log: PathBuf,
    details: PathBuf,
    /// The product that [`Host::save`] kept.
    before: OnceCell<Product>,
}

impl Msi {
    pub(super) fn new(args: &RunArgs, health: Health) -> Result<Self, Failure> {
        let program = args.program_dir.clone().unwrap_or_else(program_dir);
        let work = work_dir(&args.config);
        // One update at a time in these logs.
        let details = work.join("msi.log");
        let _ = fs::remove_file(&details);
        let log = log_file(&args.config);
        let _ = fs::remove_file(&log);
        if product()?.is_none() {
            return Err(Failure::new(
                Code::Unsupported,
                "cet agent n'a pas été installé par le MSI",
            ));
        }
        Ok(Self {
            health,
            config: args.config.clone(),
            program,
            log,
            details,
            before: OnceCell::new(),
        })
    }

    fn msiexec(&self, action: &str, what: &Path, properties: &[&str]) -> Result<(), String> {
        let end = Instant::now() + BUSY_WAIT;
        loop {
            let status = system("msiexec.exe")
                .arg(action)
                .arg(what)
                .args(["/qn", "/norestart", "/l*v+"])
                .arg(&self.details)
                .args(properties)
                .status()
                .map_err(|e| format!("msiexec : {e}"))?;
            match status.code() {
                Some(0) => return Ok(()),
                Some(REBOOT_REQUIRED) => {
                    self.say("un fichier était utilisé : il sera supprimé au prochain redémarrage");
                    return Ok(());
                }
                Some(ALREADY_RUNNING) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_secs(5));
                }
                code => {
                    return Err(format!(
                        "msiexec {action} : code {}, voir {}",
                        code.map_or_else(|| "?".into(), |c| c.to_string()),
                        self.details.display()
                    ));
                }
            }
        }
    }

    /// Registers and starts the services of the installed program, as its
    /// package does. Not a repair by Windows Installer, which may ask for the
    /// file it was installed from, that no longer exists.
    fn register(&self) -> Result<(), String> {
        let program = self.program.join("ostena.exe");
        let status = Command::new(&program)
            .args(["agent", "setup", "--quiet", "--config"])
            .arg(&self.config)
            .arg("--executable")
            .arg(&program)
            .arg("--log")
            .arg(self.config.with_file_name("setup.log"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("{} : {e}", program.display()))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("agent setup : {status}, voir setup.log"))
        }
    }
}

impl Host for Msi {
    fn installed(&self) -> Result<Build, Failure> {
        let path = self.program.join("release");
        Build::read(&path)?
            .ok_or_else(|| Failure::new(Code::Unsupported, format!("{} absent", path.display())))
    }

    fn save(&self, dir: &Path) -> Result<Vec<PathBuf>, Failure> {
        let product = product()?
            .ok_or_else(|| Failure::new(Code::Unsupported, "MSI de l'agent introuvable"))?;
        let to = dir.join("previous.msi");
        fs::copy(&product.package, &to).map_err(io_error(&product.package))?;
        let _ = self.before.set(product);
        Ok(vec![to])
    }

    fn install(&self, packages: &[PathBuf]) -> Result<(), String> {
        packages
            .iter()
            .try_for_each(|package| self.msiexec("/i", package, &[ALL_FILES]))
    }

    fn restore(&self, saved: &[PathBuf]) -> Result<(), String> {
        let previous = saved.first().ok_or("aucun paquet précédent")?;
        match product().map_err(|e| e.to_string())? {
            // Windows Installer took its own changes back: the files of the
            // previous version are there, only its services are not.
            Some(now) if Some(&now.code) == self.before.get().map(|p| &p.code) => {
                match self.register() {
                    Ok(()) => return Ok(()),
                    Err(e) => self.say(&format!("{e} ; réinstallation complète")),
                }
                self.msiexec("/x", Path::new(&now.code), &[])?;
            }
            // The package refuses to replace a more recent one.
            Some(now) => self.msiexec("/x", Path::new(&now.code), &[])?,
            None => {}
        }
        self.msiexec("/i", previous, &[ALL_FILES])
    }

    fn healthy(&self) -> Result<(), String> {
        self.health.wait()
    }

    fn say(&self, text: &str) {
        log(Some(&self.log), text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_product_is_read_from_the_registry() {
        let names = "\r\nHKEY_LOCAL_MACHINE\\A\\InstallProperties\r\n    DisplayName    REG_SZ    \
                     Other\r\n\r\nHKEY_LOCAL_MACHINE\\B\\InstallProperties\r\n    DisplayName    \
                     REG_SZ    Ostena gateway agent\r\n\r\nEnd of search: 2 match(es) found.\r\n";
        assert_eq!(
            key_of(names, PRODUCT_NAME),
            Some("HKEY_LOCAL_MACHINE\\B\\InstallProperties")
        );
        assert_eq!(key_of(names, "Ostena"), None);
        let properties = "HKEY_LOCAL_MACHINE\\B\\InstallProperties\r\n    LocalPackage    REG_SZ    \
                          C:\\Windows\\Installer\\1a2b.msi\r\n    UninstallString    \
                          REG_EXPAND_SZ    MsiExec.exe /X{01234567-89AB-CDEF-0123-456789ABCDEF}\r\n";
        assert_eq!(
            product_from(properties),
            Some(Product {
                code: "{01234567-89AB-CDEF-0123-456789ABCDEF}".into(),
                package: r"C:\Windows\Installer\1a2b.msi".into(),
            })
        );
    }
}
