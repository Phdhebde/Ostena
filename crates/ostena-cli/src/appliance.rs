//! `ostena appliance`: the console of the appliance (ADR-0050,
//! docs/exploitation/appliance.md).
//!
//! `console` is the login shell of the account `admin`: a menu, without
//! privilege, whose entries run the other commands through sudo. sudo asks
//! for the password again for whatever changes the machine; the sudoers file
//! of the package lists exactly these commands, without argument.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the console talks to the person in front of it"
)]

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, BufRead as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, ExitCode};

use clap::Subcommand;

const NETWORK: &str = "/etc/systemd/network/10-ostena.network";
const RESOLV: &str = "/etc/resolv.conf";
const TIME: &str = "/etc/systemd/timesyncd.conf.d/ostena.conf";
const DISK: &str = "/dev/disk/by-partlabel/ostena-crypt";
/// Read, then removed, by the initrd (packaging/appliance/dracut).
const ENROLL: &str = "/etc/ostena/appliance/enroll.key";
/// Left by the initrd once the TPM holds a key of the disk.
const ENROLLED: &str = "/etc/ostena/appliance/enrolled";
const SECURE_BOOT: &str =
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SERVICES: [&str; 6] = [
    "ostena-core",
    "ostena-agent",
    "postgresql@16-main",
    "apparmor",
    "auditd",
    "nftables",
];
/// Lines of the journal that the menu shows.
const JOURNAL_LINES: &str = "40";

/// `ostena appliance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub(crate) enum ApplianceCommand {
    /// The menu: login shell of the account admin.
    Console,
    /// State of the machine and of the services (root).
    Status,
    /// Last warnings and errors of the journal (root).
    Journal,
    /// Address, gateway and name servers of the machine (root).
    Network,
    /// Time servers (root).
    Time,
    /// Bind the disk to the TPM again at the next start, after a change of
    /// the firmware (root).
    Rebind,
    /// A root shell, whose commands auditd records (root).
    Intervention,
    /// Restart (root).
    Reboot,
    /// Stop (root).
    Poweroff,
}

const MENU: [(&str, &str, Entry); 10] = [
    ("1", "État", Entry::Root("status")),
    ("2", "Journal", Entry::Root("journal")),
    ("3", "Réseau", Entry::Root("network")),
    ("4", "Heure", Entry::Root("time")),
    ("5", "Changer le mot de passe", Entry::Password),
    ("6", "Réassocier le disque au TPM", Entry::Root("rebind")),
    (
        "7",
        "Intervention (shell root, enregistré)",
        Entry::Root("intervention"),
    ),
    ("8", "Redémarrer", Entry::Root("reboot")),
    ("9", "Arrêter", Entry::Root("poweroff")),
    ("0", "Quitter", Entry::Quit),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Root(&'static str),
    Password,
    Quit,
}

fn entry(typed: &str) -> Option<Entry> {
    let typed = typed.trim();
    MENU.iter()
        .find(|(key, ..)| *key == typed)
        .map(|(.., entry)| *entry)
}

/// Entry point of `ostena appliance`.
pub(crate) fn main(command: ApplianceCommand) -> ExitCode {
    let done = match command {
        ApplianceCommand::Console => console(),
        ApplianceCommand::Status => status(),
        ApplianceCommand::Journal => run(
            "journalctl",
            &["--no-pager", "-p", "warning", "-n", JOURNAL_LINES],
        ),
        ApplianceCommand::Network => network(),
        ApplianceCommand::Time => time(),
        ApplianceCommand::Rebind => rebind(),
        ApplianceCommand::Intervention => intervention(),
        ApplianceCommand::Reboot => run("systemctl", &["reboot"]),
        ApplianceCommand::Poweroff => run("systemctl", &["poweroff"]),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERREUR : {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} : {status}")))
    }
}

/// What `program` prints, trimmed; empty when it says nothing or fails.
fn output(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// A line of the terminal; `None` at its end.
fn ask(question: &str) -> io::Result<Option<String>> {
    print!("{question} : ");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_owned()))
}

/// Asks until `check` accepts; the end of the terminal gives up.
fn ask_valid<T>(question: &str, check: impl Fn(&str) -> Option<T>) -> io::Result<T> {
    loop {
        let typed = ask(question)?
            .ok_or_else(|| io::Error::other("saisie interrompue, rien n'a changé"))?;
        match check(&typed) {
            Some(value) => return Ok(value),
            None => println!("Valeur refusée."),
        }
    }
}

fn console() -> io::Result<()> {
    loop {
        println!("\nAppliance Ostena, {}\n", output("hostname", &[]));
        for (key, label, _) in MENU {
            println!("  {key}. {label}");
        }
        let Some(typed) = ask("\nChoix")? else {
            return Ok(());
        };
        println!();
        let done = match entry(&typed) {
            Some(Entry::Quit) => return Ok(()),
            Some(Entry::Password) => run("passwd", &[]),
            Some(Entry::Root(command)) => run("sudo", &["/usr/bin/ostena", "appliance", command]),
            None => continue,
        };
        // Said by the command itself.
        drop(done);
    }
}

/// The last byte of the variable of the firmware, after four of attributes.
fn enabled(variable: &[u8]) -> bool {
    variable.len() == 5 && variable.last() == Some(&1)
}

fn status() -> io::Result<()> {
    let secure = fs::read(SECURE_BOOT).is_ok_and(|v| enabled(&v));
    let tpm = if Path::new(ENROLL).exists() {
        "association au prochain démarrage"
    } else if Path::new(ENROLLED).exists() {
        "associé au disque"
    } else {
        "NON associé au disque"
    };
    println!("Version             {}", env!("CARGO_PKG_VERSION"));
    println!(
        "Démarrage sécurisé  {}",
        if secure { "actif" } else { "INACTIF" }
    );
    println!("TPM                 {tpm}");
    println!("En marche depuis    {}", output("uptime", &["-s"]));
    let synced = output(
        "timedatectl",
        &["show", "--property=NTPSynchronized", "--value"],
    );
    println!(
        "Heure               {}, synchronisée : {}",
        output("date", &["+%F %T %Z"]),
        if synced == "yes" { "oui" } else { "non" }
    );
    for service in SERVICES {
        println!(
            "{service:<20}{}",
            output("systemctl", &["is-active", service])
        );
    }
    println!();
    run("ip", &["-brief", "address"])?;
    println!();
    run(
        "df",
        &[
            "-h",
            "--output=target,size,avail,pcent",
            "/",
            "/var",
            "/var/log",
            "/var/log/audit",
        ],
    )
}

/// `10.0.0.5/24`: an address that a host may have.
fn address(typed: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = typed.split_once('/')?;
    let address: Ipv4Addr = address.parse().ok()?;
    let prefix: u8 = prefix.parse().ok().filter(|p| (1..=32).contains(p))?;
    let host = !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !address.is_broadcast();
    host.then_some((address, prefix))
}

/// Between one and three addresses, separated by spaces.
fn servers(typed: &str) -> Option<Vec<IpAddr>> {
    let found: Vec<IpAddr> = typed
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (1..=3).contains(&found.len()).then_some(found)
}

/// Names or addresses, for a file of systemd: nothing that could end a line.
fn hosts(typed: &str) -> Option<Vec<String>> {
    let found: Vec<String> = typed.split_whitespace().map(str::to_owned).collect();
    let valid = found.iter().all(|host| {
        host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
    });
    ((1..=4).contains(&found.len()) && valid).then_some(found)
}

/// An interface as the kernel names it.
fn interface(typed: &str) -> Option<String> {
    let valid = (1..=15).contains(&typed.len())
        && typed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    (valid && typed != "lo").then(|| typed.to_owned())
}

fn network_file(interface: &str, fixed: Option<((Ipv4Addr, u8), Ipv4Addr)>) -> String {
    let head = format!(
        "# Written by the menu « Réseau » of the console.\n[Match]\nName={interface}\n\n[Network]\n"
    );
    match fixed {
        None => format!("{head}DHCP=ipv4\n"),
        Some(((address, prefix), gateway)) => {
            format!("{head}Address={address}/{prefix}\nGateway={gateway}\n")
        }
    }
}

fn place(path: &str, content: &str) -> io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    let next = format!("{path}.new");
    fs::write(&next, content)?;
    fs::set_permissions(&next, Permissions::from_mode(0o644))?;
    fs::rename(next, path)
}

fn network() -> io::Result<()> {
    run("ip", &["-brief", "address"])?;
    println!();
    let name = ask_valid("Interface", |t| {
        interface(t).filter(|n| Path::new("/sys/class/net").join(n).exists())
    })?;
    let fixed = ask_valid(
        "Adresse fixe, par exemple 10.20.0.10/24 (ou « dhcp »)",
        |t| {
            if t == "dhcp" {
                Some(None)
            } else {
                address(t).map(Some)
            }
        },
    )?;
    let fixed = match fixed {
        None => None,
        Some(address) => {
            let gateway = ask_valid("Passerelle", |t| t.parse::<Ipv4Addr>().ok())?;
            Some((address, gateway))
        }
    };
    let dns = ask_valid("Serveurs DNS, séparés par des espaces", servers)?;
    let resolv = dns.iter().fold(String::new(), |text, server| {
        format!("{text}nameserver {server}\n")
    });
    place(NETWORK, &network_file(&name, fixed))?;
    place(RESOLV, &resolv)?;
    log("appliance.network_changed");
    run("networkctl", &["reload"])?;
    println!("Réseau modifié.");
    Ok(())
}

fn time() -> io::Result<()> {
    let servers = ask_valid("Serveurs de temps (NTP), séparés par des espaces", hosts)?;
    place(
        TIME,
        &format!("[Time]\nNTP={}\nFallbackNTP=\n", servers.join(" ")),
    )?;
    log("appliance.time_changed");
    run("systemctl", &["restart", "systemd-timesyncd"])?;
    println!("Heure demandée à {}.", servers.join(", "));
    Ok(())
}

fn rebind() -> io::Result<()> {
    if !fs::read(SECURE_BOOT).is_ok_and(|v| enabled(&v)) {
        return Err(io::Error::other(
            "démarrage sécurisé inactif : réactivez-le dans le micrologiciel d'abord",
        ));
    }
    println!("La clé de secours du disque est demandée maintenant, puis au prochain démarrage.");
    let mut key = [0_u8; 64];
    ostena_crypto::rand::fill(&mut key).map_err(io::Error::other)?;
    // Removed by the initrd, once the TPM has a key of its own.
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(ENROLL)
        .and_then(|mut file| file.write_all(&key));
    zeroize::Zeroize::zeroize(&mut key);
    let added = written.and_then(|()| run("cryptsetup", &["luksAddKey", DISK, ENROLL]));
    if let Err(e) = added {
        fs::remove_file(ENROLL)?;
        return Err(e);
    }
    log("appliance.tpm_rebind_requested");
    println!("Redémarrez pour terminer.");
    Ok(())
}

fn intervention() -> io::Result<()> {
    log("appliance.intervention_opened");
    println!("Shell root. Chaque commande est enregistrée. « exit » revient au menu.\n");
    let status = Command::new("/bin/bash")
        .arg("--login")
        .env("HOME", "/root")
        .current_dir("/root")
        .status();
    log("appliance.intervention_closed");
    // The status of a shell is that of its last command: not a failure.
    status.map(drop)
}

/// In the journal, with the name of who asked; a journal that is down stops
/// nothing, and auditd has the command anyway.
fn log(event: &str) {
    let who = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".to_owned());
    let _ = Command::new("logger")
        .args(["-p", "auth.notice", "-t", "ostena-appliance", "--"])
        .arg(format!("{event} user={who}"))
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_runs_only_what_sudo_allows_without_argument() {
        let sudoers =
            include_str!("../../../packaging/appliance/files/etc/sudoers.d/ostena-appliance");
        let mut allowed: Vec<&str> = sudoers
            .split("/usr/bin/ostena appliance ")
            .skip(1)
            .filter_map(|rest| rest.split([',', '\n', ' ']).next())
            .collect();
        let mut asked: Vec<&str> = MENU
            .iter()
            .filter_map(|(.., entry)| match entry {
                Entry::Root(command) => Some(*command),
                _ => None,
            })
            .collect();
        allowed.sort_unstable();
        asked.sort_unstable();
        assert_eq!(allowed, asked);
    }

    #[test]
    fn a_choice_is_exactly_a_key_of_the_menu() {
        assert_eq!(entry(" 7 "), Some(Entry::Root("intervention")));
        assert_eq!(entry("0"), Some(Entry::Quit));
        for typed in ["", "10", "sh", "7;sh", "-1"] {
            assert_eq!(entry(typed), None, "{typed}");
        }
    }

    #[test]
    fn secure_boot_is_read_strictly() {
        assert!(enabled(&[6, 0, 0, 0, 1]));
        assert!(!enabled(&[6, 0, 0, 0, 0]));
        assert!(!enabled(&[1]));
        assert!(!enabled(&[]));
    }

    #[test]
    fn what_enters_a_file_of_the_system_is_checked() {
        assert!(address("10.20.0.10/24").is_some());
        for bad in [
            "10.20.0.10",
            "10.20.0.10/33",
            "10.0.0.1/0",
            "127.0.0.1/8",
            "0.0.0.0/24",
            "224.0.0.1/24",
            "::1/64",
        ] {
            assert!(address(bad).is_none(), "{bad}");
        }
        assert_eq!(servers("10.0.0.1 fd00::1").map(|s| s.len()), Some(2));
        for bad in ["", "dns.lan", "1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4"] {
            assert!(servers(bad).is_none(), "{bad}");
        }
        assert!(hosts("ntp.exemple.lan 10.0.0.1").is_some());
        for bad in ["", "a=b", "ntp\u{7}", "a b c d e"] {
            assert!(hosts(bad).is_none(), "{bad}");
        }
        assert_eq!(interface("enp1s0").as_deref(), Some("enp1s0"));
        for bad in [
            "",
            "lo",
            "en p",
            "[Match]",
            "../../etc",
            "interface-too-long",
        ] {
            assert!(interface(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_network_is_fixed_or_asked_for() {
        let fixed = network_file(
            "ens3",
            Some(((Ipv4Addr::new(10, 0, 0, 5), 24), Ipv4Addr::new(10, 0, 0, 1))),
        );
        assert!(fixed.contains("Name=ens3\n"));
        assert!(fixed.ends_with("[Network]\nAddress=10.0.0.5/24\nGateway=10.0.0.1\n"));
        assert!(network_file("ens3", None).ends_with("[Network]\nDHCP=ipv4\n"));
    }
}
