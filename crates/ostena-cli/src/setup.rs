//! `ostena agent setup` (ADR-0024): what an installation package runs, once
//! its files are in place, to make a working agent out of a few parameters.
//!
//! 1. the root certificate given by the deployer is checked against the
//!    fingerprint of the ceremony record, then copied next to the
//!    configuration (never replacing a different root);
//! 2. a minimal production configuration is written if none exists (an
//!    existing one is kept, and must agree with the parameters given);
//! 3. the agent is enrolled if it has no certificate yet and a token file is
//!    given (`ostena agent enroll`);
//! 4. the service is installed and started (`ostena agent install`).
//!
//! An invitation of the portal (`--invitation`, ADR-0061) stands for all the
//! parameters. A first enrolment that fails leaves no configuration nor root
//! behind: the next attempt may come with other addresses.
//!
//! Each step is skipped when already done, so the command can run again (a
//! package repair or upgrade). The MSI and the `.deb` call it rather than
//! repeating any of this logic.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_crypto::tls::{self, TrustAnchor};

use crate::invitation::{Given, Invitation};
use crate::{agent, enroll};

// Parameters of `ostena agent setup` (not a doc comment: clap would show it
// as the help of the command). An empty value counts as absent: the MSI
// passes every property, set or not.
#[derive(Debug, Clone, Default, clap::Args)]
pub(crate) struct SetupArgs {
    /// Configuration file (kept if it exists).
    #[arg(long, default_value_os_t = agent::default_config())]
    pub config: PathBuf,
    /// Executable to register (default: this one).
    #[arg(long, value_parser = crate::path_or_empty())]
    pub executable: Option<PathBuf>,
    /// Core address, `host:port` (new configuration); several,
    /// separated by commas, for a pair of core nodes.
    #[arg(long)]
    pub core_address: Option<String>,
    /// Gateway group, a UUID (new configuration).
    #[arg(long)]
    pub gateway_group: Option<String>,
    /// Enrolment address, `host:port`, if not port 8444 of the core host
    /// (new configuration); as many as core addresses.
    #[arg(long)]
    pub enrollment_address: Option<String>,
    /// What the agent serves, separated by commas: `ssh` (native
    /// access on port 2222 and terminal of the portal), `rdp` (Windows
    /// only), `vnc`, `web` (new configuration). Default: nothing.
    #[arg(long)]
    pub serve: Option<String>,
    /// Networks the agent may reach at most, whatever the core allows,
    /// separated by commas (new configuration). Default: none.
    #[arg(long)]
    pub reach: Option<String>,
    /// Accept that Ostena opens sessions on this very machine, when the
    /// core allows it too: `yes` or `no` (new configuration, ADR-0062).
    /// Default: no.
    #[arg(long, num_args = 0..=1, default_missing_value = "yes")]
    pub own_host: Option<String>,
    /// Root certificate (PEM) to install next to the configuration.
    #[arg(long, value_parser = crate::path_or_empty())]
    pub root_ca: Option<PathBuf>,
    /// SHA-256 fingerprint of the root certificate, from the ceremony
    /// record (required with --root-ca).
    #[arg(long)]
    pub root_fingerprint: Option<String>,
    /// Enrolment token file (never the token itself), used if the agent
    /// has no certificate yet.
    #[arg(long, value_parser = crate::path_or_empty())]
    pub token_file: Option<PathBuf>,
    /// Invitation file saved from the portal: it stands for every parameter
    /// above, except --root-fingerprint, which then checks its root.
    #[arg(long, value_parser = crate::path_or_empty())]
    pub invitation: Option<PathBuf>,
    /// Set by the package when someone opened it by hand: without any
    /// parameter nor configuration, it only lays its files down, and the
    /// window of the agent does the rest.
    #[arg(long, hide = true)]
    pub assistant: Option<String>,
    /// Deadline for the exchange with the core, in seconds.
    #[arg(long, default_value_t = 15)]
    pub timeout: u64,
    /// Do not start the service.
    #[arg(long)]
    pub no_start: bool,
    /// No output on success.
    #[arg(long)]
    pub quiet: bool,
    /// Also append the messages to this file.
    #[arg(long, value_parser = crate::path_or_empty())]
    pub log: Option<PathBuf>,
}

impl SetupArgs {
    /// Empty strings and paths become `None`.
    pub(crate) fn normalized(mut self) -> Self {
        fn text(v: Option<String>) -> Option<String> {
            v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
        }
        fn path(v: Option<PathBuf>) -> Option<PathBuf> {
            v.filter(|p| !p.as_os_str().is_empty())
        }
        self.executable = path(self.executable);
        self.core_address = text(self.core_address);
        self.gateway_group = text(self.gateway_group);
        self.enrollment_address = text(self.enrollment_address);
        self.serve = text(self.serve);
        self.reach = text(self.reach);
        self.own_host = text(self.own_host);
        self.root_ca = path(self.root_ca);
        self.root_fingerprint = text(self.root_fingerprint);
        self.token_file = path(self.token_file);
        self.invitation = path(self.invitation);
        self.assistant = text(self.assistant);
        self.log = path(self.log);
        self
    }

    /// Whether the package was opened by hand on a machine that knows
    /// nothing of Ostena yet: there is nothing to set up.
    fn left_to_the_assistant(&self) -> bool {
        self.assistant.is_some()
            && self.core_address.is_none()
            && self.gateway_group.is_none()
            && self.invitation.is_none()
            && !self.config.exists()
    }
}

/// What an agent opens sessions with: a section of its configuration each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Served {
    /// `[agent.ssh]`: the native access, and the terminal of the portal.
    Ssh,
    /// `[agent.rdp]`: the Windows agent only.
    Rdp,
    /// `[agent.vnc]`.
    Vnc,
    /// `[agent.web]`.
    Web,
}

/// Where the SSH server of a new configuration listens.
const SSH_LISTEN: &str = "0.0.0.0:2222";

/// The answer of `--own-host`.
fn parse_own_host(answer: Option<&str>) -> Result<bool, String> {
    match answer {
        None | Some("no" | "0") => Ok(false),
        Some("yes" | "1") => Ok(true),
        Some(other) => Err(format!(
            "[AGT-E012] --own-host : « {other} » : attendu yes ou no"
        )),
    }
}

impl Served {
    const ALL: [Self; 4] = [Self::Ssh, Self::Rdp, Self::Vnc, Self::Web];

    fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Web => "web",
        }
    }

    /// The list of `--serve`, each once.
    fn parse(list: &str, windows: bool) -> Result<Vec<Self>, String> {
        let mut served = Vec::new();
        for name in list.split(',').map(str::trim) {
            let one = Self::ALL
                .into_iter()
                .find(|s| s.name() == name)
                .ok_or_else(|| {
                    format!("[AGT-E012] --serve : « {name} » inconnu (ssh, rdp, vnc ou web)")
                })?;
            if one == Self::Rdp && !windows {
                return Err(
                    "[AGT-E012] --serve rdp : seul l'agent Windows ouvre des sessions RDP".into(),
                );
            }
            if !served.contains(&one) {
                served.push(one);
            }
        }
        Ok(served)
    }

    fn is_in(self, agent: &ostena_common::config::AgentConfig) -> bool {
        match self {
            Self::Ssh => agent.ssh.is_some(),
            Self::Rdp => agent.rdp.is_some(),
            Self::Vnc => agent.vnc.is_some(),
            Self::Web => agent.web.is_some(),
        }
    }
}

/// Where a new configuration puts the agent files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Root certificate, next to the configuration.
    pub root: PathBuf,
    /// State directory: the only one the service may write to.
    pub state: PathBuf,
    /// Log file (Windows: the service has no console); `None`: standard
    /// output, that is journald under systemd.
    pub log_file: Option<PathBuf>,
}

impl Layout {
    /// The secrets of the RDP accounts: in the state directory, which
    /// `install` closes to everyone but the service and the administrators.
    fn rdp_accounts(&self) -> PathBuf {
        self.state.join("rdp-accounts")
    }

    /// The layout of this platform for `config` (ADR-0007): Windows keeps
    /// everything under the configuration directory (`…\Ostena\state`);
    /// Linux uses the systemd `StateDirectory`, `/var/lib/ostena`, the only
    /// writable path under `ProtectSystem=strict`.
    pub(crate) fn for_config(config: &Path) -> Self {
        let dir = config.parent().unwrap_or(Path::new("."));
        if cfg!(windows) {
            let state = dir.join("state");
            Self {
                root: dir.join("root.pem"),
                log_file: Some(state.join("agent.log")),
                state,
            }
        } else {
            Self {
                root: dir.join("root.pem"),
                state: PathBuf::from("/var/lib/ostena"),
                log_file: None,
            }
        }
    }
}

/// Collects the messages, to the console and to the log file if any.
struct Report {
    quiet: bool,
    log: Option<fs::File>,
}

impl Report {
    fn open(quiet: bool, log: Option<&Path>) -> Self {
        let log = log.and_then(|path| {
            if let Some(dir) = path.parent() {
                let _ = fs::create_dir_all(dir);
            }
            OpenOptions::new().create(true).append(true).open(path).ok()
        });
        Self { quiet, log }
    }

    fn line(&mut self, text: &str) {
        if let Some(file) = &mut self.log {
            let _ = writeln!(file, "{text}");
        }
    }

    fn info(&mut self, text: &str) {
        self.line(text);
        if !self.quiet {
            let _ = writeln!(io::stdout(), "{text}");
        }
    }

    fn error(&mut self, text: &str) {
        self.line(&format!("ÉCHEC : {text}"));
        let _ = writeln!(io::stderr(), "{text}");
    }
}

/// `ostena agent setup`.
pub(crate) fn setup(args: SetupArgs) -> ExitCode {
    let args = args.normalized();
    let mut report = Report::open(args.quiet, args.log.as_deref());
    report.line(&format!(
        "ostena {} agent setup, configuration {}",
        env!("CARGO_PKG_VERSION"),
        args.config.display()
    ));
    if args.left_to_the_assistant() {
        report.info("Fichiers installés. La fenêtre « Ostena - Passerelle » relie la machine.");
        return ExitCode::SUCCESS;
    }
    let layout = Layout::for_config(&args.config);
    let mut start = false;
    let result = prepare(&args, &layout, &mut |m| report.info(m)).and_then(|()| {
        start = start_after_setup(args.no_start, &args.config)?;
        agent::install_service(&args.config, args.executable.clone(), start)
    });
    match result {
        Ok(()) => {
            report.info(if start {
                "Agent installé et démarré."
            } else {
                "Agent installé."
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            report.error(&e);
            ExitCode::FAILURE
        }
    }
}

/// Steps 1 to 3: root, configuration, enrolment. Nothing here needs
/// administrator rights by itself; the files are protected by `install`.
pub(crate) fn prepare(
    args: &SetupArgs,
    layout: &Layout,
    say: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let Some(path) = &args.invitation else {
        return prepare_with(args, None, layout, say);
    };
    let mut args = args.clone();
    let given = Invitation::read(path)?.apply(&mut args)?;
    prepare_with(&args, Some(given), layout, say)
}

#[allow(clippy::too_many_lines, reason = "the steps, in order")]
fn prepare_with(
    args: &SetupArgs,
    invited: Option<Given>,
    layout: &Layout,
    say: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let expected = args
        .root_fingerprint
        .as_deref()
        .map(parse_fingerprint)
        .transpose()?;
    let served = args
        .serve
        .as_deref()
        .map(|list| Served::parse(list, cfg!(windows)))
        .transpose()?
        .unwrap_or_default();
    let own_host = parse_own_host(args.own_host.as_deref())?;
    // The root given by the deployer is checked before anything is written.
    let (invited_root, token) = invited.map_or((None, None), |g| (Some(g.root), Some(g.token)));
    let given_root = match (&args.root_ca, invited_root, &args.invitation) {
        (None, Some(pem), Some(path)) => {
            if let Some(expected) = &expected {
                check_root(&pem, expected, path)?;
            }
            Some(pem)
        }
        (Some(path), ..) => {
            let expected = expected.ok_or(
                "[AGT-E011] --root-fingerprint est obligatoire avec --root-ca : comparez l'empreinte du \
                 procès-verbal de la cérémonie",
            )?;
            let pem = fs::read(path).map_err(|e| format!("{} : {e}", path.display()))?;
            check_root(&pem, &expected, path)?;
            Some(pem)
        }
        (None, ..) => None,
    };
    let new = (!args.config.exists(), !layout.root.exists());

    // The configuration: kept if present, written otherwise.
    let root_path = if args.config.exists() {
        let config = agent::read(&args.config)?;
        let existing = config
            .agent
            .ok_or_else(|| format!("{} : section [agent] absente", args.config.display()))?;
        agrees(
            "gateway_group",
            args.gateway_group.as_deref(),
            &existing.gateway_group,
        )?;
        agrees(
            "core_address",
            args.core_address.as_deref().map(join).as_deref(),
            &existing.cores().join(","),
        )?;
        asked_is_there(&existing, &served, own_host)?;
        say(&format!(
            "Configuration existante conservée : {}",
            args.config.display()
        ));
        existing.tls_core_ca.unwrap_or_else(|| layout.root.clone())
    } else {
        let (Some(core), Some(group)) = (&args.core_address, &args.gateway_group) else {
            return Err(format!(
                "[AGT-E012] {} absent : --core-address et --gateway-group sont nécessaires pour l'écrire",
                args.config.display()
            ));
        };
        if given_root.is_none() && !layout.root.exists() {
            return Err(
                "[AGT-E011] certificat de la racine absent : donnez --root-ca et --root-fingerprint".into(),
            );
        }
        let text = render_config(
            core,
            group,
            args.enrollment_address.as_deref(),
            &served,
            args.reach.as_deref(),
            own_host,
            layout,
        )?;
        if served.contains(&Served::Rdp) {
            let dir = layout.rdp_accounts();
            fs::create_dir_all(&dir).map_err(|e| format!("{} : {e}", dir.display()))?;
        }
        write_new(&args.config, text.as_bytes(), 0o640)?;
        say(&format!("Configuration écrite : {}", args.config.display()));
        layout.root.clone()
    };

    place_root(given_root.as_deref(), &root_path, expected.as_ref(), say)?;

    // Enrolment, once.
    let config = agent::read(&args.config)?;
    let agent_config = config
        .agent
        .ok_or_else(|| format!("{} : section [agent] absente", args.config.display()))?;
    if agent_config.tls_certificate.exists() {
        say("Agent déjà enrôlé : certificat présent.");
    } else if token.is_some() || args.token_file.is_some() {
        say("Inscription auprès d'Ostena…");
        let enrolled = token
            .map_or_else(
                || enroll::read_token(args.token_file.as_deref().unwrap_or(Path::new("-"))),
                Ok,
            )
            .and_then(|token| enroll::enroll_with_config(&args.config, &token, args.timeout));
        match enrolled {
            Ok(text) => say(&text),
            Err(e) => {
                // What this attempt wrote, and nothing else: the next one
                // may name another address or another root.
                if new.0 {
                    let _ = fs::remove_file(&args.config);
                    if new.1 {
                        let _ = fs::remove_file(&layout.root);
                    }
                }
                return Err(e);
            }
        }
    } else {
        say(
            "AVERTISSEMENT : agent non enrôlé (aucun jeton donné). Le service est installé sans \
             être démarré : enrôlez l'agent avec `ostena agent enroll`, puis démarrez le service.",
        );
    }
    Ok(())
}

/// Whether the service starts once installed: not when asked, and not
/// before enrolment. Without its certificate and key, the agent refuses its
/// configuration (`CFG-P008`) and the service manager would restart it in a
/// loop.
fn start_after_setup(no_start: bool, config: &Path) -> Result<bool, String> {
    if no_start {
        return Ok(false);
    }
    let agent = agent::read(config)?
        .agent
        .ok_or_else(|| format!("{} : section [agent] absente", config.display()))?;
    Ok(agent.tls_certificate.exists() && agent.tls_private_key.exists())
}

/// The addresses of a parameter, separated by commas.
fn addresses(list: &str) -> Vec<&str> {
    list.split(',').map(str::trim).collect()
}

/// The same list without spaces, to compare it.
fn join(list: &str) -> String {
    addresses(list).join(",")
}

/// `name = "…"` for one address, `plural = ["…", …]` for several.
fn address_line(name: &str, plural: &str, list: &str) -> String {
    match addresses(list).as_slice() {
        [one] => format!("{name} = {}\n", toml_string(one)),
        several => {
            let quoted: Vec<String> = several.iter().map(|a| toml_string(a)).collect();
            format!("{plural} = [{}]\n", quoted.join(", "))
        }
    }
}

/// A parameter given again must agree with the configuration in place.
fn agrees(name: &str, given: Option<&str>, current: &str) -> Result<(), String> {
    match given {
        Some(given) if given != current => Err(format!(
            "[AGT-E012] la configuration en place a agent.{name} = \"{current}\", et non \"{given}\" : rien \
             n'est modifié. Corrigez la configuration à la main ou le paramètre."
        )),
        _ => Ok(()),
    }
}

/// SHA-256 of the first certificate of `pem`.
fn fingerprint_of(pem: &[u8], path: &Path) -> Result<[u8; 32], String> {
    let anchor = TrustAnchor::from_pem(pem).map_err(|e| format!("{} : {e}", path.display()))?;
    Ok(tls::fingerprint(anchor.certificate()))
}

fn check_root(pem: &[u8], expected: &[u8; 32], path: &Path) -> Result<(), String> {
    let actual = fingerprint_of(pem, path)?;
    if &actual == expected {
        Ok(())
    } else {
        Err(format!(
            "[AGT-E011] {} : l'empreinte SHA-256 du certificat de la racine est {}, et non {} (procès-verbal) : \
             rien n'est installé",
            path.display(),
            hex(&actual),
            hex(expected)
        ))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A SHA-256 fingerprint as written in a record: 64 hexadecimal digits, in
/// either case, optionally prefixed by `sha256:` and separated by colons or
/// spaces.
pub(crate) fn parse_fingerprint(text: &str) -> Result<[u8; 32], String> {
    let trimmed = text.trim();
    let body = trimmed
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("sha256:"))
        .map_or(trimmed, |_| &trimmed[7..]);
    let digits: Vec<u8> = body.bytes().filter(|b| !matches!(b, b':' | b' ')).collect();
    let invalid = || {
        format!(
            "[AGT-E011] empreinte SHA-256 invalide : « {text} » (64 chiffres hexadécimaux attendus)"
        )
    };
    if digits.len() != 64 {
        return Err(invalid());
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair.as_slice()).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// A TOML basic string.
fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn path_string(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(toml_string)
        .ok_or_else(|| format!("{} : chemin non UTF-8", path.display()))
}

/// The root next to the configuration: copied once, never replaced by a
/// different one; an existing one is checked when a fingerprint is given.
fn place_root(
    given: Option<&[u8]>,
    root_path: &Path,
    expected: Option<&[u8; 32]>,
    say: &mut dyn FnMut(&str),
) -> Result<(), String> {
    match (given, root_path.exists()) {
        (Some(pem), false) => {
            write_new(root_path, pem, 0o644)?;
            say(&format!(
                "Certificat de la racine installé : {}",
                root_path.display()
            ));
        }
        (Some(pem), true) => {
            let current =
                fs::read(root_path).map_err(|e| format!("{} : {e}", root_path.display()))?;
            if fingerprint_of(&current, root_path)? != fingerprint_of(pem, root_path)? {
                return Err(format!(
                    "[AGT-E011] {} contient une autre racine : rien n'est remplacé. Retirez-la à la main si \
                     le changement de racine est voulu.",
                    root_path.display()
                ));
            }
        }
        (None, true) => {
            if let Some(expected) = expected {
                let current =
                    fs::read(root_path).map_err(|e| format!("{} : {e}", root_path.display()))?;
                check_root(&current, expected, root_path)?;
            }
        }
        (None, false) => {}
    }
    Ok(())
}

/// A configuration in place is never completed: what is asked must be there.
fn asked_is_there(
    existing: &ostena_common::config::AgentConfig,
    served: &[Served],
    own_host: bool,
) -> Result<(), String> {
    if let Some(missing) = served.iter().find(|s| !s.is_in(existing)) {
        return Err(format!(
            "[AGT-E012] la configuration en place n'a pas de section [agent.{}] : rien n'est \
             modifié. Ajoutez-la à la main, puis redémarrez le service.",
            missing.name()
        ));
    }
    if own_host && !existing.scope.own_host {
        return Err(
            "[AGT-E012] la configuration en place ne permet pas d'ouvrir cette machine : rien \
             n'est modifié. Ajoutez `own_host = true` sous [agent.scope], puis redémarrez le \
             service."
                .into(),
        );
    }
    Ok(())
}

/// The minimal production configuration of a new agent: only what `served`
/// asks for (nothing: no listening port, the agent only dials out), only
/// the networks of `reach` (nothing: no destination), this machine itself
/// only with `own_host`, safe defaults for the rest.
/// Checked like `install` checks it before it is written.
pub(crate) fn render_config(
    core_address: &str,
    gateway_group: &str,
    enrollment_address: Option<&str>,
    served: &[Served],
    reach: Option<&str>,
    own_host: bool,
    layout: &Layout,
) -> Result<String, String> {
    let mut text = String::from(
        "# Written by `ostena agent setup` (ADR-0024). Settings: ADR-0003, ADR-0007,\n\
         # docs/exploitation/agent-installation.md.\n\
         mode = \"production\"\n",
    );
    if let Some(log) = &layout.log_file {
        let _ = write!(
            text,
            "\n[[logging.outputs]]\nkind = \"file\"\npath = {}\n",
            path_string(log)?
        );
    }
    let _ = write!(
        text,
        "\n[agent]\ngateway_group = {}\n{}",
        toml_string(gateway_group),
        address_line("core_address", "core_addresses", core_address)
    );
    if let Some(enrollment) = enrollment_address {
        text.push_str(&address_line(
            "enrollment_address",
            "enrollment_addresses",
            enrollment,
        ));
    }
    let _ = write!(
        text,
        "tls_certificate = {}\ntls_private_key = {}\ntls_core_ca = {}\nreplay_journal = {}\n",
        path_string(&layout.state.join("agent.crt"))?,
        path_string(&layout.state.join("agent.key"))?,
        path_string(&layout.root)?,
        path_string(&layout.state.join("replay.journal"))?,
    );
    if own_host {
        text.push_str(
            "\n# This machine itself can be a target, if the core allows it too (ADR-0062).\n\
             [agent.scope]\nown_host = true\n",
        );
    }
    if let Some(reach) = reach {
        let networks = reach
            .split(',')
            .map(|n| match ostena_scope::Network::parse(n.trim()) {
                Ok(_) => Ok(toml_string(n.trim())),
                Err(e) => Err(format!("[AGT-E012] --reach : {n} : {}", e.message())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let _ = write!(
            text,
            "\n# The ceiling of this machine: the core cannot go beyond (ADR-0005).\n\
             [[agent.scope.allow]]\nnetworks = [{}]\nports = [\"1-65535\"]\n",
            networks.join(", ")
        );
    }
    for one in served {
        let _ = write!(text, "\n[agent.{}]\n", one.name());
        match one {
            Served::Ssh => {
                let _ = writeln!(text, "listen = [\"{SSH_LISTEN}\"]");
            }
            Served::Rdp => {
                let dir = path_string(&layout.rdp_accounts())?;
                let _ = writeln!(text, "accounts_dir = {dir}");
            }
            Served::Vnc | Served::Web => {}
        }
    }
    let config = ostena_common::config::Config::from_toml_str(&text).map_err(|e| e.to_string())?;
    config.validate().map_err(|v| v.to_string())?;
    Ok(text)
}

/// Creates a new file (never overwrites), with its parent directory; `mode`
/// on Unix: 0640 for the configuration (`install` gives it to the service
/// group), 0644 for the root certificate, which is public and read by the
/// service.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let failed = |e: io::Error| format!("{} : {e}", path.display());
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(failed)?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    let mut file = options.open(path).map_err(failed)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(failed)
}

#[cfg(test)]
mod tests;
