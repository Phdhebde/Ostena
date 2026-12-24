//! `ostena audit reconcile`: the journals of the core and of the vault,
//! compared offline (ADR-0038, section 9). Each side keeps its own chain,
//! with its own key: what one hides, the other tells.
//!
//! Every release of the vault must be the one of a session of the core:
//! same grant, agent, login session, resource and account, towards a
//! destination of the secret, once. A session whose secret is at the vault
//! must have its release.
//!
//! Each side draws its own references to the accounts (ADR-0036): they are
//! compared when the directory of names of both exports is given, and
//! counted as not compared otherwise.
//!
//! For SSH, a release is a certificate. The JSON output lists them as the
//! targets write them down (`sshd`: `ID <grant> (serial <n>)`), so that
//! their logs can be compared in turn: a connection by a certificate that is
//! not in this list was not opened by the bastion.
//!
//! Exit codes: 0 they agree, 1 at least one discrepancy or a chain that is
//! not intact, 2 only what may have an innocent cause, 3 usage or
//! input/output error.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_audit::export::{ExportReader, Frame};
use ostena_audit::names::resolved;
use ostena_audit::record::Value;
use ostena_audit::{Digest, EventKind, Options, Record, field, verify_export};

use crate::audit::{USAGE_ERROR, read_keys, summary, utc};
use crate::audit_read::names_of;

/// Clocks of the two machines, and the time from a session to its release.
const MARGIN_MS: u64 = 120_000;

/// What `ostena audit reconcile` was given.
pub(crate) struct Args<'a> {
    pub(crate) core: &'a Path,
    pub(crate) vault: &'a Path,
    pub(crate) core_keys: &'a [PathBuf],
    pub(crate) vault_keys: &'a [PathBuf],
    pub(crate) core_names: Option<&'a Path>,
    pub(crate) vault_names: Option<&'a Path>,
    pub(crate) json: bool,
}

/// `ostena audit reconcile`.
pub(crate) fn run(args: &Args<'_>) -> ExitCode {
    let (text, code) = match compared(args) {
        Ok(result) => result,
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena audit : {e}");
            return ExitCode::from(USAGE_ERROR);
        }
    };
    let _ = io::stdout().write_all(text.as_bytes());
    ExitCode::from(code)
}

fn compared(args: &Args<'_>) -> Result<(String, u8), String> {
    for (export, keys) in [(args.core, args.core_keys), (args.vault, args.vault_keys)] {
        let report = verify_export(open(export)?, read_keys(keys)?, Options::default())
            .map_err(|e| format!("{} : {e}", export.display()))?;
        // The rest would compare what anyone may have written.
        if report.errors > 0 {
            return Ok((summary(export, &report), 1));
        }
    }
    let core = Journal::read(args.core, args.core_names)?;
    let vault = Journal::read(args.vault, args.vault_names)?;
    let result = reconcile(&core, &vault);
    let text = if args.json {
        result.json()
    } else {
        result.text()
    };
    Ok((text, result.exit_code()))
}

fn open(path: &Path) -> Result<BufReader<File>, String> {
    File::open(path)
        .map(BufReader::new)
        .map_err(|e| format!("{} : {e}", path.display()))
}

/// A grant, as one of the journals tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    seq: u64,
    time_ms: u64,
    jti: String,
    agent: String,
    login: String,
    resource: String,
    /// Not known when the record holds a reference that no directory opens
    /// (ADR-0036).
    account: Option<String>,
    /// `host:port` of the session, or the destinations of the secret.
    places: Vec<String>,
    /// The destinations were too many for the record.
    more: bool,
    /// The secret of the session is at the vault.
    at_vault: bool,
    /// `ssh`, `rdp`, `vnc`…
    protocol: String,
    /// The certificate released, for SSH.
    certificate: Option<Certificate>,
}

/// What the log of `sshd` says of a certificate, besides its account.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Certificate {
    /// Its key identifier: the grant, as a UUID.
    id: String,
    serial: u64,
    valid_until: u64,
}

#[derive(Debug, Default)]
struct Journal {
    lines: Vec<Line>,
    /// Releases refused: the grant, and why.
    refused: HashMap<String, String>,
    from_ms: u64,
    to_ms: u64,
}

fn text(record: &Record, name: &str) -> String {
    match record.field(name) {
        Some(Value::Text(text)) => text.clone(),
        Some(Value::U64(n)) => n.to_string(),
        Some(Value::Bytes(b)) => text_of(b),
        // As the bytes: the identifier of a grant is a UUID on one side only.
        Some(Value::Uuid(id)) => text_of(id),
        _ => String::new(),
    }
}

/// The account of `record`, unless it is a reference.
fn account(record: &Record) -> Option<String> {
    match record.field(field::ACCOUNT) {
        Some(Value::Bytes(_)) => None,
        _ => Some(text(record, field::ACCOUNT)),
    }
}

fn text_of(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

fn certificate(record: &Record) -> Option<Certificate> {
    let number = |name| match record.field(name) {
        Some(Value::U64(n)) => Some(*n),
        _ => None,
    };
    let Some(Value::Uuid(jti)) = record.field(field::JTI) else {
        return None;
    };
    Some(Certificate {
        id: ostena_ssh::cert::format_uuid(jti),
        serial: number(field::SERIAL)?,
        valid_until: number(field::VALID_UNTIL)?,
    })
}

impl Journal {
    fn read(path: &Path, names: Option<&Path>) -> Result<Self, String> {
        let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
        let reader = ExportReader::new(open(path)?).map_err(|e| failed(&e))?;
        let names = names.map(|names| names_of(names, &reader)).transpose()?;
        let opened = |reference: &Digest| names.as_ref().and_then(|n| n.text(reference));
        let mut journal = Self {
            to_ms: reader.export_time_ms(),
            from_ms: u64::MAX,
            ..Self::default()
        };
        for frame in reader {
            if let Frame::Record(body) = frame.map_err(|e| failed(&e))? {
                let record = Record::decode(&body).map_err(|e| failed(&e))?;
                journal.add(&resolved(&record, &opened));
            }
        }
        Ok(journal)
    }

    fn add(&mut self, record: &Record) {
        self.from_ms = self.from_ms.min(record.time_ms);
        let released = record.event == EventKind::SecretReleased.name();
        if record.event == EventKind::SecretReleaseRefused.name() {
            let code = text(record, field::CODE);
            self.refused.insert(text(record, field::JTI), code);
        }
        if !released && record.event != EventKind::AccessSessionOpened.name() {
            return;
        }
        let list = text(record, field::DESTINATIONS);
        let mut places: Vec<String> = list.split(',').map(|p| p.trim().to_owned()).collect();
        let more = places.last().is_some_and(|last| last.ends_with('…'));
        if more {
            places.pop();
        }
        if !released {
            let (host, port) = (text(record, field::HOST), text(record, field::PORT));
            places = vec![format!("{host}:{port}")];
        }
        self.lines.push(Line {
            seq: record.seq,
            time_ms: record.time_ms,
            jti: text(record, field::JTI),
            agent: text(record, field::AGENT_ID),
            login: text(record, field::LOGIN_SESSION),
            resource: text(record, field::RESOURCE_ID),
            account: account(record),
            places,
            more,
            at_vault: text(record, field::CUSTODY) == "vault",
            protocol: text(record, field::PROTOCOL),
            certificate: certificate(record).filter(|_| released),
        });
    }

    /// Whether this journal must know of what the other wrote at `ms`.
    fn covers(&self, ms: u64) -> bool {
        ms >= self.from_ms.saturating_add(MARGIN_MS) && ms.saturating_add(MARGIN_MS) <= self.to_ms
    }
}

/// `host:port`, an IPv6 address in brackets or not.
fn split(place: &str) -> (String, &str) {
    let (host, port) = place.rsplit_once(':').unwrap_or((place, ""));
    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
    (host.to_ascii_lowercase(), port)
}

/// Whether the target of a session is one of the destinations: `None` when
/// the records do not tell (an address on one side, a name on the other).
fn within(target: &str, destinations: &[String], more: bool) -> Option<bool> {
    let (host, port) = split(target);
    let address = |host: &str| host.parse::<IpAddr>().ok();
    let mut told = !more;
    for destination in destinations {
        let (declared, declared_port) = split(destination);
        if declared_port != port {
            continue;
        }
        match (address(&host), address(&declared)) {
            (Some(a), Some(b)) if a.to_canonical() == b.to_canonical() => return Some(true),
            (None, None) if host == declared => return Some(true),
            (Some(_), Some(_)) | (None, None) => {}
            _ => told = false,
        }
    }
    told.then_some(false)
}

/// One discrepancy: a stable name, and what it is.
#[derive(Debug, PartialEq, Eq)]
struct Finding {
    kind: &'static str,
    jti: String,
    what: String,
}

#[derive(Debug, Default)]
struct Reconciled {
    releases: usize,
    sessions: usize,
    /// Releases and sessions that match.
    matched: usize,
    /// Targets that the records do not allow to compare.
    undecided: usize,
    /// Accounts that a side only has by reference.
    accounts_undecided: usize,
    /// The certificates released, and their account.
    certificates: Vec<(Certificate, Option<String>)>,
    errors: Vec<Finding>,
    warnings: Vec<Finding>,
}

/// The sessions of the core whose secret the vault never released.
fn unreleased(core: &Journal, vault: &Journal, released: &HashMap<&str, &Line>) -> Vec<Finding> {
    let mut found = Vec::new();
    for session in core.lines.iter().filter(|l| l.at_vault) {
        if released.contains_key(session.jti.as_str()) {
            continue;
        }
        let why = match vault.refused.get(&session.jti) {
            Some(refusal) => format!("refusée par le coffre ({refusal})"),
            None if vault.covers(session.time_ms) => {
                "inconnue du coffre : injoignable, scellé, session abandonnée, ou libération \
                 effacée de son journal"
                    .into()
            }
            None => "l'export du coffre ne couvre pas cette date".into(),
        };
        found.push(Finding {
            kind: "session_without_release",
            jti: session.jti.clone(),
            what: format!(
                "session n° {} du core, le {} : sans libération, {why}",
                session.seq,
                utc(session.time_ms)
            ),
        });
    }
    found
}

fn reconcile(core: &Journal, vault: &Journal) -> Reconciled {
    let mut sessions: HashMap<&str, &Line> = HashMap::new();
    for line in &core.lines {
        sessions.insert(&line.jti, line);
    }
    let mut result = Reconciled {
        releases: vault.lines.len(),
        sessions: core.lines.iter().filter(|l| l.at_vault).count(),
        ..Reconciled::default()
    };
    let mut released: HashMap<&str, &Line> = HashMap::new();
    for release in &vault.lines {
        if let Some(certificate) = &release.certificate {
            let account = release.account.clone();
            result.certificates.push((certificate.clone(), account));
        }
        let at = format!(
            "libération n° {} du coffre, le {}",
            release.seq,
            utc(release.time_ms)
        );
        let finding = |kind, what: String| Finding {
            kind,
            jti: release.jti.clone(),
            what: format!("{at} : {what}"),
        };
        if let Some(first) = released.insert(&release.jti, release) {
            let what = format!("le grant avait déjà servi à la libération n° {}", first.seq);
            result.errors.push(finding("released_twice", what));
            continue;
        }
        let Some(session) = sessions.get(release.jti.as_str()) else {
            let what = "aucune session du core pour ce grant".to_owned();
            if core.covers(release.time_ms) {
                result.errors.push(finding("release_without_session", what));
            } else {
                let what = format!("{what}, mais l'export du core ne couvre pas cette date");
                result.warnings.push(finding("release_out_of_range", what));
            }
            continue;
        };
        let before = result.errors.len();
        let mut differ = |kind, name: &str, ours: &str, theirs: &str| {
            let what = format!(
                "{name} « {theirs} » au coffre, « {ours} » à la session n° {} du core",
                session.seq
            );
            result.errors.push(finding(kind, what));
        };
        for (name, ours, theirs) in [
            ("agent", &session.agent, &release.agent),
            ("session de connexion", &session.login, &release.login),
            ("ressource", &session.resource, &release.resource),
            ("protocole", &session.protocol, &release.protocol),
        ] {
            if ours != theirs {
                differ("other_binding", name, ours, theirs);
            }
        }
        match (&session.account, &release.account) {
            (Some(ours), Some(theirs)) if ours == theirs => {}
            (Some(ours), Some(theirs)) => differ("other_binding", "compte", ours, theirs),
            _ => result.accounts_undecided += 1,
        }
        let target = session.places.first().map_or("", String::as_str);
        match within(target, &release.places, release.more) {
            Some(true) => {}
            Some(false) => {
                let theirs = release.places.join(", ");
                differ("other_destination", "destination", target, &theirs);
            }
            None => result.undecided += 1,
        }
        if !session.at_vault {
            differ("undeclared", "secret", "local", "vault");
        }
        if result.errors.len() == before {
            result.matched += 1;
        }
    }
    result.warnings.extend(unreleased(core, vault, &released));
    result
}

impl Reconciled {
    fn exit_code(&self) -> u8 {
        match (self.errors.is_empty(), self.warnings.is_empty()) {
            (false, _) => 1,
            (true, false) => 2,
            (true, true) => 0,
        }
    }

    fn text(&self) -> String {
        let mut out = format!(
            "Libérations du coffre : {}, dont {} certificat(s) SSH ; sessions du core dont le \
             secret est au coffre : {}\n\
             Concordantes : {}\n\
             Cibles non comparables (adresse d'un côté, nom de l'autre) : {}\n\
             Comptes non comparés (--core-names et --vault-names) : {}\n\
             Écarts : {} ; à examiner : {}\n",
            self.releases,
            self.certificates.len(),
            self.sessions,
            self.matched,
            self.undecided,
            self.accounts_undecided,
            self.errors.len(),
            self.warnings.len(),
        );
        for (label, list) in [("ÉCART", &self.errors), ("à examiner", &self.warnings)] {
            for f in list {
                let _ = writeln!(out, "  {label} [{}] grant {} : {}", f.kind, f.jti, f.what);
            }
        }
        let verdict = match self.exit_code() {
            0 => "les deux journaux concordent",
            2 => "aucun écart, des sessions ou des libérations à examiner",
            _ => "LES DEUX JOURNAUX SE CONTREDISENT",
        };
        let _ = writeln!(out, "Résultat : {verdict} (code {})", self.exit_code());
        out
    }

    fn json(&self) -> String {
        let list = |findings: &[Finding]| -> Vec<serde_json::Value> {
            findings
                .iter()
                .map(|f| serde_json::json!({ "kind": f.kind, "jti": f.jti, "message": f.what }))
                .collect()
        };
        let certificates: Vec<serde_json::Value> = self
            .certificates
            .iter()
            .map(|(c, account)| {
                serde_json::json!({
                    "id": c.id, "serial": c.serial, "account": account,
                    "valid_until": c.valid_until,
                })
            })
            .collect();
        let value = serde_json::json!({
            "releases": self.releases,
            "certificates": certificates,
            "sessions": self.sessions,
            "matched": self.matched,
            "undecided": self.undecided,
            "accounts_undecided": self.accounts_undecided,
            "errors": list(&self.errors),
            "warnings": list(&self.warnings),
            "exit_code": self.exit_code(),
        });
        format!("{value}\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600_000;

    fn line(jti: &str, places: &[&str]) -> Line {
        Line {
            seq: 7,
            time_ms: 5 * HOUR,
            jti: jti.into(),
            agent: "agent".into(),
            login: "login".into(),
            resource: "resource".into(),
            account: Some("svc".into()),
            places: places.iter().map(|p| (*p).to_owned()).collect(),
            more: false,
            at_vault: true,
            protocol: "rdp".into(),
            certificate: None,
        }
    }

    fn journal(lines: Vec<Line>) -> Journal {
        Journal {
            lines,
            from_ms: 0,
            to_ms: 10 * HOUR,
            ..Journal::default()
        }
    }

    fn kinds(core: Vec<Line>, vault: Vec<Line>) -> (Vec<&'static str>, u8) {
        let result = reconcile(&journal(core), &journal(vault));
        let all = result.errors.iter().chain(&result.warnings);
        (all.map(|f| f.kind).collect(), result.exit_code())
    }

    #[test]
    fn each_side_tells_what_the_other_hides() {
        let session = || line("a", &["srv1.corp:3389"]);
        let release = || line("a", &["srv1.corp:3389", "srv2.corp:3389"]);
        assert_eq!(kinds(vec![session()], vec![release()]), (vec![], 0));
        assert_eq!(
            kinds(vec![], vec![release()]),
            (vec!["release_without_session"], 1)
        );
        assert_eq!(
            kinds(vec![session()], vec![]),
            (vec!["session_without_release"], 2)
        );
        assert_eq!(
            kinds(vec![session()], vec![release(), release()]),
            (vec!["released_twice"], 1)
        );
        let mut local = session();
        local.at_vault = false;
        assert_eq!(kinds(vec![local.clone()], vec![]), (vec![], 0));
        assert_eq!(kinds(vec![local], vec![release()]), (vec!["undeclared"], 1));
        assert_eq!(
            kinds(vec![line("a", &["evil.example:3389"])], vec![release()]),
            (vec!["other_destination"], 1)
        );
        for change in [
            |l: &mut Line| l.agent = "other".into(),
            |l: &mut Line| l.login = "other".into(),
            |l: &mut Line| l.resource = "other".into(),
            |l: &mut Line| l.account = Some("other".into()),
            |l: &mut Line| l.protocol = "ssh".into(),
        ] {
            let mut other = release();
            change(&mut other);
            assert_eq!(
                kinds(vec![session()], vec![other]),
                (vec!["other_binding"], 1)
            );
        }
    }

    #[test]
    fn a_certificate_is_listed_as_sshd_writes_it() {
        let mut release = line("a", &["srv1.corp:22"]);
        let certificate = Certificate {
            id: "07070707-0707-0707-0707-070707070707".into(),
            serial: 42,
            valid_until: 1_800_000_300,
        };
        release.certificate = Some(certificate);
        let session = line("a", &["srv1.corp:22"]);
        let result = reconcile(&journal(vec![session]), &journal(vec![release]));
        assert!(result.text().contains("1, dont 1 certificat(s) SSH"));
        let json: serde_json::Value = serde_json::from_str(&result.json()).unwrap();
        assert_eq!(
            json["certificates"],
            serde_json::json!([{
                "id": "07070707-0707-0707-0707-070707070707", "serial": 42,
                "account": "svc", "valid_until": 1_800_000_300,
            }])
        );
        assert_eq!(result.exit_code(), 0);
    }

    #[test]
    fn what_an_export_does_not_cover_is_not_a_lie() {
        let mut late = line("a", &["srv1.corp:3389"]);
        late.time_ms = 10 * HOUR - 1000;
        assert_eq!(
            kinds(vec![], vec![late.clone()]),
            (vec!["release_out_of_range"], 2)
        );
        let result = reconcile(&journal(vec![late]), &journal(vec![]));
        assert!(result.warnings[0].what.contains("ne couvre pas"));
        let mut vault = journal(vec![]);
        vault.refused.insert("a".into(), "VLT-E005".into());
        let result = reconcile(&journal(vec![line("a", &["h:1"])]), &vault);
        assert!(result.warnings[0].what.contains("VLT-E005"));
    }

    #[test]
    fn a_target_is_compared_only_when_the_records_tell() {
        let list = |places: &[&str]| places.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        let one = list(&["10.0.0.7:5900"]);
        assert_eq!(within("10.0.0.7:5900", &one, false), Some(true));
        assert_eq!(within("::ffff:10.0.0.7:5900", &one, false), Some(true));
        assert_eq!(within("10.0.0.8:5900", &one, false), Some(false));
        assert_eq!(within("10.0.0.7:5901", &one, false), Some(false));
        assert_eq!(within("srv.corp:5900", &one, false), None);
        assert_eq!(within("srv.corp:5901", &one, false), Some(false));
        assert_eq!(within("10.0.0.8:5900", &one, true), None, "cut short");
        let v6 = list(&["[2001:db8::1]:5900"]);
        assert_eq!(within("2001:db8::1:5900", &v6, false), Some(true));
        let name = list(&["SRV.corp.:5900"]);
        assert_eq!(within("srv.corp:5900", &name, false), Some(true));
    }
}
