//! `[pair]`: the relay between two core nodes (`ostena pair run`,
//! ADR-0041). In the configuration of the core, on each of the two nodes; a
//! single node has no such section and pays nothing. Rules: `CFG-V029`
//! (consistency) and `CFG-P039` (private key in a file).
//!
//! The witness (a third machine) and the copy of the recordings are added
//! with the functions that read them: until then their fields are unknown,
//! refused.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::core::{CoreConfig, KeySource};
use super::validation::{Code, Violation, parse_host_port};

/// PostgreSQL role of the replication, its only privilege; reserved by
/// `pg_hba.conf` to the account of the relay.
pub const REPLICATION_ROLE: &str = "ostena_repl";
/// Physical replication slot of the other node.
pub const REPLICATION_SLOT: &str = "ostena_pair";
/// System account of the relay, distinct from the one of the core.
pub const PAIR_ACCOUNT: &str = "ostena_pair";

/// Longest path of a Unix socket on Linux, without its final zero.
const MAX_SOCKET_PATH: usize = 107;

/// The relay section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairConfig {
    /// Name of this node: the one of its pair certificate, and the
    /// `application_name` of its replication.
    pub node: String,
    /// Name of the other node.
    pub peer_node: String,
    /// Address of the relay on this node (TCP), usually port 8447.
    pub listen: SocketAddr,
    /// The relay of the other node, `host:port`.
    pub peer_address: String,
    /// Certificate of this relay, signed by `core.tls_root_ca`.
    pub certificate: PathBuf,
    /// Its private key.
    pub private_key: KeySource,
    /// SHA-256 of the certificates accepted from the other node, 64
    /// hexadecimal digits: one, or two during a renewal.
    pub peer_fingerprints: Vec<String>,
    /// Directory of the local sockets of the relay. The local PostgreSQL
    /// reaches the one of the other node through it.
    #[serde(default = "default_socket_dir")]
    pub socket_dir: PathBuf,
    /// Directory where the relay keeps what the other node told it: that
    /// it goes on alone, so that this one must not be promoted.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// System account of PostgreSQL: the only one that may use the
    /// replication socket, and the only server the relay talks to.
    #[serde(default = "default_postgresql_account")]
    pub postgresql_account: String,
    /// Connections relayed at once in each direction, 2 to 16.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Timeout of a connection to the other node, 1 to 30 s.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

fn default_socket_dir() -> PathBuf {
    PathBuf::from("/run/ostena-pair")
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/ostena-pair")
}

fn default_postgresql_account() -> String {
    "postgres".into()
}

fn default_max_connections() -> u32 {
    8
}

fn default_connect_timeout_secs() -> u64 {
    5
}

/// Reads a SHA-256 written as 64 hexadecimal digits.
pub fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let [high, low] = pair.map(|d| char::from(d).to_digit(16));
        *byte = u8::try_from(high? * 16 + low?).ok()?;
    }
    Some(out)
}

/// The keys of `core` that both nodes hold (ADR-0041, section 6), under a
/// name that does not depend on their order: every private key and secret
/// but those of the machine itself, its TLS server key and the client keys
/// of its syslog outputs.
pub fn shared_keys(core: &CoreConfig) -> Vec<(String, &KeySource)> {
    let mut previous = 0usize;
    let mut keys: Vec<(String, &KeySource)> = core
        .keys()
        .into_iter()
        .filter(|(field, _)| *field != "core.tls_private_key")
        .map(|(field, source)| {
            if field == "core.ssh.recording_previous_keys" {
                previous += 1;
                (format!("{field}[{}]", previous - 1), source)
            } else {
                (field.to_owned(), source)
            }
        })
        .collect();
    if let Some(identity) = &core.identity {
        keys.extend(identity.ldap.iter().map(|s| {
            (
                format!("core.identity.ldap[{}].bind_password", s.name),
                &s.bind_password,
            )
        }));
        keys.extend(identity.oidc.iter().map(|s| {
            (
                format!("core.identity.oidc[{}].client_secret", s.name),
                &s.client_secret,
            )
        }));
        keys.extend(identity.kerberos.iter().map(|r| {
            (
                format!("core.identity.kerberos[{}].keytab", r.realm),
                &r.keytab,
            )
        }));
        keys.extend(identity.radius.iter().map(|s| {
            (
                format!("core.identity.radius[{}].private_key", s.name),
                &s.private_key,
            )
        }));
    }
    keys
}

/// One DNS label in lower case, 1 to 40 characters: as
/// `ostena_crypto::pki::is_pair_node`, which this crate cannot call.
fn is_node(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Consistency rules of `[pair]`, beside `core`.
pub(crate) fn consistency(pair: &PairConfig, core: Option<&CoreConfig>, out: &mut Vec<Violation>) {
    let mut refuse = |text: String| out.push(Violation::new(Code::Pair, text));
    for (field, name) in [
        ("pair.node", &pair.node),
        ("pair.peer_node", &pair.peer_node),
    ] {
        if !is_node(name) {
            refuse(format!(
                "{field} = « {} » : 1 à 40 minuscules, chiffres et tirets, sans tiret au bord.",
                name.escape_debug()
            ));
        }
    }
    if pair.node == pair.peer_node {
        refuse("pair.node et pair.peer_node sont identiques : chaque nœud a son nom.".into());
    }
    if pair.listen.port() == 0 {
        refuse("pair.listen : port nul.".into());
    }
    if parse_host_port(&pair.peer_address).is_none() {
        refuse(format!(
            "pair.peer_address = « {} » : hôte:port attendu.",
            pair.peer_address.escape_debug()
        ));
    }
    let pins: Vec<_> = pair
        .peer_fingerprints
        .iter()
        .map(|text| parse_fingerprint(text))
        .collect();
    if !(1..=2).contains(&pins.len()) || pins.contains(&None) {
        refuse(
            "pair.peer_fingerprints : une empreinte SHA-256 de 64 chiffres hexadécimaux, ou deux \
             pendant un renouvellement."
                .into(),
        );
    } else if pins.len() == 2 && pins[0] == pins[1] {
        refuse("pair.peer_fingerprints : deux fois la même empreinte.".into());
    }
    for (field, value, min, max) in [
        ("max_connections", u64::from(pair.max_connections), 2, 16),
        ("connect_timeout_secs", pair.connect_timeout_secs, 1, 30),
    ] {
        if !(min..=max).contains(&value) {
            refuse(format!(
                "pair.{field} = {value} : attendu de {min} à {max}."
            ));
        }
    }
    let account = &pair.postgresql_account;
    if account.is_empty() || account.contains(|c: char| c == ':' || c.is_control()) {
        refuse("pair.postgresql_account : nom de compte système attendu.".into());
    }
    if pair.socket_dir == Path::new("/") {
        refuse("pair.socket_dir : un dossier réservé au relais est attendu.".into());
    }
    if let KeySource::Credential(name) = &pair.private_key
        && (name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']))
    {
        refuse(format!(
            "pair.private_key = {{ credential = « {} » }} : nom de credential systemd sans \
             séparateur attendu.",
            name.escape_debug()
        ));
    }
    match core {
        None => refuse(
            "[pair] sans [core] : le relais accompagne un nœud core ; le témoin sur une machine \
             à part n'existe pas encore."
                .into(),
        ),
        Some(core) => beside_core(pair, core, &mut refuse),
    }
    path_rule(out, "pair.certificate", &pair.certificate);
    path_rule(out, "pair.socket_dir", &pair.socket_dir);
    path_rule(out, "pair.state_dir", &pair.state_dir);
    if let KeySource::File(path) = &pair.private_key {
        path_rule(out, "pair.private_key", path);
    }
}

fn beside_core(pair: &PairConfig, core: &CoreConfig, refuse: &mut impl FnMut(String)) {
    let database = &core.database;
    if database.tcp.is_some() {
        refuse(
            "[pair] avec core.database.tcp : le relais ne joint PostgreSQL que par son socket \
             Unix local."
                .into(),
        );
    }
    if pair.socket_dir == database.socket_dir {
        refuse(
            "pair.socket_dir est le dossier du socket de PostgreSQL (core.database.socket_dir) : \
             les deux sockets porteraient le même nom."
                .into(),
        );
    }
    let socket = pair
        .socket_dir
        .join(format!(".s.PGSQL.{}", database.port))
        .as_os_str()
        .len();
    if socket > MAX_SOCKET_PATH {
        refuse(format!(
            "pair.socket_dir : chemin de socket trop long ({socket} octets, {MAX_SOCKET_PATH} au \
             plus)."
        ));
    }
    if core.keys().iter().any(|(_, key)| **key == pair.private_key) {
        refuse(
            "pair.private_key désigne une clé du core : la clé de paire a son propre usage.".into(),
        );
    }
    let taken = [
        Some(core.tunnel_listen),
        Some(core.enrollment_listen()),
        core.login.as_ref().map(|l| l.listen),
        core.web.as_ref().map(|w| w.listen),
        core.scim.as_ref().map(|s| s.listen),
    ];
    if taken
        .into_iter()
        .flatten()
        .any(|a| a.port() == pair.listen.port())
    {
        refuse(format!(
            "pair.listen : le port {} est déjà celui d'un écouteur du core.",
            pair.listen.port()
        ));
    }
}

/// Production refusals of `[pair]`.
pub(crate) fn weakenings(pair: &PairConfig, out: &mut Vec<Violation>) {
    if let KeySource::File(path) = &pair.private_key {
        out.push(Violation::new(
            Code::PairKeyInFile,
            format!(
                "pair.private_key {} : clé lue en clair dans un fichier ; un credential systemd \
                 chiffré (LoadCredentialEncrypted=) est exigé en production.",
                path.display()
            ),
        ));
    }
}
