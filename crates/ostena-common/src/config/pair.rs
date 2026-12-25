//! `[pair]`: the relay between two core nodes (`ostena pair run`,
//! ADR-0041). In the configuration of the core, on each of the two nodes; a
//! single node has no such section and pays nothing. Rules: `CFG-V029`
//! (consistency) and `CFG-P039` (private key in a file).
//!
//! `[pair.witness]`, on the two nodes, names a third machine that decides
//! the failover; `[witness]`, alone in its configuration, is that machine.
//! No failover tool is named here: `ostena witness` knows it.
//!
//! `pair.core_account` is the account of the core, whose recordings the
//! relay carries.

use std::net::{Ipv4Addr, SocketAddr};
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
    /// System account of the core: the only one that may use the socket of
    /// the recordings.
    #[serde(default = "default_core_account")]
    pub core_account: String,
    /// Connections relayed at once in each direction, 2 to 16.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Timeout of a connection to the other node, 1 to 30 s.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// The machine that decides the failover, if there is one. Without it,
    /// a command does.
    pub witness: Option<PairWitness>,
}

/// `[pair.witness]`: the third machine, and the PostgreSQL that it drives.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairWitness {
    /// Name of the witness, in its pair certificate.
    pub node: String,
    /// Its relay, `host:port`.
    pub address: String,
    /// SHA-256 of its certificates, as `pair.peer_fingerprints`.
    pub fingerprints: Vec<String>,
    /// Data directory of the local PostgreSQL.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Directory of the programs of PostgreSQL.
    #[serde(default = "default_programs")]
    pub programs: PathBuf,
}

/// `[witness]`: the third machine of a pair. No core there, nothing of the
/// bastion: its own small PostgreSQL and a relay.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfig {
    /// Name of this machine, in its pair certificate.
    pub node: String,
    /// Address of its relay (TCP), usually port 8447.
    pub listen: SocketAddr,
    /// The root pinned by the nodes too.
    pub tls_root_ca: PathBuf,
    /// Certificate of its relay, signed by that root.
    pub certificate: PathBuf,
    /// Its private key.
    pub private_key: KeySource,
    /// The two core nodes.
    pub nodes: Vec<WitnessedNode>,
    /// Directory of the Unix socket of its PostgreSQL.
    #[serde(default = "default_postgresql_socket_dir")]
    pub postgresql_socket_dir: PathBuf,
    /// Port of its PostgreSQL: the one of the two nodes.
    #[serde(default = "default_postgresql_port")]
    pub port: u16,
    /// System account of its PostgreSQL.
    #[serde(default = "default_postgresql_account")]
    pub postgresql_account: String,
    /// Data directory of its PostgreSQL, created by `ostena witness init`.
    #[serde(default = "default_witness_data_dir")]
    pub data_dir: PathBuf,
    /// Directory of the programs of PostgreSQL.
    #[serde(default = "default_programs")]
    pub programs: PathBuf,
    /// As `pair.max_connections`, for each node.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// As `pair.connect_timeout_secs`.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

/// One node, as the witness knows it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessedNode {
    /// Its name (`pair.node`).
    pub node: String,
    /// Its relay, `host:port`.
    pub address: String,
    /// SHA-256 of its certificates, as `pair.peer_fingerprints`.
    pub fingerprints: Vec<String>,
}

/// A machine, as its PostgreSQL is named to the two others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine<'a> {
    /// A core node, by its name.
    Node(&'a str),
    /// The witness.
    Witness,
}

/// The loopback address that stands for a machine, the same on the three:
/// there, its PostgreSQL itself; elsewhere, the relay that leads to it. The
/// nodes are numbered in the order of their names. Not 127.0.1.1, which
/// Debian gives to the name of the machine.
pub fn loopback(nodes: [&str; 2], machine: Machine<'_>) -> Ipv4Addr {
    let last = match machine {
        Machine::Node(name) => 1 + u8::from(nodes.into_iter().any(|other| other < name)),
        Machine::Witness => 3,
    };
    Ipv4Addr::new(127, 0, 84, last)
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/postgresql/16/main")
}

fn default_witness_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/postgresql/16/witness")
}

fn default_programs() -> PathBuf {
    PathBuf::from("/usr/lib/postgresql/16/bin")
}

fn default_postgresql_socket_dir() -> PathBuf {
    PathBuf::from("/var/run/postgresql")
}

fn default_postgresql_port() -> u16 {
    5432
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

fn default_core_account() -> String {
    "ostena_core".into()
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

fn node_rule(field: &str, name: &str, refuse: &mut impl FnMut(String)) {
    if !is_node(name) {
        refuse(format!(
            "{field} = « {} » : 1 à 40 minuscules, chiffres et tirets, sans tiret au bord.",
            name.escape_debug()
        ));
    }
}

fn address_rule(field: &str, address: &str, refuse: &mut impl FnMut(String)) {
    if parse_host_port(address).is_none() {
        refuse(format!(
            "{field} = « {} » : hôte:port attendu.",
            address.escape_debug()
        ));
    }
}

fn pins_rule(field: &str, texts: &[String], refuse: &mut impl FnMut(String)) {
    let pins: Vec<_> = texts.iter().map(|text| parse_fingerprint(text)).collect();
    if !(1..=2).contains(&pins.len()) || pins.contains(&None) {
        refuse(format!(
            "{field} : une empreinte SHA-256 de 64 chiffres hexadécimaux, ou deux pendant un \
             renouvellement."
        ));
    } else if pins.len() == 2 && pins[0] == pins[1] {
        refuse(format!("{field} : deux fois la même empreinte."));
    }
}

/// Whether two machines have a certificate in common, however it is written.
fn share_a_pin(a: &[String], b: &[String]) -> bool {
    let of = |texts: &[String]| -> Vec<_> {
        texts.iter().filter_map(|t| parse_fingerprint(t)).collect()
    };
    let b = of(b);
    of(a).iter().any(|pin| b.contains(pin))
}

/// Bounds, account and key, common to the relay of a node and to the one of
/// the witness.
fn relay_rules(
    section: &str,
    (max_connections, connect_timeout_secs): (u32, u64),
    account: &str,
    key: &KeySource,
    refuse: &mut impl FnMut(String),
) {
    for (field, value, min, max) in [
        ("max_connections", u64::from(max_connections), 2, 16),
        ("connect_timeout_secs", connect_timeout_secs, 1, 30),
    ] {
        if !(min..=max).contains(&value) {
            refuse(format!(
                "{section}.{field} = {value} : attendu de {min} à {max}."
            ));
        }
    }
    if account.is_empty() || account.contains(|c: char| c == ':' || c.is_control()) {
        refuse(format!(
            "{section}.postgresql_account : nom de compte système attendu."
        ));
    }
    if let KeySource::Credential(name) = key
        && (name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']))
    {
        refuse(format!(
            "{section}.private_key = {{ credential = « {} » }} : nom de credential systemd sans \
             séparateur attendu.",
            name.escape_debug()
        ));
    }
}

/// Consistency rules of `[pair]`, beside `core`.
pub(crate) fn consistency(pair: &PairConfig, core: Option<&CoreConfig>, out: &mut Vec<Violation>) {
    let mut refuse = |text: String| out.push(Violation::new(Code::Pair, text));
    node_rule("pair.node", &pair.node, &mut refuse);
    node_rule("pair.peer_node", &pair.peer_node, &mut refuse);
    if pair.node == pair.peer_node {
        refuse("pair.node et pair.peer_node sont identiques : chaque nœud a son nom.".into());
    }
    if pair.listen.port() == 0 {
        refuse("pair.listen : port nul.".into());
    }
    address_rule("pair.peer_address", &pair.peer_address, &mut refuse);
    pins_rule(
        "pair.peer_fingerprints",
        &pair.peer_fingerprints,
        &mut refuse,
    );
    relay_rules(
        "pair",
        (pair.max_connections, pair.connect_timeout_secs),
        &pair.postgresql_account,
        &pair.private_key,
        &mut refuse,
    );
    if pair.core_account.is_empty()
        || pair
            .core_account
            .contains(|c: char| c == ':' || c.is_control())
    {
        refuse("pair.core_account : nom de compte système attendu.".into());
    }
    if pair.socket_dir == Path::new("/") {
        refuse("pair.socket_dir : un dossier réservé au relais est attendu.".into());
    }
    if let Some(witness) = &pair.witness {
        node_rule("pair.witness.node", &witness.node, &mut refuse);
        address_rule("pair.witness.address", &witness.address, &mut refuse);
        pins_rule(
            "pair.witness.fingerprints",
            &witness.fingerprints,
            &mut refuse,
        );
        if [&pair.node, &pair.peer_node].contains(&&witness.node)
            || witness.address == pair.peer_address
            || share_a_pin(&witness.fingerprints, &pair.peer_fingerprints)
        {
            refuse(
                "pair.witness : le témoin est une troisième machine, avec son nom, son adresse et \
                 son certificat."
                    .into(),
            );
        }
    }
    match core {
        None => refuse(
            "[pair] sans [core] : le relais accompagne un nœud core ; la machine témoin a sa \
             propre section, [witness]."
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
    if let Some(witness) = &pair.witness {
        path_rule(out, "pair.witness.data_dir", &witness.data_dir);
        path_rule(out, "pair.witness.programs", &witness.programs);
    }
}

/// Consistency rules of `[witness]`; `other` names a section of another
/// role in the same configuration, if any.
pub(crate) fn witness_consistency(
    witness: &WitnessConfig,
    other: Option<&str>,
    out: &mut Vec<Violation>,
) {
    let mut refuse = |text: String| out.push(Violation::new(Code::Pair, text));
    if let Some(other) = other {
        refuse(format!(
            "[witness] avec [{other}] : le témoin est une machine à part, dans un troisième \
             domaine de panne."
        ));
    }
    node_rule("witness.node", &witness.node, &mut refuse);
    if witness.listen.port() == 0 || witness.port == 0 {
        refuse("witness.listen, witness.port : port nul.".into());
    }
    relay_rules(
        "witness",
        (witness.max_connections, witness.connect_timeout_secs),
        &witness.postgresql_account,
        &witness.private_key,
        &mut refuse,
    );
    for node in &witness.nodes {
        node_rule("witness.nodes.node", &node.node, &mut refuse);
        address_rule("witness.nodes.address", &node.address, &mut refuse);
        pins_rule(
            "witness.nodes.fingerprints",
            &node.fingerprints,
            &mut refuse,
        );
    }
    let distinct = match witness.nodes.as_slice() {
        [a, b] => {
            a.node != b.node
                && a.address != b.address
                && !share_a_pin(&a.fingerprints, &b.fingerprints)
                && ![&a.node, &b.node].contains(&&witness.node)
        }
        _ => false,
    };
    if !distinct {
        refuse(
            "witness.nodes : les deux nœuds core, chacun avec son nom, son adresse et son \
             certificat, autres que ceux du témoin."
                .into(),
        );
    }
    for (field, path) in [
        ("witness.tls_root_ca", &witness.tls_root_ca),
        ("witness.certificate", &witness.certificate),
        (
            "witness.postgresql_socket_dir",
            &witness.postgresql_socket_dir,
        ),
        ("witness.data_dir", &witness.data_dir),
        ("witness.programs", &witness.programs),
    ] {
        path_rule(out, field, path);
    }
    if let KeySource::File(path) = &witness.private_key {
        path_rule(out, "witness.private_key", path);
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
        core.federation.as_ref().and_then(|f| f.listen),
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

/// Production refusals of `[pair]` and `[witness]`: `field` is the one of
/// the private key.
pub(crate) fn weakenings(field: &str, key: &KeySource, out: &mut Vec<Violation>) {
    if let KeySource::File(path) = key {
        out.push(Violation::new(
            Code::PairKeyInFile,
            format!(
                "{field} {} : clé lue en clair dans un fichier ; un credential systemd chiffré \
                 (LoadCredentialEncrypted=) est exigé en production.",
                path.display()
            ),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_has_the_same_address_on_the_three() {
        for nodes in [["a", "b"], ["b", "a"]] {
            let of = |machine| loopback(nodes, machine).octets()[3];
            assert_eq!(of(Machine::Node("a")), 1);
            assert_eq!(of(Machine::Node("b")), 2);
            assert_eq!(of(Machine::Witness), 3);
        }
    }
}
