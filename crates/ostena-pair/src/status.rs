//! The status socket of the relay: whoever connects receives one JSON
//! document, then the end. It takes no request.
//!
//! It exists because the key of the relay is readable by the relay alone:
//! `ostena core pair status`, run by the administrator of PostgreSQL,
//! cannot ask the other node itself.

use std::io::Read as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::PairError;
pub use crate::link::LinkState;

/// Name of the socket, in `pair.socket_dir`.
pub const SOCKET: &str = "status.sock";

/// Longest wait of the caller: a connection to the other node (30 s at
/// most), its handshake, and those of the callers before this one.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(60);
const MAX_LEN: u64 = 16 * 1024;

/// What the local relay knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatus {
    /// Name of this node.
    pub node: String,
    /// Name of the other node.
    pub peer_node: String,
    /// What the other node answers now.
    pub link: LinkState,
    /// Why, unless it is ready.
    pub detail: Option<String>,
    /// End of validity of the certificate of this relay, Unix seconds.
    pub certificate_not_after: u64,
    /// Connections relayed from the other node.
    pub connections_in: usize,
    /// Connections relayed to the other node.
    pub connections_out: usize,
    /// The other node said that it goes on alone, without this one: the
    /// number of that passage ([`crate::mark`]).
    #[serde(default)]
    pub left_behind: Option<u64>,
    /// The link to the witness, if the pair has one.
    #[serde(default)]
    pub witness: Option<WitnessLink>,
}

/// What the witness answers now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessLink {
    /// Name of its machine.
    pub node: String,
    /// What it answers.
    pub link: LinkState,
    /// Why, unless it is ready.
    pub detail: Option<String>,
    /// End of validity of its certificate, Unix seconds, when it answers.
    pub certificate_not_after: Option<u64>,
}

/// Asks the relay of this node, whose sockets are in `socket_dir`.
///
/// # Errors
///
/// [`PairError::Status`].
pub fn query(socket_dir: &Path) -> Result<RelayStatus, PairError> {
    let path = socket_dir.join(SOCKET);
    let failed = |e: &dyn std::fmt::Display| PairError::Status(format!("{} : {e}", path.display()));
    let stream = UnixStream::connect(&path).map_err(|e| failed(&e))?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| failed(&e))?;
    let mut text = Vec::new();
    stream
        .take(MAX_LEN)
        .read_to_end(&mut text)
        .map_err(|e| failed(&e))?;
    if text.is_empty() {
        return Err(failed(
            &"appel refusé (à lancer sous root ou sous le compte de PostgreSQL)",
        ));
    }
    serde_json::from_slice(&text).map_err(|e| failed(&e))
}
