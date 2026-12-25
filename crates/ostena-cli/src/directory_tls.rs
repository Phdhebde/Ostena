//! The TLS profile of a directory over LDAPS (ADR-0021), for the vault
//! (ADR-0038, section 12) and the agent (ADR-0049, section 1).

use std::path::Path;
use std::sync::Arc;

use ostena_common::config::DirectoryTlsVersion;
use ostena_crypto::tls::ClientConfig;
use ostena_crypto::tls::directory::{DirectoryTls, anchors_from_pem, directory_client_config};

/// The client of the directories that the authorities of `ca` certify.
///
/// # Errors
///
/// The file cannot be read or holds no usable authority.
pub(crate) fn client_config(
    ca: &Path,
    lowest: DirectoryTlsVersion,
) -> Result<Arc<ClientConfig>, String> {
    let shown = |e: &dyn std::fmt::Display| format!("{} : {e}", ca.display());
    let pem = std::fs::read(ca).map_err(|e| shown(&e))?;
    let anchors = anchors_from_pem(&pem).map_err(|e| shown(&e))?;
    let tls = match lowest {
        DirectoryTlsVersion::Tls13 => DirectoryTls::Tls13,
        DirectoryTlsVersion::Tls12 => DirectoryTls::AllowTls12,
    };
    directory_client_config(&anchors, tls).map_err(|e| shown(&e))
}
