//! Errors of the RADIUS client, with their stable codes (`RAD-E0nn`).

/// Why a second factor could not be checked by RADIUS. The user is only
/// ever told `AUTH-E001`; the code goes to the audit chain and the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RadiusError {
    /// The answer is not a well-formed RADIUS/1.1 packet, or not the
    /// answer of the request (token, code).
    #[error("[RAD-E001] réponse RADIUS mal formée : {0}")]
    Malformed(&'static str),
    /// No server could be reached (TCP or TLS).
    #[error("[RAD-E002] aucun serveur RADIUS joignable : {0}")]
    Unreachable(String),
    /// The server did not select RADIUS/1.1 (ALPN): classic RADIUS, with
    /// MD5, is refused.
    #[error("[RAD-E003] le serveur RADIUS ne propose pas RADIUS/1.1 (RFC 9765)")]
    NotRadius11,
    /// No answer within the timeout.
    #[error("[RAD-E004] pas de réponse du serveur RADIUS dans le délai")]
    Timeout,
    /// The server asked for a challenge, which the core does not answer.
    #[error("[RAD-E005] défi RADIUS (Access-Challenge) non pris en charge")]
    Challenge,
    /// The server answered `Protocol-Error`.
    #[error("[RAD-E006] erreur de protocole signalée par le serveur RADIUS")]
    ProtocolError,
    /// The settings cannot be used.
    #[error("[RAD-E007] configuration RADIUS inutilisable : {0}")]
    Config(String),
    /// The request cannot be written (name or code too long, empty).
    #[error("[RAD-E008] requête RADIUS impossible : {0}")]
    Request(&'static str),
}

impl RadiusError {
    /// The stable code, e.g. `RAD-E001`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "RAD-E001",
            Self::Unreachable(_) => "RAD-E002",
            Self::NotRadius11 => "RAD-E003",
            Self::Timeout => "RAD-E004",
            Self::Challenge => "RAD-E005",
            Self::ProtocolError => "RAD-E006",
            Self::Config(_) => "RAD-E007",
            Self::Request(_) => "RAD-E008",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_carries_its_code() {
        for e in [
            RadiusError::Malformed("x"),
            RadiusError::Unreachable("x".into()),
            RadiusError::NotRadius11,
            RadiusError::Timeout,
            RadiusError::Challenge,
            RadiusError::ProtocolError,
            RadiusError::Config("x".into()),
            RadiusError::Request("x"),
        ] {
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())));
        }
    }
}
