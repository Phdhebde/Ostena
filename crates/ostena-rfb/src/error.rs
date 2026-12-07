//! Errors of the VNC driver, each with a stable code (ADR-0029).

/// Why a connection to a VNC target failed or a session ended in error.
/// Codes are stable: never renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RfbError {
    /// The target cannot be reached (TCP), or closed the connection.
    #[error("[RFB-E001] cible injoignable ou connexion fermée : {0}")]
    Unreachable(String),
    /// The target does not speak a protocol version we know (RFB 3.x).
    #[error("[RFB-E002] version du protocole de la cible refusée : {0}")]
    Version(String),
    /// None of the security types the target offers is admitted for it.
    #[error("[RFB-E003] aucun type de sécurité admis parmi ceux de la cible ({0})")]
    NoSecurity(String),
    /// The target refused the connection before authentication (reason
    /// as the target sent it, truncated).
    #[error("[RFB-E004] connexion refusée par la cible : {0}")]
    Refused(String),
    /// The target refused the credentials.
    #[error("[RFB-E005] authentification refusée par la cible : {0}")]
    Authentication(String),
    /// The VeNCrypt TLS handshake failed: certificate not pinned or not
    /// valid for the PKI, or no common version, suite, group or signature
    /// with the profile. No credential was sent.
    #[error("[RFB-E006] TLS VeNCrypt impossible avec la cible : {0}")]
    Tls(String),
    /// The target broke the protocol: unexpected or malformed message,
    /// value outside a bound.
    #[error("[RFB-E007] protocole RFB invalide : {0}")]
    Protocol(String),
    /// The handshake took longer than its delay.
    #[error("[RFB-E008] délai d'établissement de la session dépassé")]
    Timeout,
    /// The session parameters are invalid (missing credentials for the
    /// chosen security, option refused in production).
    #[error("[RFB-E009] paramètres de session invalides : {0}")]
    Params(String),
    /// The target announced a framebuffer above the bounds of the agent.
    #[error("[RFB-E010] écran de la cible au-delà des bornes : {0}")]
    Bounds(String),
    /// The legacy cryptography refused the exchange (ARD group outside
    /// the bounds, credentials too long).
    #[error("[RFB-E011] échange d'authentification héritée refusé : {0}")]
    Legacy(&'static str),
}

impl RfbError {
    /// A protocol error.
    pub(crate) fn protocol(what: impl Into<String>) -> Self {
        Self::Protocol(what.into())
    }

    /// An I/O error while talking to the target.
    pub(crate) fn io(error: &std::io::Error) -> Self {
        Self::Unreachable(error.to_string())
    }
}
