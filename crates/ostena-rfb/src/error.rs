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
    /// A client of the native listener broke the protocol: version,
    /// security type or VeNCrypt subtype other than the ones offered,
    /// malformed or unknown message, value outside a bound (ADR-0029,
    /// section 8).
    #[error("[RFB-E012] client VNC natif refusé : {0}")]
    Client(String),
    /// The TLS of the native listener failed: no common version, suite or
    /// group with the profile, or a TLS error of the client.
    #[error("[RFB-E013] TLS de l'écoute VNC native impossible : {0}")]
    ListenerTls(String),
    /// The grant sent as the password was refused, or names another
    /// target than the user name (the code of the cause in the reason).
    #[error("[RFB-E014] accès VNC natif refusé : {0}")]
    Denied(String),
    /// The browser stream of a VNC desktop of the portal broke the frame
    /// protocol or failed (ADR-0029, section 9); also the code of a
    /// clipboard text refused, the session going on.
    #[error("[RFB-E015] flux du navigateur refusé : {0}")]
    Browser(String),
    /// The recording of the screen cannot take what the session shows
    /// (queue over its budget, stream to the core gone): the session ends
    /// (ADR-0029, section 10).
    #[error("[RFB-E016] enregistrement de l'écran perdu : {0}")]
    Recording(String),
}

impl RfbError {
    /// A protocol error.
    pub(crate) fn protocol(what: impl Into<String>) -> Self {
        Self::Protocol(what.into())
    }

    /// A protocol error of a native client.
    pub(crate) fn client(what: impl Into<String>) -> Self {
        Self::Client(what.into())
    }

    /// The stable code (`RFB-E0xx`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unreachable(_) => "RFB-E001",
            Self::Version(_) => "RFB-E002",
            Self::NoSecurity(_) => "RFB-E003",
            Self::Refused(_) => "RFB-E004",
            Self::Authentication(_) => "RFB-E005",
            Self::Tls(_) => "RFB-E006",
            Self::Protocol(_) => "RFB-E007",
            Self::Timeout => "RFB-E008",
            Self::Params(_) => "RFB-E009",
            Self::Bounds(_) => "RFB-E010",
            Self::Legacy(_) => "RFB-E011",
            Self::Client(_) => "RFB-E012",
            Self::ListenerTls(_) => "RFB-E013",
            Self::Denied(_) => "RFB-E014",
            Self::Browser(_) => "RFB-E015",
            Self::Recording(_) => "RFB-E016",
        }
    }

    /// An I/O error while talking to the target.
    pub(crate) fn io(error: &std::io::Error) -> Self {
        Self::Unreachable(error.to_string())
    }
}
