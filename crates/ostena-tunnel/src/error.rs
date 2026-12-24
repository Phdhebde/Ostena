//! Tunnel errors, each with a stable code (ADR-0008).

use quinn::{ConnectionError, TransportErrorCode};

/// Why a tunnel failed or a message was refused. Codes are stable: never
/// renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    /// The peer does not offer the `SecP256r1MLKEM768` group.
    #[error("[TUN-E001] le pair ne propose pas le groupe d'échange de clés SecP256r1MLKEM768")]
    NoCommonGroup,
    /// No common cipher suite or TLS version.
    #[error("[TUN-E002] négociation TLS impossible (suite ou version) : {0}")]
    Negotiation(String),
    /// Certificate not issued by the pinned CA.
    #[error("[TUN-E003] certificat émis par une autorité inconnue")]
    UnknownIssuer,
    /// Certificate expired or not valid yet.
    #[error("[TUN-E004] certificat expiré ou pas encore valide ; vérifiez l'horloge et renouvelez")]
    CertificateValidity,
    /// Agent certificate revoked by the core.
    #[error("[TUN-E005] certificat d'agent révoqué")]
    Revoked,
    /// Agent certificate unknown to the core registry.
    #[error("[TUN-E006] certificat d'agent inconnu du core")]
    UnknownAgent,
    /// No client certificate presented.
    #[error("[TUN-E007] aucun certificat client présenté")]
    NoClientCertificate,
    /// No common application protocol.
    #[error("[TUN-E008] protocole applicatif (ALPN) non pris en charge")]
    ApplicationProtocol,
    /// The core certificate is valid for another name.
    #[error("[TUN-E009] le certificat du core ne correspond pas au nom attendu")]
    NameMismatch,
    /// A message or stream header broke the protocol.
    #[error("[TUN-E010] violation du protocole du tunnel : {0}")]
    Protocol(String),
    /// Protocol version not supported.
    #[error("[TUN-E011] version du protocole du tunnel non prise en charge : {0}")]
    Version(u16),
    /// No answer to the heartbeat in time.
    #[error("[TUN-E012] le pair ne répond plus au heartbeat")]
    HeartbeatTimeout,
    /// The connection was lost or closed.
    #[error("[TUN-E013] connexion au pair perdue : {0}")]
    ConnectionLost(String),
    /// Local endpoint or I/O failure.
    #[error("[TUN-E014] erreur locale du tunnel : {0}")]
    Io(String),
    /// Invalid configuration (limits, TLS).
    #[error("[TUN-E015] configuration du tunnel invalide : {0}")]
    Config(String),
    /// Any other handshake failure.
    #[error("[TUN-E016] échec de la poignée de main TLS : {0}")]
    Handshake(String),
    /// The core certificate is not signed directly by the pinned root (for
    /// example, issued by the online issuing CA).
    #[error("[TUN-E017] certificat du core non émis directement par la racine épinglée : refusé")]
    NotRootIssued,
    /// Enrolment token unknown or wrong.
    #[error("[TUN-E018] jeton d'enrôlement inconnu ou faux")]
    TokenUnknown,
    /// Enrolment token expired.
    #[error("[TUN-E019] jeton d'enrôlement expiré ; demandez-en un nouveau")]
    TokenExpired,
    /// Enrolment token already used.
    #[error("[TUN-E020] jeton d'enrôlement déjà utilisé")]
    TokenUsed,
    /// Enrolment token issued for another gateway group.
    #[error("[TUN-E021] jeton d'enrôlement émis pour un autre groupe de passerelles")]
    TokenGroup,
    /// The proof of possession of the private key is invalid.
    #[error("[TUN-E022] preuve de possession de la clé invalide")]
    ProofOfPossession,
    /// Enrolment token burned after too many failed attempts.
    #[error("[TUN-E023] jeton d'enrôlement invalidé après trois échecs ; demandez-en un nouveau")]
    TokenBurned,
    /// A key set older than the last one accepted (persisted across restarts).
    #[error(
        "[TUN-E024] jeu de clés de version {got} refusé : la version {current} a déjà été acceptée"
    )]
    KeySetRollback {
        /// Version pushed.
        got: u64,
        /// Last version accepted.
        current: u64,
    },
    /// A policy older than the one applied.
    #[error("[TUN-E025] politique de version {got} refusée : la version {current} est appliquée")]
    PolicyRollback {
        /// Version pushed.
        got: u64,
        /// Version applied.
        current: u64,
    },
    /// The core has not pushed what a session needs yet: nothing passes.
    #[error("[TUN-E026] session refusée : le core n'a pas encore envoyé {0}")]
    NotReady(&'static str),
    /// The core did not answer a session request in time.
    #[error("[TUN-E027] le core n'a pas répondu à la demande de session")]
    NoAnswer,
    /// The core pushed a policy that does not compile here.
    #[error("[TUN-E028] politique du core refusée : {0}")]
    PolicyInvalid(String),
    /// The core cannot read its registry of agents (or its token store):
    /// it refuses rather than serve a stale copy.
    #[error("[TUN-E029] registre des agents du core indisponible ; nouvelle tentative plus tard")]
    RegistryUnavailable,
    /// The SSH trust pushed by the core is refused (older version).
    #[error("[TUN-E030] confiance SSH du core refusée : {0}")]
    SshTrust(String),
    /// The agent knows a core of a higher term (ADR-0041): this one is a
    /// former active node, or its database was restored.
    #[error(
        "[TUN-E031] mandat du core dépassé : {own}, alors que l'agent connaît le mandat {known}"
    )]
    StaleTerm {
        /// The term of this core.
        own: u64,
        /// The one the agent knows.
        known: u64,
    },
    /// A message the peer is too old to understand is not sent: it would
    /// close the tunnel.
    #[error(
        "[TUN-E032] message de version {needed} non envoyé : le pair ne comprend que la version {peer}"
    )]
    PeerTooOld {
        /// Version of the message.
        needed: u16,
        /// Version of the peer.
        peer: u16,
    },
}

impl TunnelError {
    /// The error of a code that carries no detail (`TUN-E005`, `TUN-E020`…),
    /// as received from the peer.
    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "TUN-E001" => Self::NoCommonGroup,
            "TUN-E003" => Self::UnknownIssuer,
            "TUN-E004" => Self::CertificateValidity,
            "TUN-E005" => Self::Revoked,
            "TUN-E006" => Self::UnknownAgent,
            "TUN-E007" => Self::NoClientCertificate,
            "TUN-E008" => Self::ApplicationProtocol,
            "TUN-E009" => Self::NameMismatch,
            "TUN-E012" => Self::HeartbeatTimeout,
            "TUN-E017" => Self::NotRootIssued,
            "TUN-E018" => Self::TokenUnknown,
            "TUN-E019" => Self::TokenExpired,
            "TUN-E020" => Self::TokenUsed,
            "TUN-E021" => Self::TokenGroup,
            "TUN-E022" => Self::ProofOfPossession,
            "TUN-E023" => Self::TokenBurned,
            "TUN-E027" => Self::NoAnswer,
            "TUN-E029" => Self::RegistryUnavailable,
            _ => return None,
        })
    }

    /// Whether the path failed rather than the peer refused: another
    /// transport or another address may do better.
    pub fn is_path_failure(&self) -> bool {
        matches!(
            self,
            Self::ConnectionLost(_) | Self::Io(_) | Self::Handshake(_)
        )
    }

    /// The stable code, e.g. `TUN-E005`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoCommonGroup => "TUN-E001",
            Self::Negotiation(_) => "TUN-E002",
            Self::UnknownIssuer => "TUN-E003",
            Self::CertificateValidity => "TUN-E004",
            Self::Revoked => "TUN-E005",
            Self::UnknownAgent => "TUN-E006",
            Self::NoClientCertificate => "TUN-E007",
            Self::ApplicationProtocol => "TUN-E008",
            Self::NameMismatch => "TUN-E009",
            Self::Protocol(_) => "TUN-E010",
            Self::Version(_) => "TUN-E011",
            Self::HeartbeatTimeout => "TUN-E012",
            Self::ConnectionLost(_) => "TUN-E013",
            Self::Io(_) => "TUN-E014",
            Self::Config(_) => "TUN-E015",
            Self::Handshake(_) => "TUN-E016",
            Self::NotRootIssued => "TUN-E017",
            Self::TokenUnknown => "TUN-E018",
            Self::TokenExpired => "TUN-E019",
            Self::TokenUsed => "TUN-E020",
            Self::TokenGroup => "TUN-E021",
            Self::ProofOfPossession => "TUN-E022",
            Self::TokenBurned => "TUN-E023",
            Self::KeySetRollback { .. } => "TUN-E024",
            Self::PolicyRollback { .. } => "TUN-E025",
            Self::NotReady(_) => "TUN-E026",
            Self::NoAnswer => "TUN-E027",
            Self::PolicyInvalid(_) => "TUN-E028",
            Self::RegistryUnavailable => "TUN-E029",
            Self::SshTrust(_) => "TUN-E030",
            Self::StaleTerm { .. } => "TUN-E031",
            Self::PeerTooOld { .. } => "TUN-E032",
        }
    }
}

// TLS alerts (RFC 8446 section 6), carried in QUIC as CRYPTO_ERROR 0x100 + alert.
const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_BAD_CERTIFICATE: u8 = 42;
const ALERT_CERTIFICATE_REVOKED: u8 = 44;
const ALERT_CERTIFICATE_EXPIRED: u8 = 45;
const ALERT_UNKNOWN_CA: u8 = 48;
const ALERT_ACCESS_DENIED: u8 = 49;
const ALERT_DECRYPT_ERROR: u8 = 51;
const ALERT_PROTOCOL_VERSION: u8 = 70;
const ALERT_CERTIFICATE_REQUIRED: u8 = 116;
const ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;

/// The TLS alert inside a QUIC `CRYPTO_ERROR` code, if any.
fn crypto_alert(code: TransportErrorCode) -> Option<u8> {
    let raw = u64::from(code);
    (0x100..0x200)
        .contains(&raw)
        .then(|| u8::try_from(raw - 0x100).ok())
        .flatten()
}

/// Maps a TLS failure: the alert, refined by the local rustls message when
/// this side detected it.
fn from_alert(alert: u8, reason: &str) -> TunnelError {
    // rustls sends certificate_unknown with our text: the text decides.
    if reason.contains(ostena_crypto::tls::NOT_ROOT_ISSUED) {
        return TunnelError::NotRootIssued;
    }
    if reason.contains(ostena_crypto::tls::REGISTRY_UNAVAILABLE) {
        return TunnelError::RegistryUnavailable;
    }
    match alert {
        ALERT_HANDSHAKE_FAILURE if reason.contains("NoKxGroupsInCommon") => {
            TunnelError::NoCommonGroup
        }
        ALERT_HANDSHAKE_FAILURE | ALERT_PROTOCOL_VERSION => {
            TunnelError::Negotiation(reason.to_owned())
        }
        // decrypt_error: a certificate whose issuer has the name of the pinned
        // CA but not its key, or a handshake signed with another key. Either
        // way the peer is not vouched for by the pinned CA.
        ALERT_UNKNOWN_CA | ALERT_DECRYPT_ERROR => TunnelError::UnknownIssuer,
        ALERT_CERTIFICATE_EXPIRED => TunnelError::CertificateValidity,
        ALERT_CERTIFICATE_REVOKED => TunnelError::Revoked,
        ALERT_ACCESS_DENIED => TunnelError::UnknownAgent,
        ALERT_CERTIFICATE_REQUIRED => TunnelError::NoClientCertificate,
        ALERT_NO_APPLICATION_PROTOCOL => TunnelError::ApplicationProtocol,
        ALERT_BAD_CERTIFICATE if reason.contains("not valid for name") => TunnelError::NameMismatch,
        ALERT_BAD_CERTIFICATE if reason.contains("not valid yet") => {
            TunnelError::CertificateValidity
        }
        _ => TunnelError::Handshake(format!("alerte TLS {alert} {reason}")),
    }
}

impl TunnelError {
    /// The error behind the reason of a close sent by the peer: the peer
    /// closed on one of our errors, its code is kept.
    pub(crate) fn from_peer_close(reason: &str) -> Self {
        reason
            .strip_prefix('[')
            .and_then(|r| r.get(..8))
            .and_then(Self::from_code)
            .or_else(|| Self::stale_term(reason))
            .unwrap_or_else(|| Self::ConnectionLost(reason.to_owned()))
    }

    /// The two terms of a [`Self::StaleTerm`] sent by the core.
    fn stale_term(reason: &str) -> Option<Self> {
        let mut numbers = reason
            .strip_prefix("[TUN-E031]")?
            .split(|c: char| !c.is_ascii_digit())
            .filter(|n| !n.is_empty())
            .map(str::parse);
        match (numbers.next()?, numbers.next()?, numbers.next()) {
            (Ok(own), Ok(known), None) => Some(Self::StaleTerm { own, known }),
            _ => None,
        }
    }

    /// Maps an I/O error of a TLS stream over TCP: a handshake refused
    /// here, an alert sent by the peer, or a plain loss.
    pub(crate) fn from_tls_io(error: &std::io::Error) -> Self {
        use ostena_crypto::tls::{HandshakeFailure as F, classify_io, received_alert};
        let Some(failure) = classify_io(error) else {
            return Self::ConnectionLost(error.to_string());
        };
        match failure {
            F::NoCommonGroup => Self::NoCommonGroup,
            F::NoCommonCipherSuite | F::ProtocolVersion => Self::Negotiation(error.to_string()),
            F::UnknownIssuer => Self::UnknownIssuer,
            F::Expired | F::NotYetValid => Self::CertificateValidity,
            F::NameMismatch => Self::NameMismatch,
            F::Revoked => Self::Revoked,
            F::UnknownClient => Self::UnknownAgent,
            F::NoClientCertificate => Self::NoClientCertificate,
            F::NoApplicationProtocol => Self::ApplicationProtocol,
            F::NotRootIssued => Self::NotRootIssued,
            F::RegistryUnavailable => Self::RegistryUnavailable,
            F::Other => match received_alert(error) {
                Some(alert) => from_alert(alert, ""),
                None => Self::Handshake(error.to_string()),
            },
        }
    }
}

impl From<ConnectionError> for TunnelError {
    fn from(error: ConnectionError) -> Self {
        match &error {
            ConnectionError::TransportError(e) => match crypto_alert(e.code) {
                Some(alert) => from_alert(alert, &e.reason),
                None => Self::ConnectionLost(error.to_string()),
            },
            ConnectionError::ConnectionClosed(frame) => match crypto_alert(frame.error_code) {
                Some(alert) => from_alert(alert, &String::from_utf8_lossy(&frame.reason)),
                None => Self::ConnectionLost(error.to_string()),
            },
            ConnectionError::ApplicationClosed(frame) => {
                Self::from_peer_close(&String::from_utf8_lossy(&frame.reason))
            }
            ConnectionError::VersionMismatch => Self::Negotiation(error.to_string()),
            _ => Self::ConnectionLost(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_starts_with_code() {
        let samples = [
            TunnelError::NoCommonGroup,
            TunnelError::Negotiation("x".into()),
            TunnelError::UnknownIssuer,
            TunnelError::CertificateValidity,
            TunnelError::Revoked,
            TunnelError::UnknownAgent,
            TunnelError::NoClientCertificate,
            TunnelError::ApplicationProtocol,
            TunnelError::NameMismatch,
            TunnelError::Protocol("x".into()),
            TunnelError::Version(2),
            TunnelError::HeartbeatTimeout,
            TunnelError::ConnectionLost("x".into()),
            TunnelError::Io("x".into()),
            TunnelError::Config("x".into()),
            TunnelError::Handshake("x".into()),
            TunnelError::NotRootIssued,
            TunnelError::TokenUnknown,
            TunnelError::TokenExpired,
            TunnelError::TokenUsed,
            TunnelError::TokenGroup,
            TunnelError::ProofOfPossession,
            TunnelError::TokenBurned,
            TunnelError::KeySetRollback { got: 1, current: 2 },
            TunnelError::PolicyRollback { got: 1, current: 2 },
            TunnelError::NotReady("x"),
            TunnelError::NoAnswer,
            TunnelError::PolicyInvalid("x".into()),
            TunnelError::RegistryUnavailable,
            TunnelError::SshTrust("x".into()),
            TunnelError::StaleTerm { own: 1, known: 2 },
            TunnelError::PeerTooOld { needed: 2, peer: 1 },
        ];
        for (i, e) in samples.iter().enumerate() {
            let code = format!("TUN-E{:03}", i + 1);
            assert_eq!(e.code(), code);
            assert!(e.to_string().starts_with(&format!("[{code}]")), "{e}");
        }
    }

    #[test]
    fn a_stale_term_keeps_its_numbers() {
        let e = TunnelError::StaleTerm {
            own: 3 << 40,
            known: u64::MAX,
        };
        assert_eq!(TunnelError::from_peer_close(&e.to_string()), e);
        for reason in [
            "[TUN-E031]",
            "[TUN-E031] 1",
            "[TUN-E031] 1 2 3",
            "[TUN-E031] 1 99999999999999999999",
        ] {
            assert_eq!(TunnelError::from_peer_close(reason).code(), "TUN-E013");
        }
    }

    #[test]
    fn codes_without_detail_round_trip() {
        for e in [
            TunnelError::Revoked,
            TunnelError::TokenUsed,
            TunnelError::TokenGroup,
            TunnelError::NotRootIssued,
            TunnelError::NoAnswer,
            TunnelError::RegistryUnavailable,
        ] {
            assert_eq!(TunnelError::from_code(e.code()), Some(e));
        }
        assert_eq!(TunnelError::from_code("TUN-E010"), None);
        assert_eq!(TunnelError::from_code("garbage"), None);
    }

    #[test]
    fn crypto_alerts_are_mapped() {
        let code = |alert: u8| TransportErrorCode::crypto(alert);
        assert_eq!(crypto_alert(code(48)), Some(48));
        assert_eq!(crypto_alert(TransportErrorCode::PROTOCOL_VIOLATION), None);
        assert_eq!(
            from_alert(
                ALERT_HANDSHAKE_FAILURE,
                "peer is incompatible: NoKxGroupsInCommon"
            ),
            TunnelError::NoCommonGroup
        );
        assert!(matches!(
            from_alert(ALERT_HANDSHAKE_FAILURE, ""),
            TunnelError::Negotiation(_)
        ));
        assert_eq!(
            from_alert(ALERT_CERTIFICATE_REVOKED, ""),
            TunnelError::Revoked
        );
    }
}
