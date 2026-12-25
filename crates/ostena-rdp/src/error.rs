//! Errors of the RDP driver, each with a stable code (ADR-0019).

/// Why a connection to an RDP target failed or a session ended in error.
/// Codes are stable: never renumber or reuse one (`RDP-E035` belongs to the
/// core, the certificate of the native listeners).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RdpError {
    /// The target certificate is not the pinned one, or not valid for the
    /// PKI: refused before any credential.
    #[error("[RDP-E001] certificat de la cible refusé ({0}) : aucun identifiant envoyé")]
    Certificate(&'static str),
    /// The target cannot be reached (TCP), or closed the connection.
    #[error("[RDP-E002] cible injoignable ou connexion fermée : {0}")]
    Unreachable(String),
    /// The target does not offer network level authentication (CredSSP).
    #[error("[RDP-E003] la cible ne propose pas l'authentification réseau (NLA) : refusé")]
    NoNla,
    /// TLS handshake failed (no common version, suite, group or signature
    /// with the target profile).
    #[error("[RDP-E004] négociation TLS impossible avec la cible : {0}")]
    Tls(String),
    /// CredSSP failed: the target refused the account or the exchange.
    #[error("[RDP-E005] authentification CredSSP refusée par la cible : {0}")]
    Authentication(String),
    /// Kerberos failed: no KDC configured for the realm, KDC unreachable,
    /// refusal, or no common encryption type (AES only).
    #[error("[RDP-E006] Kerberos impossible : {0}")]
    Kerberos(String),
    /// The target speaks a CredSSP version older than 6 (CVE-2018-0886).
    #[error("[RDP-E007] version CredSSP {0} de la cible : la version 6 est exigée")]
    CredSspVersion(u32),
    /// Restricted Admin required but not announced by the target.
    #[error("[RDP-E008] la cible n'accepte pas le mode Restricted Admin : refusé, sans repli")]
    RestrictedAdminUnsupported,
    /// The target refused the user after CredSSP (early user authorization).
    #[error("[RDP-E009] accès refusé par la cible après l'authentification")]
    AccessDenied,
    /// RDS licensing failed.
    #[error("[RDP-E010] licence RDS refusée : {0}")]
    License(String),
    /// NTLM would be used where it is not admitted (password delegated, or
    /// `ntlm_fallback` off).
    #[error("[RDP-E011] repli NTLM refusé : {0}")]
    NtlmRefused(&'static str),
    /// The target broke the sequence (unexpected or malformed PDU).
    #[error("[RDP-E012] séquence RDP invalide : {0}")]
    Protocol(String),
    /// The target asked to redirect the connection elsewhere, and it has
    /// no declared farm, or the session was already open (ADR-0042).
    #[error("[RDP-E013] redirection demandée par la cible : refusée")]
    Redirected,
    /// The target ended the session with an error code.
    #[error("[RDP-E014] session terminée par la cible (code 0x{0:08x})")]
    ServerError(u32),
    /// The connection sequence took longer than its delay.
    #[error("[RDP-E015] délai d'établissement de la session dépassé")]
    Timeout,
    /// The secret of the account cannot be read on the agent.
    #[error("[RDP-E016] secret du compte indisponible sur l'agent : {0}")]
    Secret(String),
    /// The session parameters sent by the core are invalid.
    #[error("[RDP-E017] paramètres de session invalides : {0}")]
    Params(String),
    /// Another connection holds a session of the same account on the
    /// target: a new connection would take it over (ADR-0026).
    #[error("[RDP-E018] session {0} du même compte ouverte sur la cible : connexion refusée")]
    SessionInUse(u32),
    /// The Windows sessions of the account cannot be listed or logged off
    /// on the target, or the option that keeps them is refused (ADR-0026).
    #[error("[RDP-E019] fermeture des sessions du compte sur la cible impossible : {0}")]
    SessionCleanup(String),
    /// The channel that manages the sessions of the target is refused: no
    /// DNS name, or a name that does not resolve, through the scope
    /// control, to the pinned address (ADR-0026).
    #[error("[RDP-E021] canal de gestion des sessions de la cible refusé : {0}")]
    SessionChannel(String),
    /// Kerberos is impossible on the channel that manages the sessions,
    /// and NTLM is not admitted there (production, or `ntlm_fallback`
    /// off; ADR-0026).
    #[error(
        "[RDP-E022] Kerberos impossible sur le canal de gestion des sessions, NTLM refusé : {0}"
    )]
    SessionChannelNtlm(String),
    /// The target does not require SMB signing, which carries the channel
    /// that manages the sessions: refused in production (ADR-0026).
    #[error(
        "[RDP-E023] la cible n'exige pas la signature SMB : canal de gestion des sessions refusé"
    )]
    SmbSigning,
    /// A graphics PDU of the target is refused by the validation of the
    /// agent before any relay (ADR-0019, section 5): malformed, unknown
    /// surface, out of bounds, too large, or a codec not negotiated.
    #[error("[RDP-E020] PDU graphique de la cible refusée : {0}")]
    Graphics(String),
    /// A virtual channel PDU of the target is refused (static channel
    /// chunks, DRDYNVC): malformed, out of bounds or out of sequence.
    #[error("[RDP-E024] PDU de canal virtuel de la cible refusée : {0}")]
    Channel(String),
    /// A clipboard transfer refused (ADR-0019 section 11): direction not
    /// granted by the functions of the right, text over the size bound, or
    /// not text. Only the transfer is refused; the session goes on.
    #[error("[RDP-E025] transfert de presse-papiers refusé : {0}")]
    ClipboardRefused(String),
    /// The recording of the session cannot start, or is lost while it
    /// runs (ADR-0023): the session is refused, or cut.
    #[error("[RDP-E026] enregistrement de la session impossible : {0}")]
    Recording(String),
    /// Native server (ADR-0028): the security protocol asked by the client
    /// is refused (no NLA, standard RDP security, CredSSP older than 6).
    #[error("[RDP-E027] protocole de sécurité du client refusé : {0}")]
    NativeRefused(String),
    /// Native server: the user name is not `account#target`, or its
    /// account or target is invalid.
    #[error("[RDP-E028] nom d'utilisateur refusé (compte#cible attendu) : {0}")]
    NativeLogin(String),
    /// Native server: NLA refused (no pending grant, wrong NTLM answer,
    /// `TSCredentials` other than the grant).
    #[error("[RDP-E029] authentification réseau (NLA) refusée : {0}")]
    NativeAuth(String),
    /// Native server: the grant is refused by its verification; carries
    /// the code in cause (`GRT-…`, `TUN-…`).
    #[error("[RDP-E030] grant refusé ({code}) : {why}")]
    NativeGrant {
        /// The code of the verification that refused (`GRT-E0xx`…).
        code: String,
        /// Why, without the grant.
        why: String,
    },
    /// Native server: a mode asked by the client is refused (Restricted
    /// Admin, Remote Credential Guard, redirection, automatic reconnection,
    /// multitransport).
    #[error("[RDP-E031] mode demandé par le client refusé : {0}")]
    NativeMode(String),
    /// Native server: the capabilities of the client cannot be reconciled
    /// with the target.
    #[error("[RDP-E032] capacités du client inconciliables avec la cible : {0}")]
    NativeCapabilities(String),
    /// Native server: a device or an RDPDR request refused (not fatal).
    #[error("[RDP-E033] périphérique ou requête de redirection refusé : {0}")]
    DeviceRefused(String),
    /// Native server: too many connections not yet authenticated, or the
    /// delay to authenticate is over.
    #[error("[RDP-E034] connexion native limitée : {0}")]
    NativeLimited(String),
    /// The target of a farm redirects to a host that is not one of its
    /// declared members, or designates none (ADR-0042).
    #[error("[RDP-E036] redirection vers un hôte non membre de la ferme : refusée ({0})")]
    NotFarmMember(String),
    /// The member designated is refused by the scope control, or does not
    /// resolve to an address designated by the target (ADR-0042).
    #[error("[RDP-E037] adresse de l'hôte désigné par la ferme refusée : {0}")]
    RedirectionScope(String),
    /// Too many redirections, or the same one twice (ADR-0042).
    #[error("[RDP-E038] redirections en boucle dans la ferme : {0}")]
    RedirectionLoop(String),
    /// The RD Gateway of the customer in front of the target cannot be
    /// joined, or refuses (ADR-0049, section 2).
    #[error("[RDP-E039] passerelle RD Gateway en amont : {0}")]
    UpstreamGateway(String),
    /// The target did not open the application asked for (ADR-0048).
    #[error("[RDP-E040] application publiée non ouverte : {0}")]
    RemoteApp(String),
    /// The sign-in of the user to Entra ID, in front of a machine joined to
    /// it, failed (ADR-0049, section 3).
    #[error("[RDP-E041] connexion à Entra ID impossible : {0}")]
    Entra(String),
    /// A dependency panicked; the session is cut, the agent goes on.
    #[error("[RDP-E099] erreur interne du driver RDP : session coupée")]
    Internal,
}

impl RdpError {
    /// The stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Certificate(_) => "RDP-E001",
            Self::Unreachable(_) => "RDP-E002",
            Self::NoNla => "RDP-E003",
            Self::Tls(_) => "RDP-E004",
            Self::Authentication(_) => "RDP-E005",
            Self::Kerberos(_) => "RDP-E006",
            Self::CredSspVersion(_) => "RDP-E007",
            Self::RestrictedAdminUnsupported => "RDP-E008",
            Self::AccessDenied => "RDP-E009",
            Self::License(_) => "RDP-E010",
            Self::NtlmRefused(_) => "RDP-E011",
            Self::Protocol(_) => "RDP-E012",
            Self::Redirected => "RDP-E013",
            Self::ServerError(_) => "RDP-E014",
            Self::Timeout => "RDP-E015",
            Self::Secret(_) => "RDP-E016",
            Self::Params(_) => "RDP-E017",
            Self::SessionInUse(_) => "RDP-E018",
            Self::SessionCleanup(_) => "RDP-E019",
            Self::SessionChannel(_) => "RDP-E021",
            Self::SessionChannelNtlm(_) => "RDP-E022",
            Self::SmbSigning => "RDP-E023",
            Self::Graphics(_) => "RDP-E020",
            Self::Channel(_) => "RDP-E024",
            Self::ClipboardRefused(_) => "RDP-E025",
            Self::Recording(_) => "RDP-E026",
            Self::NativeRefused(_) => "RDP-E027",
            Self::NativeLogin(_) => "RDP-E028",
            Self::NativeAuth(_) => "RDP-E029",
            Self::NativeGrant { .. } => "RDP-E030",
            Self::NativeMode(_) => "RDP-E031",
            Self::NativeCapabilities(_) => "RDP-E032",
            Self::DeviceRefused(_) => "RDP-E033",
            Self::NativeLimited(_) => "RDP-E034",
            Self::NotFarmMember(_) => "RDP-E036",
            Self::RedirectionScope(_) => "RDP-E037",
            Self::RedirectionLoop(_) => "RDP-E038",
            Self::UpstreamGateway(_) => "RDP-E039",
            Self::RemoteApp(_) => "RDP-E040",
            Self::Entra(_) => "RDP-E041",
            Self::Internal => "RDP-E099",
        }
    }

    /// The event emitted for this error.
    pub fn event(&self) -> &'static str {
        match self {
            Self::Certificate(_) => "rdp.certificate_mismatch",
            Self::Unreachable(_) | Self::Timeout => "rdp.target_unreachable",
            Self::NoNla
            | Self::Tls(_)
            | Self::CredSspVersion(_)
            | Self::RestrictedAdminUnsupported
            | Self::Protocol(_)
            | Self::Redirected => "rdp.target_refused",
            Self::Authentication(_)
            | Self::Kerberos(_)
            | Self::AccessDenied
            | Self::NtlmRefused(_)
            | Self::Secret(_) => "rdp.target_auth_failed",
            Self::License(_) => "rdp.license_failed",
            Self::ServerError(_) => "rdp.session_error",
            Self::Params(_) => "rdp.params_refused",
            Self::SessionInUse(_) => "rdp.session_in_use",
            Self::SessionCleanup(_) => "rdp.session_cleanup_failed",
            Self::SessionChannel(_) => "rdp.session_channel_refused",
            Self::SessionChannelNtlm(_) => "rdp.session_channel_ntlm_refused",
            Self::SmbSigning => "rdp.smb_signing_refused",
            Self::Graphics(_) => "rdp.graphics_refused",
            Self::Channel(_) => "rdp.channel_refused",
            Self::ClipboardRefused(_) => "rdp.clipboard_refused",
            Self::Recording(_) => "rdp.recording_unavailable",
            Self::NativeRefused(_) | Self::NativeMode(_) | Self::NativeCapabilities(_) => {
                "rdp.native_refused"
            }
            Self::NativeLogin(_) | Self::NativeAuth(_) => "rdp.native_auth_refused",
            Self::NativeGrant { .. } => "rdp.native_access_refused",
            Self::DeviceRefused(_) => "rdp.device_refused",
            Self::NativeLimited(_) => "rdp.native_connection_limited",
            Self::NotFarmMember(_) | Self::RedirectionScope(_) | Self::RedirectionLoop(_) => {
                "rdp.redirection_refused"
            }
            Self::UpstreamGateway(_) => "rdp.upstream_gateway_failed",
            Self::RemoteApp(_) => "rdp.remote_app_failed",
            Self::Entra(_) => "rdp.entra_failed",
            Self::Internal => "rdp.internal_error",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_in_the_messages_and_unique() {
        let all = [
            RdpError::Certificate("x"),
            RdpError::Unreachable("x".into()),
            RdpError::NoNla,
            RdpError::Tls("x".into()),
            RdpError::Authentication("x".into()),
            RdpError::Kerberos("x".into()),
            RdpError::CredSspVersion(5),
            RdpError::RestrictedAdminUnsupported,
            RdpError::AccessDenied,
            RdpError::License("x".into()),
            RdpError::NtlmRefused("x"),
            RdpError::Protocol("x".into()),
            RdpError::Redirected,
            RdpError::ServerError(1),
            RdpError::Timeout,
            RdpError::Secret("x".into()),
            RdpError::Params("x".into()),
            RdpError::SessionInUse(2),
            RdpError::SessionCleanup("x".into()),
            RdpError::SessionChannel("x".into()),
            RdpError::SessionChannelNtlm("x".into()),
            RdpError::SmbSigning,
            RdpError::Graphics("x".into()),
            RdpError::Channel("x".into()),
            RdpError::ClipboardRefused("x".into()),
            RdpError::Recording("x".into()),
            RdpError::NativeRefused("x".into()),
            RdpError::NativeLogin("x".into()),
            RdpError::NativeAuth("x".into()),
            RdpError::NativeGrant {
                code: "GRT-E001".into(),
                why: "x".into(),
            },
            RdpError::NativeMode("x".into()),
            RdpError::NativeCapabilities("x".into()),
            RdpError::DeviceRefused("x".into()),
            RdpError::NativeLimited("x".into()),
            RdpError::NotFarmMember("x".into()),
            RdpError::RedirectionScope("x".into()),
            RdpError::RedirectionLoop("x".into()),
            RdpError::UpstreamGateway("x".into()),
            RdpError::RemoteApp("x".into()),
            RdpError::Entra("x".into()),
            RdpError::Internal,
        ];
        let mut codes = std::collections::HashSet::new();
        for e in &all {
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())));
            assert!(e.event().starts_with("rdp."));
            assert!(codes.insert(e.code()));
        }
    }
}
