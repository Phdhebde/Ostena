//! Errors of the RD Gateway, each with a stable code (ADR-0028, section 6).

/// Why a request, a tunnel or a channel of the RD Gateway is refused.
/// Codes are stable: never renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TsgError {
    /// The HTTP request or the WebSocket upgrade is invalid.
    #[error("[TSG-E001] requête HTTP ou WebSocket invalide : {0}")]
    Http(String),
    /// A transport or an authentication method that is refused: RPC over
    /// HTTP, UDP, HTTP NTLM or Negotiate, Basic when it is not enabled,
    /// smart card or SSPI extended authentication.
    #[error("[TSG-E002] transport ou méthode d'authentification refusés : {0}")]
    Refused(String),
    /// A packet of [MS-TSGU] that is malformed or out of sequence.
    #[error("[TSG-E003] paquet MS-TSGU invalide ou hors séquence : {0}")]
    Packet(String),
    /// No cookie nor password, or the grant is refused: `code` is the code
    /// of the cause (`GRT-…`, `TUN-…`), `why` its text.
    #[error("[TSG-E004] authentification du tunnel refusée ({code}) : {why}")]
    Grant {
        /// The code of the cause.
        code: String,
        /// Its text.
        why: String,
    },
    /// The resource the channel asks for is refused.
    #[error("[TSG-E005] ressource du canal refusée : {0}")]
    Resource(String),
    /// A delay expired: request, pairing of the two HTTP connections, or
    /// authentication.
    #[error("[TSG-E006] délai dépassé : {0}")]
    Timeout(&'static str),
}

impl TsgError {
    /// The stable code, `TSG-E0xx`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Http(_) => "TSG-E001",
            Self::Refused(_) => "TSG-E002",
            Self::Packet(_) => "TSG-E003",
            Self::Grant { .. } => "TSG-E004",
            Self::Resource(_) => "TSG-E005",
            Self::Timeout(_) => "TSG-E006",
        }
    }

    /// The event logged for this refusal before the channel exists.
    pub fn event(&self) -> &'static str {
        match self {
            Self::Resource(_) => "tsg.channel_refused",
            _ => "tsg.tunnel_refused",
        }
    }

    /// The `HRESULT` sent to the client in the response packet that refuses
    /// ([MS-TSGU] error codes).
    pub fn hresult(&self) -> u32 {
        use crate::packet::hresult;
        match self {
            Self::Refused(_) => hresult::E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD,
            Self::Grant { .. } => hresult::E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED,
            Self::Resource(_) => hresult::E_PROXY_RAP_ACCESSDENIED,
            Self::Timeout(_) => hresult::E_PROXY_SESSIONTIMEOUT,
            Self::Http(_) | Self::Packet(_) => hresult::E_PROXY_INTERNALERROR,
        }
    }

    pub(crate) fn packet(why: impl Into<String>) -> Self {
        Self::Packet(why.into())
    }

    pub(crate) fn http(why: impl Into<String>) -> Self {
        Self::Http(why.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_events() {
        let all = [
            TsgError::http("x"),
            TsgError::Refused("x".into()),
            TsgError::packet("x"),
            TsgError::Grant {
                code: "GRT-E003".into(),
                why: "expiré".into(),
            },
            TsgError::Resource("x".into()),
            TsgError::Timeout("x"),
        ];
        for (i, e) in all.iter().enumerate() {
            assert_eq!(e.code(), format!("TSG-E00{}", i + 1));
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())));
            assert_ne!(e.hresult(), 0);
        }
        assert_eq!(all[4].event(), "tsg.channel_refused");
        assert_eq!(all[3].event(), "tsg.tunnel_refused");
        assert!(all[3].to_string().contains("GRT-E003"));
    }
}
