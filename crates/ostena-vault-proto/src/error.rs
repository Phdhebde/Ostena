//! Errors of a client of the vault. The codes are those of the vault
//! (ADR-0038, section 15).

use ostena_crypto::CryptoError;

/// Why a client cannot do something with its vault. Codes are stable: never
/// renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The vault is sealed.
    #[error("[VLT-E001] coffre scellé : ses dépositaires doivent le desceller")]
    Sealed,
    /// The vault does not know this client, or revoked it.
    #[error(
        "[VLT-E002] le coffre ne reconnaît pas ce certificat (inconnu, expiré ou révoqué) : un \
         nouvel appairage est nécessaire"
    )]
    UnknownPeer,
    /// The token is wrong, used, burnt, expired or for another client.
    #[error(
        "[VLT-E011] jeton refusé par le coffre : inconnu, déjà utilisé, expiré ou destiné à un autre pair"
    )]
    TokenRefused,
    /// No connection, or an answer that is not one of a vault.
    #[error("[VLT-E012] coffre injoignable ou réponse invalide : {0}")]
    Unreachable(String),
    /// Another refusal of the vault, with its code.
    #[error("[{code}] refusé par le coffre : {message}")]
    Refused {
        /// Code given by the vault.
        code: String,
        /// Its explanation.
        message: String,
    },
    /// A cryptographic operation failed.
    #[error("[VLT-E027] échec cryptographique : {0}")]
    Crypto(CryptoError),
    /// The identity of this client is absent, unreadable or not writable.
    #[error("[VLT-E030] identité auprès du coffre : {0}")]
    Store(String),
}

impl LinkError {
    /// The stable code, e.g. `VLT-E001`.
    pub fn code(&self) -> &str {
        match self {
            Self::Sealed => "VLT-E001",
            Self::UnknownPeer => "VLT-E002",
            Self::TokenRefused => "VLT-E011",
            Self::Unreachable(_) => "VLT-E012",
            Self::Refused { code, .. } => code,
            Self::Crypto(_) => "VLT-E027",
            Self::Store(_) => "VLT-E030",
        }
    }

    /// What a `refused` answer says.
    pub(crate) fn refused(code: String, message: String) -> Self {
        match code.as_str() {
            "VLT-E001" => Self::Sealed,
            "VLT-E002" => Self::UnknownPeer,
            "VLT-E011" => Self::TokenRefused,
            _ => Self::Refused { code, message },
        }
    }
}

impl From<CryptoError> for LinkError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_starts_with_the_code() {
        for e in [
            LinkError::Sealed,
            LinkError::UnknownPeer,
            LinkError::TokenRefused,
            LinkError::Unreachable("x".into()),
            LinkError::refused("VLT-E021".into(), "x".into()),
            LinkError::Crypto(CryptoError::Random),
            LinkError::Store("x".into()),
        ] {
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())), "{e}");
        }
        for code in ["VLT-E001", "VLT-E002", "VLT-E011", "VLT-E009"] {
            assert_eq!(LinkError::refused(code.into(), "x".into()).code(), code);
        }
    }
}
