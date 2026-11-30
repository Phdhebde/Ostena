//! Errors of the acceptor, with their stable codes (`KRB-E0nn`).

/// Why a token is refused. The client is only ever told `AUTH-E001`; the
/// code and its reason go to the audit chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KerberosError {
    /// The token is not a well-formed SPNEGO or Kerberos token.
    #[error("[KRB-E001] jeton mal formé : {0}")]
    Malformed(&'static str),
    /// NTLM, or no Kerberos mechanism offered first.
    #[error("[KRB-E002] NTLM refusé : seul Kerberos est admis")]
    Ntlm,
    /// No realm of the configuration serves the ticket's service.
    #[error("[KRB-E003] royaume ou principal de service inconnu")]
    UnknownService,
    /// Encryption type not offered, or no key of this type and version.
    #[error("[KRB-E004] type de chiffrement non admis ou clé absente du keytab")]
    Etype,
    /// The ticket or the authenticator does not open.
    #[error("[KRB-E005] ticket ou authentifiant indéchiffrable ou altéré")]
    Integrity,
    /// Outside the validity of the ticket, or clock skew.
    #[error("[KRB-E006] hors de la validité : {0}")]
    Time(&'static str),
    /// The authenticator was already presented.
    #[error("[KRB-E007] authentifiant rejoué")]
    Replay,
    /// The client is not admitted (realm, form of its name).
    #[error("[KRB-E008] client refusé : {0}")]
    Client(&'static str),
    /// The keytab cannot be used.
    #[error("[KRB-E009] keytab inutilisable : {0}")]
    Keytab(String),
    /// The replay cache is full.
    #[error("[KRB-E010] cache anti-rejeu plein")]
    Busy,
}

impl KerberosError {
    /// The stable code, e.g. `KRB-E001`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "KRB-E001",
            Self::Ntlm => "KRB-E002",
            Self::UnknownService => "KRB-E003",
            Self::Etype => "KRB-E004",
            Self::Integrity => "KRB-E005",
            Self::Time(_) => "KRB-E006",
            Self::Replay => "KRB-E007",
            Self::Client(_) => "KRB-E008",
            Self::Keytab(_) => "KRB-E009",
            Self::Busy => "KRB-E010",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_in_the_messages() {
        for e in [
            KerberosError::Malformed("x"),
            KerberosError::Ntlm,
            KerberosError::UnknownService,
            KerberosError::Etype,
            KerberosError::Integrity,
            KerberosError::Time("x"),
            KerberosError::Replay,
            KerberosError::Client("x"),
            KerberosError::Keytab("x".into()),
            KerberosError::Busy,
        ] {
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())));
        }
    }
}
