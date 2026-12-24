//! Errors of the vault, each with a stable code (ADR-0038, section 15).

use ostena_crypto::CryptoError;

/// Why an operation of the vault is refused or fails. Codes are stable:
/// never renumber or reuse one. `VLT-E008` belongs to the agent, which
/// compares the destinations; `VLT-E012` and `VLT-E030` to the clients of the vault
/// ([`ostena_vault_proto::LinkError`]); `VLT-E024` refused the production mode before the journal existed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// The vault is sealed.
    #[error(
        "[VLT-E001] coffre scellé : les dépositaires doivent saisir leurs parts (ostena vault unseal)"
    )]
    Sealed,
    /// The certificate of a client is not, or no longer, one of a client.
    #[error("[VLT-E002] pair inconnu, expiré ou révoqué")]
    UnknownPeer,
    /// The grant is for another gateway group than the one of the agent.
    #[error("[VLT-E003] grant émis pour un autre groupe de passerelles que celui de l'agent")]
    WrongGroup,
    /// The grant is bound to another login session or another account.
    #[error("[VLT-E004] compte ou session différents de ceux du grant")]
    WrongBinding,
    /// No sheet covers this account on this resource for this group.
    #[error("[VLT-E005] aucun secret libérable pour ce compte et ce groupe")]
    NoSecret,
    /// Too many secrets left lately.
    #[error("[VLT-E006] plafond de libérations atteint : {0}")]
    Limit(&'static str),
    /// The grant already served, or is older than the last unsealing.
    #[error("[VLT-E007] {0}")]
    Spent(&'static str),
    /// The grant itself is refused, with its own code (ADR-0004).
    #[error(transparent)]
    Grant(ostena_grant::GrantError),
    /// A sheet, a secret or a master key does not authenticate.
    #[error("[VLT-E009] {0} : contenu altéré, inutilisable")]
    Altered(String),
    /// The password of the account is being changed, or nobody knows it.
    #[error("[VLT-E010] {0}")]
    Rotating(&'static str),
    /// A pairing token is wrong, used, burnt, expired or for another client.
    #[error("[VLT-E011] jeton d'appairage refusé")]
    Token,
    /// The database cannot be reached or a query failed.
    #[error("[VLT-E013] base PostgreSQL du coffre injoignable ou requête en échec : {0}")]
    Database(String),
    /// Server too old, or not authenticated by `peer` in production.
    #[error("[VLT-E014] serveur PostgreSQL refusé : {0}")]
    Server(String),
    /// The schema is not the one of this binary, or a migration failed.
    #[error("[VLT-E015] schéma de la base du coffre : {0}")]
    Schema(String),
    /// The roles of the database are missing, wrongly assigned or too
    /// powerful.
    #[error("[VLT-E016] rôles de la base du coffre : {0} ; voir docs/exploitation/coffre-fort.md")]
    Roles(String),
    /// `ostena vault init` has not been run.
    #[error("[VLT-E017] coffre non initialisé : lancez ostena vault init")]
    NotInitialised,
    /// The vault already holds its keys.
    #[error("[VLT-E018] coffre déjà initialisé{0}")]
    AlreadyInitialised(&'static str),
    /// A share is mistyped, or was already given.
    #[error("[VLT-E019] part refusée : {0}")]
    Share(&'static str),
    /// The shares given open nothing.
    #[error(
        "[VLT-E020] ces parts n'ouvrent pas ce coffre : part d'un autre coffre ou d'un ancien \
         partage ; la saisie est effacée, à reprendre depuis la première part"
    )]
    WrongShares,
    /// The request is invalid in this state or out of bounds.
    #[error("[VLT-E021] demande refusée : {0}")]
    Invalid(String),
    /// No such sheet.
    #[error("[VLT-E022] fiche {0} inconnue")]
    NotFound(String),
    /// Another sheet already covers an account of a resource.
    #[error("[VLT-E023] une autre fiche couvre déjà ce compte sur une de ces ressources")]
    Duplicate,
    /// The control socket.
    #[error("[VLT-E025] canal de commande du coffre : {0}")]
    Control(String),
    /// The machine or the environment does not allow a start.
    #[error("[VLT-E026] démarrage du coffre impossible : {0}")]
    Startup(String),
    /// A cryptographic operation failed (random generator, library).
    #[error("[VLT-E027] échec cryptographique : {0}")]
    Crypto(CryptoError),
    /// An act is not done, because its record cannot be written.
    #[error("[VLT-E028] acte refusé, son enregistrement au journal du coffre a échoué : {0}")]
    Journal(String),
    /// The journal in the database is not the one the vault wrote.
    #[error(
        "[VLT-E029] journal du coffre rompu : {0} ; voir docs/exploitation/coffre-fort.md, « Journal rompu »"
    )]
    JournalBroken(String),
    /// No client with this identifier.
    #[error("[VLT-E031] aucun pair {0}")]
    NoPeer(String),
    /// A certificate of the vault cannot be issued, or its file written.
    #[error("[VLT-E032] certificat du coffre : {0}")]
    Certificate(String),
    /// An agent asks for an SSH certificate, and nobody said from which
    /// addresses it opens its sessions.
    #[error(
        "[VLT-E033] adresses de cet agent inconnues du coffre, donc aucun certificat SSH pour \
         lui : ostena vault peer addresses"
    )]
    NoAddress,
    /// The target of a rotation, its server or its answer.
    #[error("[VLT-E034] cible de la rotation : {0}")]
    Target(String),
    /// The password of this account is not one that a person may see, or
    /// the vault could not change it afterwards.
    #[error("[VLT-E035] le coffre n'admet pas la consultation de ce mot de passe")]
    NotShown,
    /// A step of the replacement of the SSH authority would cut an access.
    #[error("[VLT-E036] autorité SSH : {0}")]
    AccessAtRisk(String),
}

impl VaultError {
    /// The stable code, e.g. `VLT-E001`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Sealed => "VLT-E001",
            Self::UnknownPeer => "VLT-E002",
            Self::WrongGroup => "VLT-E003",
            Self::WrongBinding => "VLT-E004",
            Self::NoSecret => "VLT-E005",
            Self::Limit(_) => "VLT-E006",
            Self::Spent(_) => "VLT-E007",
            Self::Grant(e) => e.code(),
            Self::Altered(_) => "VLT-E009",
            Self::Rotating(_) => "VLT-E010",
            Self::Token => "VLT-E011",
            Self::Database(_) => "VLT-E013",
            Self::Server(_) => "VLT-E014",
            Self::Schema(_) => "VLT-E015",
            Self::Roles(_) => "VLT-E016",
            Self::NotInitialised => "VLT-E017",
            Self::AlreadyInitialised(_) => "VLT-E018",
            Self::Share(_) => "VLT-E019",
            Self::WrongShares => "VLT-E020",
            Self::Invalid(_) => "VLT-E021",
            Self::NotFound(_) => "VLT-E022",
            Self::Duplicate => "VLT-E023",
            Self::Control(_) => "VLT-E025",
            Self::Startup(_) => "VLT-E026",
            Self::Crypto(_) => "VLT-E027",
            Self::Journal(_) => "VLT-E028",
            Self::JournalBroken(_) => "VLT-E029",
            Self::NoPeer(_) => "VLT-E031",
            Self::Certificate(_) => "VLT-E032",
            Self::NoAddress => "VLT-E033",
            Self::Target(_) => "VLT-E034",
            Self::NotShown => "VLT-E035",
            Self::AccessAtRisk(_) => "VLT-E036",
        }
    }
}

impl From<sqlx::Error> for VaultError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e.to_string())
    }
}

/// A failure to encrypt; a failure to decrypt is an [`VaultError::Altered`]
/// that names what is altered.
impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_starts_with_the_code() {
        let samples = [
            VaultError::Sealed,
            VaultError::WrongGroup,
            VaultError::WrongBinding,
            VaultError::NoSecret,
            VaultError::Limit("x"),
            VaultError::Spent("x"),
            VaultError::Grant(ostena_grant::GrantError::BadSignature),
            VaultError::Altered("x".into()),
            VaultError::Database("x".into()),
            VaultError::Server("x".into()),
            VaultError::Schema("x".into()),
            VaultError::Roles("x".into()),
            VaultError::NotInitialised,
            VaultError::AlreadyInitialised(""),
            VaultError::Share("x"),
            VaultError::WrongShares,
            VaultError::Invalid("x".into()),
            VaultError::NotFound("x".into()),
            VaultError::Duplicate,
            VaultError::Control("x".into()),
            VaultError::Startup("x".into()),
            VaultError::Crypto(CryptoError::Random),
            VaultError::Journal("x".into()),
            VaultError::JournalBroken("x".into()),
            VaultError::UnknownPeer,
            VaultError::Token,
            VaultError::NoPeer("x".into()),
            VaultError::Certificate("x".into()),
            VaultError::NoAddress,
            VaultError::Rotating("x"),
            VaultError::Target("x".into()),
            VaultError::NotShown,
            VaultError::AccessAtRisk("x".into()),
        ];
        let codes: std::collections::BTreeSet<_> = samples.iter().map(VaultError::code).collect();
        assert_eq!(codes.len(), samples.len());
        for e in samples {
            assert!(e.to_string().starts_with(&format!("[{}]", e.code())), "{e}");
        }
    }
}
