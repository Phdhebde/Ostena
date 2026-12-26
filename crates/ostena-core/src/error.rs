//! Core errors, each with a stable code (ADR-0011).

/// Why the core cannot start or an operation failed. Codes are stable: never
/// renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    /// The database cannot be reached or a query failed.
    #[error("[CORE-E001] base PostgreSQL injoignable ou requête en échec : {0}")]
    Database(String),
    /// The server is older than PostgreSQL 16.
    #[error("[CORE-E002] PostgreSQL {0} trop ancien : version 16 ou ultérieure requise")]
    ServerVersion(i32),
    /// In production, the server did not authenticate the core by `peer`.
    #[error(
        "[CORE-E003] PostgreSQL a authentifié le core par « {0} » : seule l'authentification \
         peer sur le socket Unix est acceptée en production (pg_hba.conf : local … peer)"
    )]
    NotPeer(String),
    /// Applying the embedded migrations failed.
    #[error("[CORE-E004] migration du schéma en échec : {0}")]
    Migration(String),
    /// The schema is not the one this binary expects.
    #[error("[CORE-E005] schéma de la base différent de celui du binaire : {0}")]
    Schema(String),
    /// A key or certificate of the core cannot be loaded.
    #[error("[CORE-E006] clé ou certificat du core inutilisable : {0}")]
    Keys(String),
    /// A listener or the runtime cannot start.
    #[error("[CORE-E007] démarrage du core impossible : {0}")]
    Startup(String),
    /// Variables of the environment that would reach the database server.
    #[error(
        "[CORE-E008] variable(s) d'environnement {0} définie(s) : elles atteindraient le serveur \
         PostgreSQL sans passer par la configuration ; retirez-les de l'environnement du service"
    )]
    Environment(String),
    /// An agent, a group or a token is unknown.
    #[error("[CORE-E009] {0} inconnu")]
    NotFound(String),
    /// An audit record or head cannot be written: the operation it audits
    /// is refused, unless it only reduces privileges (ADR-0012).
    #[error("[CORE-E010] écriture dans la chaîne d'audit impossible : {0}")]
    AuditWrite(String),
    /// The audit chain in the database is not consistent: the core stops
    /// signing heads and refuses to start (ADR-0012).
    #[error(
        "[CORE-E011] chaîne d'audit incohérente : {0} ; voir la procédure de rupture \
         (docs/exploitation/audit-verification.md)"
    )]
    AuditChain(String),
    /// An administration request is refused: invalid value, or a rule of
    /// the inventory (ADR-0014).
    #[error("[CORE-E012] demande refusée : {0}")]
    Invalid(String),
    /// A name already taken: the same code, told apart for the portal,
    /// which names the field.
    #[error("[CORE-E012] demande refusée : {0} existe déjà")]
    Exists(String),
    /// The roles of the database are missing or wrongly assigned: a login
    /// role cannot take its group role, or the service role owns the
    /// schema (ADR-0011, separate roles).
    #[error(
        "[CORE-E013] rôles de la base absents ou mal attribués : {0} ; voir `ostena core db \
         init` (docs/exploitation/core-installation.md)"
    )]
    Roles(String),
    /// In production, the login roles weaken the separation: the service
    /// role is a superuser, may take the owner role or create roles, or is
    /// also the migration role (ADR-0011). Tolerated and logged in
    /// development only.
    #[error(
        "[CORE-E014] séparation des rôles de la base affaiblie, refusée en production : {0} ; \
         voir docs/exploitation/core-installation.md"
    )]
    RolesWeak(String),
    /// An identity source cannot be read: no server answers, its TLS or
    /// its service account is refused, a search fails (ADR-0021). The
    /// message starts with the `IDN-` code of the cause.
    #[error("[CORE-E015] source d'identités inutilisable : {0}")]
    Directory(String),
    /// This core may not be active: its database belongs to a pair and what
    /// it acknowledges would not be safe, or another core is active
    /// (ADR-0041).
    #[error("[CORE-E016] activation du core refusée : {0}")]
    NotActive(String),
    /// The access policy cannot be compiled or installed, or a rule of the
    /// separate administration roles is broken (ADR-0022): the code is the
    /// one of the decision point (`POL-E004` to `POL-E006`).
    #[error("[{code}] {message}")]
    Policy {
        /// Stable code of the decision point.
        code: &'static str,
        /// Explanation.
        message: String,
    },
}

impl CoreError {
    /// The stable code, e.g. `CORE-E003`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Database(_) => "CORE-E001",
            Self::ServerVersion(_) => "CORE-E002",
            Self::NotPeer(_) => "CORE-E003",
            Self::Migration(_) => "CORE-E004",
            Self::Schema(_) => "CORE-E005",
            Self::Keys(_) => "CORE-E006",
            Self::Startup(_) => "CORE-E007",
            Self::Environment(_) => "CORE-E008",
            Self::NotFound(_) => "CORE-E009",
            Self::AuditWrite(_) => "CORE-E010",
            Self::AuditChain(_) => "CORE-E011",
            Self::Invalid(_) | Self::Exists(_) => "CORE-E012",
            Self::Roles(_) => "CORE-E013",
            Self::RolesWeak(_) => "CORE-E014",
            Self::Directory(_) => "CORE-E015",
            Self::NotActive(_) => "CORE-E016",
            Self::Policy { code, .. } => code,
        }
    }
}

impl From<ostena_policy::PolicyError> for CoreError {
    fn from(e: ostena_policy::PolicyError) -> Self {
        Self::Policy {
            code: e.code().as_str(),
            message: e.to_string(),
        }
    }
}

impl From<sqlx::Error> for CoreError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_starts_with_code() {
        let samples = [
            CoreError::Database("x".into()),
            CoreError::ServerVersion(150_000),
            CoreError::NotPeer("scram-sha-256".into()),
            CoreError::Migration("x".into()),
            CoreError::Schema("x".into()),
            CoreError::Keys("x".into()),
            CoreError::Startup("x".into()),
            CoreError::Environment("PGOPTIONS".into()),
            CoreError::NotFound("agent".into()),
            CoreError::AuditWrite("x".into()),
            CoreError::AuditChain("x".into()),
            CoreError::Invalid("x".into()),
            CoreError::Roles("x".into()),
            CoreError::RolesWeak("x".into()),
            CoreError::Directory("x".into()),
            CoreError::NotActive("x".into()),
        ];
        for (i, e) in samples.iter().enumerate() {
            let code = format!("CORE-E{:03}", i + 1);
            assert_eq!(e.code(), code);
            assert!(e.to_string().starts_with(&format!("[{code}]")), "{e}");
        }
        let taken = CoreError::Exists("ce compte".into());
        assert_eq!(taken.code(), "CORE-E012");
        assert_eq!(
            taken.to_string(),
            "[CORE-E012] demande refusée : ce compte existe déjà"
        );
        let policy = CoreError::from(ostena_policy::PolicyError::Stale {
            installed: 2,
            offered: 1,
        });
        assert_eq!(policy.code(), "POL-E005");
        assert!(policy.to_string().starts_with("[POL-E005]"), "{policy}");
    }
}
