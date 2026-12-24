//! Errors of the relay and of the transfer of the keys, each with a stable
//! code.

/// Codes are stable: never renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairError {
    /// The relay cannot start: certificate, key, account.
    #[error("[PAIR-E001] démarrage du relais impossible : {0}")]
    Startup(String),
    /// A listener (TCP or Unix socket) cannot be opened.
    #[error("[PAIR-E002] écoute impossible : {0}")]
    Listen(String),
    /// The local relay does not answer on its status socket.
    #[error("[PAIR-E003] relais local injoignable : {0}")]
    Status(String),
    /// A request, or an envelope of keys, is not what is expected.
    #[error("[PAIR-E004] transfert des clés refusé : {0}")]
    Keys(String),
    /// The other node could not be told that it is left behind.
    #[error("[PAIR-E005] autre nœud non prévenu qu'il est laissé en arrière : {0}")]
    Mark(String),
}

impl PairError {
    /// The stable code, e.g. `PAIR-E001`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Startup(_) => "PAIR-E001",
            Self::Listen(_) => "PAIR-E002",
            Self::Status(_) => "PAIR-E003",
            Self::Keys(_) => "PAIR-E004",
            Self::Mark(_) => "PAIR-E005",
        }
    }
}
