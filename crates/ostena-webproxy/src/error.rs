//! Codes and refusals of the proxy (ADR-0030, section 8).

use std::fmt;

use hyper::StatusCode;

/// Stable refusal codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// `WPX-E001`: public host unknown to the session.
    UnknownHost,
    /// `WPX-E002`: request from an origin outside the session.
    ForeignOrigin,
    /// `WPX-E003`: method refused by the read-only mode.
    ReadOnly,
    /// `WPX-E004`: redirect or response URL outside the allowed origins.
    RedirectDenied,
    /// `WPX-E005`: destination refused by the scope control.
    Scope,
    /// `WPX-E006`: the application cannot be reached in time.
    Connect,
    /// `WPX-E007`: certificate of the application refused.
    Certificate,
    /// `WPX-E008`: invalid or late response of the application.
    Upstream,
    /// `WPX-E009`: WebSocket refused.
    WebSocket,
    /// `WPX-E010`: invalid session description.
    InvalidSpec,
    /// `WPX-E011`: malformed request.
    BadRequest,
    /// `WPX-E012`: path outside the allowed paths of the application.
    PathDenied,
    /// `WPX-E013`: upload refused (no upload function).
    UploadDenied,
    /// `WPX-E014`: download refused (no download function).
    DownloadDenied,
    /// `WPX-E015`: the login form of the application refused the account
    /// (PR 7b2).
    Login,
    /// `WPX-E016`: the login page is not the form expected; the secret was
    /// not sent (amendment of 2026-12-23).
    LoginPage,
    /// `WPX-E017`: login suspended after a recent refusal of the account;
    /// the secret was not sent.
    LoginSuspended,
    /// `WPX-E018`: file above the limit of the right, or whose size cannot
    /// be measured under such a limit.
    FileTooLarge,
    /// `WPX-E019`: file whose transfer did not end, in an isolated browser.
    FileCut,
    /// `WPX-E020`: Ostena did not answer for the person, or the answer cannot
    /// be taken to the application (ADR-0047).
    Assertion,
}

impl Code {
    /// The stable text of the code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownHost => "WPX-E001",
            Self::ForeignOrigin => "WPX-E002",
            Self::ReadOnly => "WPX-E003",
            Self::RedirectDenied => "WPX-E004",
            Self::Scope => "WPX-E005",
            Self::Connect => "WPX-E006",
            Self::Certificate => "WPX-E007",
            Self::Upstream => "WPX-E008",
            Self::WebSocket => "WPX-E009",
            Self::InvalidSpec => "WPX-E010",
            Self::BadRequest => "WPX-E011",
            Self::PathDenied => "WPX-E012",
            Self::UploadDenied => "WPX-E013",
            Self::DownloadDenied => "WPX-E014",
            Self::Login => "WPX-E015",
            Self::LoginPage => "WPX-E016",
            Self::LoginSuspended => "WPX-E017",
            Self::FileTooLarge => "WPX-E018",
            Self::FileCut => "WPX-E019",
            Self::Assertion => "WPX-E020",
        }
    }

    /// The status answered to the browser.
    pub fn status(self) -> StatusCode {
        match self {
            Self::UnknownHost => StatusCode::MISDIRECTED_REQUEST,
            Self::ForeignOrigin
            | Self::ReadOnly
            | Self::WebSocket
            | Self::PathDenied
            | Self::UploadDenied
            | Self::DownloadDenied => StatusCode::FORBIDDEN,
            Self::RedirectDenied
            | Self::Scope
            | Self::Connect
            | Self::Certificate
            | Self::Upstream
            | Self::Login
            | Self::LoginPage
            | Self::LoginSuspended
            | Self::FileCut
            | Self::Assertion => StatusCode::BAD_GATEWAY,
            Self::InvalidSpec => StatusCode::INTERNAL_SERVER_ERROR,
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::FileTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused request: its code and a French reason for the logs (never a
/// header value or a body).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {reason}")]
pub struct Denial {
    /// Stable code.
    pub code: Code,
    /// Why, in French.
    pub reason: String,
    /// The scope code (`SCP-E…`) when [`Code::Scope`].
    pub scope_code: Option<&'static str>,
}

impl Denial {
    pub(crate) fn new(code: Code, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            scope_code: None,
        }
    }
}

/// An invalid [`crate::SessionSpec`] (`WPX-E010`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[WPX-E010] session web invalide : {0}")]
pub struct SpecError(pub String);
