//! Messages of the requirements (`/api/v1/admin/requirements`; ADR-0068):
//! how many people answer a request, whether it gives a ticket number, and
//! whether a supervisor must watch the session; for everything, for a
//! destination or for a group of accounts.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parser is fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::approval::MAX_APPROVALS;
use super::login::is_uuid;
use super::web::{MAX_BODY, WireError};

/// A destination or a group of accounts that a requirement applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredOn {
    /// UUID.
    pub id: String,
    /// The name to read.
    pub display_name: String,
}

/// What applies to everything, to a destination or to a group of accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementItem {
    /// The destination, if it applies to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<RequiredOn>,
    /// The group of accounts, if it applies to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_group: Option<RequiredOn>,
    /// How many people must approve a request, 1 or 2.
    pub approvals: u8,
    /// Whether a request gives a ticket number.
    pub ticket: bool,
    /// Whether a supervisor must watch the sessions.
    pub supervised: bool,
}

/// `GET /api/v1/admin/requirements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementList {
    /// Those of the page: everything, then by name.
    pub requirements: Vec<RequirementItem>,
    /// How many match.
    pub total: u32,
}

/// `POST /api/v1/admin/requirements`: what applies from now on to one
/// scope, in place of what did. Neither a destination nor a group: to
/// everything. One approval, no ticket and no supervisor: nothing more
/// than usual, the requirement goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementChange {
    /// UUID of a destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// UUID of a group of accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_group: Option<String>,
    /// How many people must approve a request, 1 or 2.
    pub approvals: u8,
    /// Whether a request gives a ticket number.
    pub ticket: bool,
    /// Whether a supervisor must watch the sessions.
    pub supervised: bool,
}

impl RequirementChange {
    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let change: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        if change.resource.as_deref().is_some_and(|id| !is_uuid(id)) {
            return Err(WireError::Field("resource", "UUID attendu"));
        }
        if change
            .account_group
            .as_deref()
            .is_some_and(|id| !is_uuid(id) || change.resource.is_some())
        {
            return Err(WireError::Field(
                "account_group",
                "UUID attendu, sans destination",
            ));
        }
        if !(1..=MAX_APPROVALS).contains(&change.approvals) {
            return Err(WireError::Field("approvals", "1 ou 2 attendu"));
        }
        Ok(change)
    }
}

/// The parser of this module, on arbitrary bytes (fuzzing).
pub fn fuzz(data: &[u8]) {
    let _ = RequirementChange::parse(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_has_one_scope_and_known_numbers() {
        const ID: &str = "6f1d3c0e-2b7a-4c58-9d41-0a5e8f7b2c13";
        let body = |scope: &str, approvals: u8| {
            format!(r#"{{{scope}"approvals":{approvals},"ticket":false,"supervised":true}}"#)
        };
        let resource = format!(r#""resource":"{ID}","#);
        let group = format!(r#""account_group":"{ID}","#);
        for good in ["", &resource, &group] {
            assert!(RequirementChange::parse(body(good, 2).as_bytes()).is_ok());
        }
        for bad in [
            body("", 0),
            body("", 3),
            body(&format!("{resource}{group}"), 1),
            body(r#""resource":"srv","#, 1),
            body(r#""x":1,"#, 1),
        ] {
            assert!(RequirementChange::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
