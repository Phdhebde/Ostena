//! Messages of the discovery (`/api/v1/admin/discovery`; ADR-0067): the
//! machines and the privileged accounts read in a directory, to choose the
//! destinations among them.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::listing::Part;
use super::web::{MAX_BODY, WireError};

/// Whether `name` may be the one of a source.
fn is_source(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `POST /api/v1/admin/discovery`: a directory to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryRequest {
    /// The name of the source.
    pub source: String,
}

impl DiscoveryRequest {
    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let request: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        if is_source(&request.source) {
            Ok(request)
        } else {
            Err(WireError::Field("source", "nom d'une source attendu"))
        }
    }
}

/// What a machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineKind {
    /// A Windows server.
    Server,
    /// A Windows workstation.
    Workstation,
    /// A domain controller.
    Controller,
    /// Anything else, Linux above all, or what says nothing of its system.
    Other,
}

impl MachineKind {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "server" => Self::Server,
            "workstation" => Self::Workstation,
            "controller" => Self::Controller,
            "other" => Self::Other,
            _ => return None,
        })
    }
}

/// `GET /api/v1/admin/discovery/machines`: which ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachinesQuery {
    /// The source read.
    pub source: String,
    /// Which page; the search looks at the names, the system and the place.
    pub part: Part,
    /// Of this kind only.
    pub kind: Option<MachineKind>,
    /// Those that are a destination already, or those that are not.
    pub known: Option<bool>,
}

impl MachinesQuery {
    /// Reads `source`, `kind`, `known` (`yes` or `no`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [source, kind, known]) = Part::parse(query, ["source", "kind", "known"])?;
        Ok(Self {
            source: source
                .filter(|s| is_source(s))
                .ok_or(WireError::Field("source", "nom d'une source attendu"))?,
            part,
            kind: (kind.as_deref())
                .map(|k| {
                    MachineKind::parse(k).ok_or(WireError::Field(
                        "kind",
                        "server, workstation, controller ou other attendu",
                    ))
                })
                .transpose()?,
            known: match known.as_deref() {
                None => None,
                Some("yes") => Some(true),
                Some("no") => Some(false),
                Some(_) => return Err(WireError::Field("known", "yes ou no attendu")),
            },
        })
    }
}

/// A machine of a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredMachine {
    /// Its short name.
    pub name: String,
    /// Its DNS name.
    pub host: String,
    /// What it is.
    pub kind: MachineKind,
    /// Its system, as it says itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Where it is in the directory, from the top.
    pub place: String,
    /// When the directory last saw it, Unix seconds, to about two weeks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<u64>,
    /// The name of the destination that leads to it already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

/// `GET /api/v1/admin/discovery/machines`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineList {
    /// Those of the page, by name.
    pub machines: Vec<DiscoveredMachine>,
    /// How many match.
    pub total: u32,
}

/// An account that administers a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredAccount {
    /// Its name as a destination takes it (`login@domain`).
    pub account: String,
    /// The name to read.
    pub display_name: String,
    /// The groups it is directly in, 8 at most.
    pub groups: Vec<String>,
    /// Its last sign-in, Unix seconds, to about two weeks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<u64>,
    /// When its password was changed, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_changed_at: Option<u64>,
    /// Whether its password never expires.
    pub never_expires: bool,
    /// How many destinations it opens.
    pub destinations: u32,
}

/// What was read of a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryReading {
    /// When, Unix seconds.
    pub read_at: u64,
    /// How many machines.
    pub machines: u32,
    /// How many of them are a destination already.
    pub known: u32,
    /// Entries left aside: no usable name.
    pub skipped: u32,
    /// The accounts that administer it, by name, the first 500.
    pub accounts: Vec<DiscoveredAccount>,
}

/// A directory of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverySource {
    /// Its name.
    pub name: String,
    /// Whether its machines can be read: not those of an `OpenLDAP`.
    pub readable: bool,
    /// The last reading, kept half an hour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading: Option<DiscoveryReading>,
}

/// `GET /api/v1/admin/discovery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverySources {
    /// The directories, by order of the configuration.
    pub sources: Vec<DiscoverySource>,
}

/// Every parser of this module, on arbitrary bytes (fuzzing).
pub fn fuzz(data: &[u8]) {
    let _ = DiscoveryRequest::parse(data);
    let _ = MachinesQuery::parse(std::str::from_utf8(data).ok());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_names_its_source() {
        let q = MachinesQuery::parse(Some("source=corp&kind=server&known=no&q=web&limit=50"));
        let q = q.unwrap();
        assert_eq!(
            (q.source.as_str(), q.kind, q.known, q.part.limit),
            ("corp", Some(MachineKind::Server), Some(false), 50)
        );
        for bad in [
            "",
            "source=",
            "source=A",
            "source=a&kind=x",
            "source=a&known=1",
        ] {
            assert!(MachinesQuery::parse(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_request_is_strict() {
        assert!(DiscoveryRequest::parse(br#"{"source":"corp"}"#).is_ok());
        assert!(DiscoveryRequest::parse(br#"{"source":"corp","x":1}"#).is_err());
        assert!(DiscoveryRequest::parse(br#"{"source":"../corp"}"#).is_err());
    }
}
