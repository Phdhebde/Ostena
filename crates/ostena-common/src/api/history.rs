//! Messages of `ostena audit access-at` (ADR-0040): who had access to what
//! at a past instant.
//!
//! The question ([`AccessAtRequest`], `POST /v1/audit/access-at`) is signed
//! by the key of the login session of a user of the audit role, under its
//! own domain. The answer ([`AccessAt`]) is a JSON document, also what
//! `--json` prints.
//!
//! Strict JSON, as the rest of the login API; the question is fuzzed with
//! it (`login_messages`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::login::{LogoutRequest, WireError, is_account, is_username, parse_json};

/// Path of the question.
pub const ACCESS_AT_PATH: &str = "/v1/audit/access-at";
/// Version of the answer, in its field `format`.
pub const ACCESS_AT_FORMAT: &str = "ostena-access-at/1";
/// Most accesses in an answer; `total` gives how many there were.
pub const MAX_ACCESSES_AT: usize = 10_000;
/// Largest answer, bytes; beyond, the core refuses it (`AUTH-E011`).
pub const MAX_ACCESS_AT: usize = 32 * 1024 * 1024;

/// What is asked: a person, a resource (or one of its accounts), or both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessQuestion {
    /// The instant, Unix seconds.
    pub at: u64,
    /// The login name of the person ([`is_username`]): what they had access
    /// to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The resource: who had access to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// One account of the resource, instead of all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Also the accesses a rule named but did not give: refused by a rule,
    /// out of its window, disabled user, protocol not served.
    #[serde(default)]
    pub refused: bool,
}

/// Client → core: `POST /v1/audit/access-at`. Reserved to the audit role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAtRequest {
    /// [`PROTOCOL`](super::login::PROTOCOL).
    pub protocol: u16,
    /// The login session of the auditor.
    pub login_session: String,
    /// The certificate of that session (OpenSSH line).
    pub certificate: String,
    /// When the request was signed, Unix seconds.
    pub issued_at: u64,
    /// What is asked.
    pub question: AccessQuestion,
    /// ECDSA P-256 / SHA-256 signature `r ‖ s` (64 bytes, base64url) of
    /// [`access_at_message`].
    pub signature: String,
}

/// Domain separation of the signature of an [`AccessAtRequest`].
const ACCESS_AT_DOMAIN: &[u8] = b"ostena-audit-access-at-v1\0";

/// The bytes signed by an [`AccessAtRequest`]: the domain, the session, the
/// time, then every field of the question; a name is preceded by a marker
/// byte and its length.
pub fn access_at_message(
    login_session: &str,
    issued_at: u64,
    question: &AccessQuestion,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ACCESS_AT_DOMAIN);
    out.extend_from_slice(login_session.as_bytes());
    out.extend_from_slice(&issued_at.to_be_bytes());
    out.extend_from_slice(&question.at.to_be_bytes());
    out.push(u8::from(question.refused));
    for name in [&question.user, &question.resource, &question.account] {
        match name {
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&(n.len() as u64).to_be_bytes());
                out.extend_from_slice(n.as_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

/// Whether `s` may be the name of a resource.
pub fn is_resource(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

impl AccessQuestion {
    /// Checks the question.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        if self.at > i64::MAX as u64 / 1000 {
            return Err(WireError::Field("at", "instant Unix en secondes"));
        }
        if self.user.is_none() && self.resource.is_none() {
            return Err(WireError::Field("user", "une personne ou une ressource"));
        }
        if self.user.as_deref().is_some_and(|u| !is_username(u)) {
            return Err(WireError::Field(
                "user",
                "identifiant en minuscules attendu",
            ));
        }
        if self.resource.as_deref().is_some_and(|r| !is_resource(r)) {
            return Err(WireError::Field("resource", "nom de ressource attendu"));
        }
        if let Some(account) = &self.account {
            if self.resource.is_none() {
                return Err(WireError::Field("account", "sans ressource"));
            }
            if !is_account(account) {
                return Err(WireError::Field("account", "nom de compte attendu"));
            }
        }
        Ok(())
    }
}

impl AccessAtRequest {
    /// The fields shared with a signed [`LogoutRequest`], to check the
    /// session and the signature the same way.
    pub fn signed_part(&self) -> LogoutRequest {
        LogoutRequest {
            protocol: self.protocol,
            login_session: self.login_session.clone(),
            certificate: self.certificate.clone(),
            issued_at: self.issued_at,
            signature: self.signature.clone(),
        }
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        LogoutRequest::parse(
            &serde_json::to_vec(&request.signed_part())
                .map_err(|e| WireError::Json(e.to_string()))?,
        )?;
        request.question.check()?;
        Ok(request)
    }
}

/// Whether something existed at the instant, and was enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateAt {
    /// It did not exist yet.
    Absent,
    /// It existed and was enabled.
    Active,
    /// It existed and was disabled.
    Disabled,
}

/// The person asked about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonAt {
    /// UUID.
    pub id: String,
    /// Login name, today.
    pub name: String,
    /// At the instant.
    pub state: StateAt,
    /// Groups of users at the instant.
    pub groups: Vec<String>,
    /// Administration roles at the instant.
    pub roles: Vec<String>,
}

/// The resource asked about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAt {
    /// UUID.
    pub id: String,
    /// Name.
    pub name: String,
    /// At the instant.
    pub state: StateAt,
    /// Its time zone at the instant.
    pub time_zone: Option<String>,
}

/// The approved access request a rule comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAt {
    /// UUID.
    pub id: String,
    /// Who approved it.
    pub approvers: Vec<String>,
}

/// A rule or a right named by an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAt {
    /// `right` or `rule`.
    pub kind: String,
    /// `user:<name>` or `group:<name>`.
    pub subject: String,
    /// `<account>@<resource>` or `group:<name>`.
    pub target: String,
    /// `allow`, `deny` or `deny_functions`.
    pub effect: String,
    /// Unix seconds.
    pub valid_from: i64,
    /// Unix seconds; absent: no end.
    pub valid_until: Option<i64>,
    /// The recurring window, by name.
    pub schedule: Option<String>,
    /// The network of origin, by name (ADR-0064).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Who created it.
    pub created_by: String,
    /// Unix seconds, when it was revoked since.
    pub revoked_at: Option<i64>,
    /// The access request approved, for the rule of an approval.
    pub request: Option<RequestAt>,
    /// The emergency access that created it (ADR-0039).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency: Option<String>,
}

/// One access: a person, an account and a protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryAt {
    /// UUID of the person.
    pub user_id: String,
    /// Login name, today.
    pub user: String,
    /// Resource.
    pub resource: String,
    /// Account.
    pub account: String,
    /// `ssh`, `rdp`, `vnc` or `web`.
    pub protocol: String,
    /// Whether the access was open.
    pub allowed: bool,
    /// Why it was not, e.g. `POL-E002`.
    pub code: Option<String>,
    /// The rule or right in cause, in `rules`.
    pub rule: Option<String>,
    /// Functions given.
    pub functions: Vec<String>,
    /// Longest session that could start then.
    pub max_session_secs: Option<u32>,
    /// Largest file transferred, MiB.
    pub max_file_mib: Option<u16>,
    /// End of the recurring window open then.
    pub window_until: Option<u64>,
    /// The rule that took functions away, in `rules`.
    pub restricted_by: Option<String>,
    /// Approvals a request for this account required then.
    pub approvals_required: u8,
    /// Whether it required a ticket number.
    pub ticket_required: bool,
}

/// Core → client: the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessAt {
    /// [`ACCESS_AT_FORMAT`].
    pub format: String,
    /// Unix seconds.
    pub generated_at: u64,
    /// What was asked.
    pub question: AccessQuestion,
    /// Since when the core knows its history, Unix seconds.
    pub known_since: u64,
    /// Whether the instant is in the known history. `false`: the core does
    /// not know, and everything below is empty.
    pub known: bool,
    /// The last time an account was erased, when it was after the instant:
    /// people may be missing from the answer.
    pub erased_since: Option<u64>,
    /// The person asked about.
    pub user: Option<PersonAt>,
    /// The resource asked about.
    pub resource: Option<ResourceAt>,
    /// The accesses, by resource, account, person and protocol.
    pub entries: Vec<EntryAt>,
    /// How many there were, before [`MAX_ACCESSES_AT`].
    pub total: u64,
    /// Whether `entries` was cut.
    pub truncated: bool,
    /// The rules and rights named, by UUID.
    pub rules: BTreeMap<String, RuleAt>,
}

/// Part of the fuzzing entry point of the login messages.
pub(super) fn fuzz(data: &[u8]) {
    if let Ok(r) = AccessAtRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| AccessAtRequest::parse(&b).ok()),
            Some(r),
            "access-at request does not round-trip"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test helpers")]

    use proptest::prelude::*;

    use super::*;

    const LOGIN: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

    fn question() -> AccessQuestion {
        AccessQuestion {
            at: 1_700_000_000,
            user: Some("corp/jdupont".into()),
            resource: Some("srv-lab01".into()),
            account: Some("root".into()),
            refused: false,
        }
    }

    fn request(question: AccessQuestion) -> AccessAtRequest {
        AccessAtRequest {
            protocol: 1,
            login_session: LOGIN.into(),
            certificate: "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA".into(),
            issued_at: 1_800_000_000,
            question,
            signature: "A".repeat(86),
        }
    }

    fn parse(r: &AccessAtRequest) -> Result<AccessAtRequest, WireError> {
        AccessAtRequest::parse(&serde_json::to_vec(r).unwrap())
    }

    #[test]
    fn questions_are_checked() {
        let good = request(question());
        assert_eq!(parse(&good).unwrap(), good);
        let field = |change: &dyn Fn(&mut AccessQuestion)| {
            let mut q = question();
            change(&mut q);
            match parse(&request(q)) {
                Err(WireError::Field(name, _)) => name,
                other => panic!("field expected: {other:?}"),
            }
        };
        assert_eq!(field(&|q| q.at = u64::MAX), "at");
        assert_eq!(field(&|q| q.user = Some("Jean".into())), "user");
        assert_eq!(field(&|q| q.resource = Some("a b".into())), "resource");
        assert_eq!(field(&|q| q.account = Some(" root".into())), "account");
        assert_eq!(field(&|q| q.resource = None), "account");
        assert_eq!(
            field(&|q| (q.user, q.resource, q.account) = (None, None, None)),
            "user"
        );
        let mut short = good;
        short.signature.pop();
        assert!(parse(&short).is_err());
    }

    #[test]
    fn every_field_of_the_question_is_signed() {
        let changes: [&dyn Fn(&mut AccessQuestion); 6] = [
            &|_| {},
            &|q| q.at += 1,
            &|q| q.refused = true,
            &|q| q.user = None,
            &|q| q.account = None,
            // The same letters, cut elsewhere.
            &|q| {
                q.resource = Some("srv-lab01r".into());
                q.account = Some("oot".into());
            },
        ];
        let messages: std::collections::BTreeSet<Vec<u8>> = changes
            .iter()
            .map(|change| {
                let mut q = question();
                change(&mut q);
                access_at_message(LOGIN, 1, &q)
            })
            .collect();
        assert_eq!(messages.len(), changes.len());
        assert!(messages.iter().all(|m| m.starts_with(ACCESS_AT_DOMAIN)));
    }

    proptest! {
        #[test]
        fn requests_round_trip(
            at in 0u64..=9_223_372_036_854_775,
            user in proptest::option::of("[a-z0-9][a-z0-9._-]{0,63}"),
            resource in "[a-z0-9][a-z0-9.-]{0,62}",
            account in proptest::option::of("[A-Za-z0-9\\\\$_-]{1,64}"),
            refused: bool,
        ) {
            let r = request(AccessQuestion {
                at, user, resource: Some(resource), account, refused,
            });
            prop_assert_eq!(parse(&r).unwrap(), r);
        }

        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            fuzz(&data);
        }
    }
}
