//! Messages of the administration of the people (`/api/v1/admin/users`,
//! `/api/v1/admin/user-groups`, `/api/v1/invitation`; ADR-0052): the
//! accounts, their administration roles, their groups, and the link by
//! which a person chooses their password.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::administration::{self, AdminGrant};
use super::listing::Part;
use super::login::{is_username, is_uuid, secret_from_string, secret_len, secret_to_string};
use super::portal::{Protocol, is_display_name};
use super::web::{self, MAX_BODY, MAX_REASON, Role, WireError, is_clean_text};
use crate::secret::SecretString;

/// Days without a login after which an active account is inactive.
pub const INACTIVE_DAYS: u32 = 90;
/// Most groups of a person.
pub const MAX_LISTED_GROUPS: usize = 500;
/// Largest answer of these routes.
pub const MAX_PEOPLE_BODY: usize = 1024 * 1024;
/// Most groups a new person joins at once.
pub const MAX_NEW_GROUPS: usize = 20;
/// Characters of an invitation token: 256 bits in base64url.
pub const TOKEN_CHARS: usize = 43;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

// The reference is the signature serde asks for.
#[expect(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// Which people a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeopleFilter {
    /// Everyone.
    #[default]
    All,
    /// Those with an administration role.
    Roles,
    /// Those whose invitation is open.
    Invited,
    /// Those whose invitation is over, unused.
    Expired,
    /// Those who may log in, and have not for [`INACTIVE_DAYS`].
    Inactive,
    /// The disabled accounts.
    Disabled,
}

/// The query of `GET /api/v1/admin/users`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeopleQuery {
    /// Which page; the search looks at the names and at the groups.
    pub part: Part,
    /// Which people.
    pub filter: PeopleFilter,
}

impl PeopleQuery {
    /// Reads `state` (`roles`, `invited`, `expired`, `inactive` or
    /// `disabled`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [state]) = Part::parse(query, ["state"])?;
        let filter = match state.as_deref() {
            None => PeopleFilter::All,
            Some("roles") => PeopleFilter::Roles,
            Some("invited") => PeopleFilter::Invited,
            Some("expired") => PeopleFilter::Expired,
            Some("inactive") => PeopleFilter::Inactive,
            Some("disabled") => PeopleFilter::Disabled,
            Some(_) => {
                return Err(WireError::Field(
                    "state",
                    "roles, invited, expired, inactive ou disabled attendu",
                ));
            }
        };
        Ok(Self { part, filter })
    }
}

/// The query of `GET /api/v1/admin/user-groups`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserGroupsQuery {
    /// Which page.
    pub part: Part,
    /// Only those whose members are chosen in Ostena.
    pub local: bool,
}

impl UserGroupsQuery {
    /// Reads `state` (`local`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [state]) = Part::parse(query, ["state"])?;
        match state.as_deref() {
            None | Some("local") => Ok(Self {
                part,
                local: state.is_some(),
            }),
            Some(_) => Err(WireError::Field("state", "local attendu")),
        }
    }
}

/// Whether an account may log in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PersonState {
    /// It may.
    Active,
    /// It may not; its rights are kept.
    Disabled,
}

/// One person of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonItem {
    /// UUID.
    pub id: String,
    /// Login name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// Identity source, absent for an account created in Ostena.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Active or disabled.
    pub state: PersonState,
    /// Administration roles in force, held whole or in part.
    pub roles: Vec<Role>,
    /// What they may administer; empty: nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub administration: Vec<AdminGrant>,
    /// The groups, as people read their names.
    pub groups: Vec<String>,
    /// Destinations this person may open or ask for, now.
    pub destinations: u32,
    /// The account of Ostena has a password and a TOTP secret; always true
    /// for an account of a source.
    pub ready: bool,
    /// End of the open invitation, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_until: Option<u64>,
    /// Start of the last login session, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<u64>,
}

/// Core → browser: `GET /api/v1/admin/users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonList {
    /// A page of them, by name to read.
    pub people: Vec<PersonItem>,
    /// How many match, on every page.
    pub total: u64,
    /// More people match, after these.
    pub truncated: bool,
}

/// A group of a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonGroup {
    /// UUID.
    pub id: String,
    /// Name to read.
    pub display_name: String,
    /// The identity source that put the person there, absent for a
    /// membership given in Ostena, the only one that can be taken back here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// An access of a person, as the policy decides it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonAccess {
    /// Name of the destination.
    pub resource: String,
    /// Its name to read, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Account on the destination.
    pub account: String,
    /// Protocols, sorted.
    pub protocols: Vec<Protocol>,
    /// The latest end, Unix seconds.
    pub valid_until: u64,
    /// Not open now: the person has to ask.
    pub on_request: bool,
}

/// Core → browser: `GET /api/v1/admin/users/{id}/accesses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonAccessList {
    /// A page of them, by destination.
    pub accesses: Vec<PersonAccess>,
    /// How many match, on every page.
    pub total: u64,
    /// More of them match, after these.
    pub truncated: bool,
}

/// How a person signs in. Nothing of the factors themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    /// When the password was chosen, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_set_at: Option<u64>,
    /// An authenticator application is paired.
    pub totp: bool,
    /// Security keys registered.
    pub security_keys: u32,
    /// Too many failures: locked until then, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<u64>,
}

/// Core → browser: `GET /api/v1/admin/users/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonDetail {
    /// The person.
    pub person: PersonItem,
    /// Their groups.
    pub groups: Vec<PersonGroup>,
    /// How they sign in.
    pub sign_in: SignIn,
    /// Login sessions open now.
    pub open_logins: u32,
    /// Nobody else administers the people: taking this account away leaves
    /// only the command line (`ADV-E001`).
    pub last_admin: bool,
    /// The account of the person who asks.
    pub own: bool,
    /// When the account was disabled, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<u64>,
    /// Why, if a reason was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}

/// Browser → core: `POST /api/v1/admin/users`, a person to invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPerson {
    /// Login name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// Groups to join (UUID).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// What they may administer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub administration: Vec<AdminGrant>,
    /// The person read the advice and goes on.
    #[serde(default, skip_serializing_if = "is_false")]
    pub despite_advice: bool,
}

impl NewPerson {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let p: Self = parse_bounded(body, MAX_BODY)?;
        if !is_username(&p.name) || p.name.contains('/') {
            return Err(WireError::Field(
                "name",
                "[a-z0-9._-], 1 à 64 octets, commençant par une lettre ou un chiffre",
            ));
        }
        if !is_clean_text(&p.display_name, web::MAX_DISPLAY_NAME) {
            return Err(WireError::Field(
                "display_name",
                "1 à 128 caractères, sans caractère de contrôle",
            ));
        }
        let once = |i: usize, g: &String| !p.groups[..i].contains(g);
        if p.groups.len() > MAX_NEW_GROUPS
            || !p
                .groups
                .iter()
                .enumerate()
                .all(|(i, g)| is_uuid(g) && once(i, g))
        {
            return Err(WireError::Field(
                "groups",
                "20 identifiants au plus, une fois chacun",
            ));
        }
        Ok(Self {
            administration: administration::checked(p.administration)?,
            ..p
        })
    }
}

/// Core → browser: the link to hand to the person. It is shown once: the
/// core keeps its hash only. No `Debug`: whoever has it takes the account.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationLink {
    /// UUID of the person.
    pub id: String,
    /// The address to open, with the token in its fragment.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub link: SecretString,
    /// End of the link, Unix seconds.
    pub expires_at: u64,
}

/// Browser → core: `POST /api/v1/admin/users/{id}/disable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disabling {
    /// Why, 1 to [`MAX_REASON`] characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The person read the advice and goes on.
    #[serde(default, skip_serializing_if = "is_false")]
    pub despite_advice: bool,
}

impl Disabling {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let d: Self = parse_bounded(body, MAX_BODY)?;
        if d.reason
            .as_deref()
            .is_some_and(|r| !is_clean_text(r, MAX_REASON))
        {
            return Err(WireError::Field(
                "reason",
                "1 à 256 caractères, sans caractère de contrôle",
            ));
        }
        Ok(d)
    }
}

/// A group of people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGroupItem {
    /// UUID.
    pub id: String,
    /// Name in the commands and the rules.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// Created in the portal; otherwise by the rules of a source.
    pub local: bool,
    /// Members, disabled accounts left out.
    pub members: u32,
    /// Rules in force that give an access to the group.
    pub accesses: u32,
}

/// Core → browser: `GET /api/v1/admin/user-groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGroupList {
    /// A page of them, by name to read.
    pub groups: Vec<UserGroupItem>,
    /// How many match, on every page.
    pub total: u64,
    /// There are more.
    pub truncated: bool,
}

/// A member of a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGroupMember {
    /// UUID of the person.
    pub id: String,
    /// Login name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// Active or disabled.
    pub state: PersonState,
    /// The identity source that put the person there, absent for a
    /// membership given in Ostena.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Core → browser: `GET /api/v1/admin/user-groups/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGroupDetail {
    /// The group.
    pub group: UserGroupItem,
    /// A page of them, by name to read.
    pub members: Vec<UserGroupMember>,
    /// How many match, on every page.
    pub total: u64,
    /// There are more.
    pub truncated: bool,
}

/// Browser → core: `POST /api/v1/admin/user-groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUserGroup {
    /// Name to read; the name for the commands comes from it.
    pub display_name: String,
}

impl NewUserGroup {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let g: Self = parse_bounded(body, MAX_BODY)?;
        if !is_display_name(&g.display_name) {
            return Err(WireError::Field(
                "display_name",
                "1 à 64 caractères, sans caractère de contrôle ni invisible, sans espace au bord",
            ));
        }
        Ok(g)
    }
}

/// Browser → core: `POST /api/v1/admin/user-groups/{id}/members` and
/// `…/members/remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberChange {
    /// UUID of the person.
    pub user: String,
}

impl MemberChange {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let m: Self = parse_bounded(body, MAX_BODY)?;
        if !is_uuid(&m.user) {
            return Err(WireError::Field("user", "UUID attendu"));
        }
        Ok(m)
    }
}

fn check_token(token: &SecretString) -> Result<(), WireError> {
    // SECRET-EXPOSURE: only its length and characters are looked at.
    #[expect(clippy::disallowed_methods)]
    let ok = token.expose_secret().len() == TOKEN_CHARS
        && token
            .expose_secret()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(WireError::Field("token", "43 caractères base64url"))
    }
}

/// Browser → core: `POST /api/v1/invitation`, the token of a link. No
/// `Debug`: it holds a secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationToken {
    /// The token, from the fragment of the link.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub token: SecretString,
}

impl InvitationToken {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let t: Self = parse_bounded(body, MAX_BODY)?;
        check_token(&t.token)?;
        Ok(t)
    }
}

/// Core → browser: the invitation, for whoever holds its link. No `Debug`:
/// it holds the TOTP secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationView {
    /// Login name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// End of the link, Unix seconds.
    pub expires_at: u64,
    /// Shortest password, in characters.
    pub min_password: u32,
    /// The TOTP secret in base32, to type in the application.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub totp_secret: SecretString,
    /// The same as an `otpauth://` address, to show as a QR code.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub totp_uri: SecretString,
}

/// Browser → core: `POST /api/v1/invitation/accept`. No `Debug`: it holds
/// secrets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationAcceptance {
    /// The token, from the fragment of the link.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub token: SecretString,
    /// The password chosen.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub password: SecretString,
    /// A code of the application, six digits.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub totp: SecretString,
}

impl InvitationAcceptance {
    /// Parses and checks a request body. The rules of a new password are
    /// those of the core.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let a: Self = parse_bounded(body, MAX_BODY)?;
        check_token(&a.token)?;
        if !(1..=super::login::MAX_PASSWORD).contains(&secret_len(&a.password)) {
            return Err(WireError::Field("password", "1 à 1024 octets"));
        }
        if secret_len(&a.totp) != 6 {
            return Err(WireError::Field("totp", "6 chiffres attendus"));
        }
        Ok(a)
    }
}

/// Exercises the parsers of the browser with arbitrary bytes (fuzz target
/// `web_messages`): what is accepted encodes back to the same value.
///
/// # Panics
///
/// If a message accepted is not read back.
pub fn fuzz(data: &[u8]) {
    macro_rules! same {
        ($($t:ty),+ $(,)?) => {
            $(if let Ok(m) = <$t>::parse(data) {
                let again = serde_json::to_vec(&m).ok();
                assert_eq!(again.and_then(|b| <$t>::parse(&b).ok()), Some(m));
            })+
        };
    }
    same!(NewPerson, Disabling, NewUserGroup, MemberChange);
    if let Ok(m) = InvitationToken::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        assert!(again.is_some_and(|b| InvitationToken::parse(&b).is_ok()));
    }
    if let Ok(m) = InvitationAcceptance::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        assert!(again.is_some_and(|b| InvitationAcceptance::parse(&b).is_ok()));
    }
    if let Ok(query) = std::str::from_utf8(data) {
        let _ = PeopleQuery::parse(Some(query));
        let _ = UserGroupsQuery::parse(Some(query));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn the_filters_are_known() {
        assert_eq!(PeopleQuery::parse(None), Ok(PeopleQuery::default()));
        assert_eq!(
            PeopleQuery::parse(Some("q=m&state=expired")),
            Ok(PeopleQuery {
                part: Part {
                    search: Some("m".into()),
                    ..Part::default()
                },
                filter: PeopleFilter::Expired,
            })
        );
        assert!(PeopleQuery::parse(Some("state=all")).is_err());
        assert!(UserGroupsQuery::parse(Some("state=local")).is_ok_and(|q| q.local));
        assert!(UserGroupsQuery::parse(Some("state=scim")).is_err());
    }

    #[test]
    fn a_new_person_is_checked_field_by_field() {
        let parse = |s: &str| NewPerson::parse(s.as_bytes());
        let ok = parse(&format!(
            r#"{{"name":"lea.martin","display_name":"Léa Martin","groups":["{ID}"],"administration":[{{"role":"admin"}},{{"role":"audit"}}]}}"#
        ))
        .unwrap();
        assert_eq!(
            ok.administration,
            [
                AdminGrant::whole(Role::Admin),
                AdminGrant::whole(Role::Audit)
            ]
        );
        assert!(!ok.despite_advice);
        let cases = [
            (r#"{"name":"Léa","display_name":"L"}"#.to_owned(), "name"),
            (
                r#"{"name":"corp/lea","display_name":"L"}"#.to_owned(),
                "name",
            ),
            (
                r#"{"name":"lea","display_name":""}"#.to_owned(),
                "display_name",
            ),
            (
                r#"{"name":"lea","display_name":"a\nb"}"#.to_owned(),
                "display_name",
            ),
            (
                r#"{"name":"lea","display_name":"L","groups":["x"]}"#.to_owned(),
                "groups",
            ),
            (
                format!(r#"{{"name":"lea","display_name":"L","groups":["{ID}","{ID}"]}}"#),
                "groups",
            ),
            (
                r#"{"name":"lea","display_name":"L","administration":[{"role":"admin"},{"role":"admin"}]}"#.to_owned(),
                "administration",
            ),
        ];
        for (body, field) in cases {
            assert!(
                matches!(parse(&body), Err(WireError::Field(f, _)) if f == field),
                "{body}"
            );
        }
        assert!(matches!(
            parse(r#"{"name":"lea","display_name":"L","password":"x"}"#),
            Err(WireError::Json(_))
        ));
    }

    #[test]
    fn tokens_codes_and_reasons_are_bounded() {
        let token = "A".repeat(TOKEN_CHARS);
        assert!(InvitationToken::parse(format!(r#"{{"token":"{token}"}}"#).as_bytes()).is_ok());
        for bad in [
            "",
            "abc",
            &"é".repeat(TOKEN_CHARS),
            &"+".repeat(TOKEN_CHARS),
        ] {
            assert!(InvitationToken::parse(format!(r#"{{"token":"{bad}"}}"#).as_bytes()).is_err());
        }
        let accept = |password: &str, totp: &str| {
            InvitationAcceptance::parse(
                format!(r#"{{"token":"{token}","password":"{password}","totp":"{totp}"}}"#)
                    .as_bytes(),
            )
            .map(|_| ())
        };
        assert_eq!(accept("p", "123456"), Ok(()));
        assert!(matches!(
            accept("", "123456"),
            Err(WireError::Field("password", _))
        ));
        assert!(matches!(
            accept("p", "12345"),
            Err(WireError::Field("totp", _))
        ));
        assert!(Disabling::parse(b"{}").is_ok());
        assert!(Disabling::parse(br#"{"reason":""}"#).is_err());
        let long = "a".repeat(MAX_REASON + 1);
        assert!(Disabling::parse(format!(r#"{{"reason":"{long}"}}"#).as_bytes()).is_err());
        assert!(MemberChange::parse(br#"{"user":"lea"}"#).is_err());
        assert!(NewUserGroup::parse(br#"{"display_name":" x"}"#).is_err());
    }
}
