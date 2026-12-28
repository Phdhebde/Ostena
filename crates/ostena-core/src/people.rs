//! The administration of the people from the portal (ADR-0052): the list
//! and the page of a person, their administration roles, the link by which
//! they choose their password ([`invitations`]), their groups ([`groups`]).
//!
//! The commands `ostena core user …` and the portal write through the same
//! functions of [`crate::inventory`]; what only the portal does is here.
//!
//! What is **advised against** is not refused: the caller gets the code of
//! the advice ([`PeopleError::Advice`]) and asks again with
//! `despite_advice`; the audit record then carries it (`advice`).

use hyper::StatusCode;
use ostena_audit::{EventKind, field};
use ostena_common::api::listing::Part;
use ostena_common::api::people::{
    INACTIVE_DAYS, MAX_LISTED_GROUPS, PeopleFilter, PeopleQuery, PersonGroup, PersonItem,
    PersonState, SignIn,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::error::CoreError;
use crate::inventory::{self, Admin, Disabling};
use crate::name_mac::NameMac;
use crate::store::i64_of;

pub mod administration;
pub mod groups;
pub mod invitations;

/// Why a request about a person is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeopleCode {
    /// The link is unknown, used, replaced or too old: always the same
    /// answer.
    InvalidLink,
    /// The code of the application is wrong.
    WrongCode,
    /// The password is outside the rules.
    WeakPassword,
    /// The account belongs to a directory or an identity provider, which
    /// decides of its factors and of its state.
    SourceAccount,
    /// The group follows the rules of a source.
    SourceGroup,
    /// The account is disabled.
    DisabledAccount,
    /// The person administers Ostena: only someone who gives permissions
    /// changes their account (ADR-0057).
    Administrator,
}

impl PeopleCode {
    /// Every code.
    pub const ALL: [Self; 7] = [
        Self::InvalidLink,
        Self::WrongCode,
        Self::WeakPassword,
        Self::SourceAccount,
        Self::SourceGroup,
        Self::DisabledAccount,
        Self::Administrator,
    ];

    /// The stable code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidLink => "PPL-E001",
            Self::WrongCode => "PPL-E002",
            Self::WeakPassword => "PPL-E003",
            Self::SourceAccount => "PPL-E004",
            Self::SourceGroup => "PPL-E005",
            Self::DisabledAccount => "PPL-E006",
            Self::Administrator => "PPL-E007",
        }
    }

    /// The HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::InvalidLink => StatusCode::NOT_FOUND,
            Self::WeakPassword => StatusCode::BAD_REQUEST,
            Self::Administrator => StatusCode::FORBIDDEN,
            Self::WrongCode | Self::SourceAccount | Self::SourceGroup | Self::DisabledAccount => {
                StatusCode::CONFLICT
            }
        }
    }

    /// The field of the request to correct, if there is one.
    pub const fn field(self) -> Option<&'static str> {
        match self {
            Self::WrongCode => Some("totp"),
            Self::WeakPassword => Some("password"),
            _ => None,
        }
    }

    /// What happened, for the API.
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidLink => "ce lien ne marche pas ou plus : demandez-en un autre",
            Self::WrongCode => "code refusé : attendez le suivant et vérifiez l'heure du téléphone",
            Self::WeakPassword => "mot de passe : 12 caractères au moins",
            Self::SourceAccount => "ce compte dépend de son annuaire ou de son fournisseur",
            Self::SourceGroup => "ce groupe suit les règles d'un annuaire ou d'un fournisseur",
            Self::DisabledAccount => "ce compte est désactivé : réactivez-le d'abord",
            Self::Administrator => {
                "cette personne administre Ostena : il faut le droit de confier des droits"
            }
        }
    }
}

/// The account taken away is the last one that administers the people.
pub const LAST_ADMIN: &str = "ADV-E001";

/// An answer that is not a success.
#[derive(Debug, thiserror::Error)]
pub enum PeopleError {
    /// Advised against: the same request with `despite_advice` goes on.
    #[error("[{0}] déconseillé : confirmation attendue")]
    Advice(&'static str),
    /// Refused, with its code.
    #[error("[{}] {}", .0.as_str(), .0.message())]
    Refused(PeopleCode),
    /// The database, the audit chain, or a rule of the inventory.
    #[error(transparent)]
    Core(CoreError),
}

impl From<CoreError> for PeopleError {
    fn from(e: CoreError) -> Self {
        match e {
            // Incompatible roles: the only advice the inventory gives.
            CoreError::Policy {
                code: code @ "POL-E006",
                ..
            } => Self::Advice(code),
            e => Self::Core(e),
        }
    }
}

impl From<sqlx::Error> for PeopleError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

fn refused<T>(code: PeopleCode) -> Result<T, PeopleError> {
    Err(PeopleError::Refused(code))
}

/// An account, as the changes need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// UUID.
    pub id: Uuid,
    /// Login name.
    pub name: String,
    /// It may log in.
    pub active: bool,
    /// Created in Ostena, not by a source.
    pub local: bool,
    /// Disabled by its source, which alone enables it again.
    pub disabled_by_source: bool,
}

/// The account `id`.
///
/// # Errors
///
/// [`CoreError::NotFound`] (also for an erased account),
/// [`CoreError::Database`].
pub async fn account(pool: &PgPool, id: Uuid) -> Result<Account, CoreError> {
    let row = sqlx::query!(
        r#"SELECT name, state = 'active' AS "active!", source = 'local' AS "local!",
                  directory_disabled
           FROM app_user WHERE id = $1::text::uuid AND erased_at IS NULL"#,
        id.to_string(),
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {id}")))?;
    Ok(Account {
        id,
        name: row.name,
        active: row.active,
        local: row.local,
        disabled_by_source: row.directory_disabled,
    })
}

const fn filter_name(filter: PeopleFilter) -> &'static str {
    match filter {
        PeopleFilter::All => "all",
        PeopleFilter::Roles => "roles",
        PeopleFilter::Invited => "invited",
        PeopleFilter::Expired => "expired",
        PeopleFilter::Inactive => "inactive",
        PeopleFilter::Disabled => "disabled",
    }
}

/// The people that match `query`, or the only one of UUID `only`, among
/// the members of the group `within` if given, and how many match in all (zero past the last one). The destinations are left at
/// zero: the caller has the policy.
async fn read(
    pool: &PgPool,
    query: &PeopleQuery,
    only: Option<Uuid>,
    within: Option<&str>,
    now: u64,
) -> Result<(Vec<PersonItem>, u64), CoreError> {
    let rows = sqlx::query!(
        r#"SELECT u.id::text AS "id!", u.name, u.display_name, u.source,
                  u.state = 'active' AS "active!",
                  (SELECT a.held FROM user_administration a
                   WHERE a.user_id = u.id) AS administration,
                  ARRAY(SELECT COALESCE(g.display_name, g.name)
                        FROM user_group_member m JOIN user_group g ON g.id = m.group_id
                        WHERE m.user_id = u.id ORDER BY 1 LIMIT 500) AS "groups!",
                  u.source <> 'local' OR EXISTS (
                      SELECT 1 FROM user_credential c
                      WHERE c.user_id = u.id AND c.password_hash IS NOT NULL
                        AND ((c.totp_secret IS NOT NULL AND NOT c.totp_pending)
                             OR EXISTS (SELECT 1 FROM webauthn_credential w
                                        WHERE w.user_id = u.id AND w.disabled_at IS NULL))
                  ) AS "ready!",
                  (SELECT i.expires_at FROM user_invitation i
                   WHERE i.user_id = u.id AND i.expires_at > $3) AS invited_until,
                  (SELECT max(l.started_at) FROM login_session l
                   WHERE l.user_id = u.id) AS last_login_at,
                  count(*) OVER () AS "total!"
           FROM app_user u
           WHERE u.erased_at IS NULL
             AND ($4::text IS NULL OR u.id = $4::text::uuid)
             AND ($8::text IS NULL OR EXISTS (SELECT 1 FROM user_group_member s
                                              WHERE s.user_id = u.id
                                                AND s.group_id = $8::text::uuid))
             AND (cardinality($1::text[]) = 0
                  OR plain_text(concat_ws(' ', u.name, u.display_name,
                         (SELECT string_agg(COALESCE(g.display_name, g.name), ' ')
                            FROM user_group_member m JOIN user_group g ON g.id = m.group_id
                           WHERE m.user_id = u.id))) LIKE ALL ($1))
             AND CASE $2::text
                 WHEN 'roles' THEN EXISTS (SELECT 1 FROM admin_permission r WHERE r.user_id = u.id)
                 WHEN 'invited' THEN EXISTS (SELECT 1 FROM user_invitation i
                                             WHERE i.user_id = u.id AND i.expires_at > $3)
                 WHEN 'expired' THEN u.state = 'active' AND u.source = 'local'
                      AND NOT EXISTS (SELECT 1 FROM user_credential c
                                      WHERE c.user_id = u.id AND c.password_hash IS NOT NULL)
                      AND NOT EXISTS (SELECT 1 FROM user_invitation i
                                      WHERE i.user_id = u.id AND i.expires_at > $3)
                 WHEN 'inactive' THEN u.state = 'active' AND GREATEST(
                          extract(epoch FROM u.created_at)::bigint,
                          (SELECT max(l.started_at) FROM login_session l
                           WHERE l.user_id = u.id)) < $7
                 WHEN 'disabled' THEN u.state = 'disabled'
                 ELSE true END
           ORDER BY lower(u.display_name), u.name
           LIMIT $5 OFFSET $6"#,
        &query.part.patterns(),
        filter_name(query.filter),
        i64_of(now),
        only.map(|id| id.to_string()),
        i64::from(query.part.limit),
        i64::from(query.part.offset),
        i64_of(now.saturating_sub(u64::from(INACTIVE_DAYS) * 86_400)),
        within,
    )
    .fetch_all(pool)
    .await?;
    let total = rows
        .first()
        .and_then(|r| u64::try_from(r.total).ok())
        .unwrap_or(0);
    let secs = |t: Option<i64>| t.and_then(|t| u64::try_from(t).ok());
    let people = rows
        .into_iter()
        .map(|r| {
            let administration = administration::held(r.administration.as_deref())?;
            Ok(PersonItem {
                id: r.id,
                name: r.name,
                display_name: r.display_name,
                source: (r.source != "local").then_some(r.source),
                state: if r.active {
                    PersonState::Active
                } else {
                    PersonState::Disabled
                },
                roles: administration.iter().map(|g| g.role).collect(),
                administration,
                groups: r.groups,
                destinations: 0,
                ready: r.ready,
                invited_until: secs(r.invited_until),
                last_login_at: secs(r.last_login_at),
            })
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    Ok((people, total))
}

/// The people that match `query`, among the members of the group `within`
/// if given, and how many match in all. Their
/// destinations are left at zero.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(
    pool: &PgPool,
    query: &PeopleQuery,
    within: Option<&str>,
    now: u64,
) -> Result<(Vec<PersonItem>, u64), CoreError> {
    let (people, total) = read(pool, query, None, within, now).await?;
    if people.is_empty() && query.part.offset > 0 {
        // Past the last one: the total is on the rows.
        let first = PeopleQuery {
            part: Part {
                offset: 0,
                limit: 1,
                ..query.part.clone()
            },
            filter: query.filter,
        };
        return Ok((people, read(pool, &first, None, within, now).await?.1));
    }
    Ok((people, total))
}

/// The page of a person, but for where they may go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The person.
    pub person: PersonItem,
    /// Their groups.
    pub groups: Vec<PersonGroup>,
    /// How they sign in.
    pub sign_in: SignIn,
    /// Login sessions open at `now`.
    pub open_logins: u32,
    /// Nobody else administers the people.
    pub last_admin: bool,
    /// When the account was disabled, Unix seconds.
    pub disabled_at: Option<u64>,
    /// Why.
    pub disabled_reason: Option<String>,
}

/// The page of the person `id`.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn page(pool: &PgPool, id: Uuid, now: u64) -> Result<Page, CoreError> {
    let (mut people, _) = read(pool, &PeopleQuery::default(), Some(id), None, now).await?;
    let person = people
        .pop()
        .ok_or_else(|| CoreError::NotFound(format!("utilisateur {id}")))?;
    let text = id.to_string();
    let groups = sqlx::query!(
        r#"SELECT g.id::text AS "id!", COALESCE(g.display_name, g.name) AS "display_name!",
                  m.source
           FROM user_group_member m JOIN user_group g ON g.id = m.group_id
           WHERE m.user_id = $1::text::uuid ORDER BY 2, 1 LIMIT $2"#,
        text,
        i64_of(MAX_LISTED_GROUPS as u64),
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| PersonGroup {
        id: r.id,
        display_name: r.display_name,
        source: (r.source != "local").then_some(r.source),
    })
    .collect();
    let row = sqlx::query!(
        r#"SELECT extract(epoch FROM u.disabled_at)::bigint AS disabled_at, u.disabled_reason,
                  extract(epoch FROM c.password_changed_at)::bigint AS password_set_at,
                  COALESCE(c.totp_secret IS NOT NULL AND NOT c.totp_pending, false) AS "totp!",
                  c.locked_until AS "locked_until?",
                  (SELECT count(*) FROM webauthn_credential w
                   WHERE w.user_id = u.id AND w.disabled_at IS NULL) AS "keys!",
                  (SELECT count(*) FROM login_session l
                   WHERE l.user_id = u.id AND l.revoked_at IS NULL
                     AND l.expires_at > $2) AS "logins!"
           FROM app_user u LEFT JOIN user_credential c ON c.user_id = u.id
           WHERE u.id = $1::text::uuid"#,
        text,
        i64_of(now),
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {id}")))?;
    let secs = |t: Option<i64>| t.and_then(|t| u64::try_from(t).ok());
    Ok(Page {
        person,
        groups,
        sign_in: SignIn {
            password_set_at: secs(row.password_set_at),
            totp: row.totp,
            security_keys: u32::try_from(row.keys).unwrap_or(u32::MAX),
            locked_until: secs(row.locked_until).filter(|t| *t > now),
        },
        open_logins: u32::try_from(row.logins).unwrap_or(u32::MAX),
        last_admin: is_last_admin(pool, id).await?,
        disabled_at: secs(row.disabled_at),
        disabled_reason: row.disabled_reason,
    })
}

/// Whether `id` is the only active account that gives the permissions of
/// the administration, without end.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn is_last_admin(pool: &PgPool, id: Uuid) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) = 1 AND bool_and(u.id = $1::text::uuid) AS "last!"
           FROM user_role r JOIN app_user u ON u.id = r.user_id
           WHERE r.role = 'admin' AND r.valid_until IS NULL
             AND (r.permissions IS NULL OR 'roles.give' = ANY (r.permissions))
             AND u.state = 'active'"#,
        id.to_string(),
    )
    .fetch_one(pool)
    .await?)
}

/// `ADV-E001` if taking `account` away leaves nobody to administer the
/// people: asked first, then recorded.
async fn last_admin_advice(
    pool: &PgPool,
    account: &Account,
    despite_advice: bool,
) -> Result<Option<&'static str>, PeopleError> {
    if !is_last_admin(pool, account.id).await? {
        return Ok(None);
    }
    if despite_advice {
        Ok(Some(LAST_ADMIN))
    } else {
        Err(PeopleError::Advice(LAST_ADMIN))
    }
}

/// Disables the person `id`: see [`inventory::disable_user_by`].
///
/// # Errors
///
/// [`PeopleError::Advice`] (`ADV-E001`) without `despite_advice`,
/// [`PeopleError::Core`].
pub async fn disable(
    pool: &PgPool,
    admin: Admin,
    id: Uuid,
    reason: Option<&str>,
    mac: Option<&NameMac>,
    despite_advice: bool,
) -> Result<(), PeopleError> {
    let account = account(pool, id).await?;
    let with = Disabling {
        reason,
        mac,
        advice: last_admin_advice(pool, &account, despite_advice).await?,
    };
    inventory::disable_user_by(pool, admin, &account.name, &with).await?;
    Ok(())
}

/// Enables the person `id` again, with the roles, groups and rights they
/// had. Their factors were erased: a local account needs an invitation.
/// Returns the account.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E004`) if its source disabled it,
/// [`PeopleError::Core`].
pub async fn enable(pool: &PgPool, admin: Admin, id: Uuid) -> Result<Account, PeopleError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let row = sqlx::query!(
        r#"SELECT name, state = 'active' AS "active!", source = 'local' AS "local!",
                  directory_disabled
           FROM app_user WHERE id = $1::text::uuid AND erased_at IS NULL FOR UPDATE"#,
        id.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {id}")))?;
    if row.directory_disabled {
        return refused(PeopleCode::SourceAccount);
    }
    let account = Account {
        id,
        name: row.name,
        active: true,
        local: row.local,
        disabled_by_source: false,
    };
    if row.active {
        return Ok(account);
    }
    sqlx::query!(
        "UPDATE app_user SET state = 'active', disabled_at = NULL, disabled_reason = NULL
         WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    let event = admin
        .event(EventKind::UserEnabled, actor)
        .uuid(field::USER_ID, id.to_bytes())
        .text(field::NAME, account.name.as_str());
    inventory::commit_granting(tx, event).await?;
    tracing::warn!(event = "user.enabled", user = %id);
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_are_distinct_and_only_a_cumulation_is_an_advice() {
        let mut codes: Vec<_> = PeopleCode::ALL.iter().map(|c| c.as_str()).collect();
        codes.dedup();
        assert_eq!(codes.len(), PeopleCode::ALL.len());
        let policy = |code| CoreError::Policy {
            code,
            message: String::new(),
        };
        assert!(matches!(
            PeopleError::from(policy("POL-E006")),
            PeopleError::Advice("POL-E006")
        ));
        assert!(matches!(
            PeopleError::from(policy("POL-E004")),
            PeopleError::Core(_)
        ));
    }
}
