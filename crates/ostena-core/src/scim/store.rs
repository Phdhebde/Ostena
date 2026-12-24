//! What a SCIM client says of the people and the groups of its source,
//! applied to the core (ADR-0040, section 9).
//!
//! - One request is one transaction. It locks the client first: two
//!   requests of one source never cross, and a revoked client changes
//!   nothing more. Then the account, then its login sessions (ADR-0014).
//! - The accounts, memberships and disablings are written to the tables the
//!   synchronisation of the directories uses: the triggers of the history
//!   of the rights, the policy version and the notices to the agents follow.
//! - No statement here names a role, a credential or a local account.
//! - **Mass departures** ([`guard`]): who lost their account or a group in
//!   the last 24 hours, this request included, is counted before the
//!   commit; above the limit, the whole request is refused.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use ostena_audit::{Event, EventKind, field};
use ostena_common::api::scim::{
    Filter, FilterBy, GroupInput, GroupOperation, Query, ScimType, UserChange, UserInput,
};
use ostena_common::config::{ClaimGroupRule, CoreConfig};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::clients::Client;
use super::{Failure, ScimCode, ScimError};
use crate::api::LogBudget;
use crate::audit::{self, Appended, CORE_ACTOR, Recorder, Tx};
use crate::erasure;
use crate::error::CoreError;
use crate::identity::federated::{display_of, login_of};
use crate::identity::sync::{
    Origin, SCIM_DELETED, disable, gone_at, is_unique_violation, reenable,
};
use crate::store::{i64_of, notify_audit, truncate, unix_now, uuid};

/// The reason written when the provider says a person is inactive. It also
/// says so of whoever leaves the scope of its application: in doubt, like an
/// absence, so that the factors stay three days.
const INACTIVE: &str = "désactivé par son fournisseur d'identité";
/// The window of the mass departure guard, seconds.
const WINDOW: u64 = 86_400;
/// Most memberships one request changes: each is a record of the chain,
/// written under its lock.
pub const MAX_CHANGES: usize = 2_000;

/// A person, as SCIM shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserView {
    /// The identifier of their account.
    pub id: String,
    /// `userName`.
    pub user_name: String,
    /// `externalId`.
    pub external_id: String,
    /// `displayName`.
    pub display_name: String,
    /// Whether the account is active in the core.
    pub active: bool,
    /// Creation of the account, Unix seconds.
    pub created: u64,
}

/// A group, as SCIM shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    /// Its identifier.
    pub id: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `displayName`.
    pub display_name: String,
    /// The identifiers of its members; `None` in a list.
    pub members: Option<Vec<String>>,
    /// Its creation, Unix seconds.
    pub created: u64,
}

/// A page of resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// How many the filter matches.
    pub total: u64,
    /// Those of the page.
    pub items: Vec<T>,
}

/// The provisioning of the sources of a configuration.
#[derive(Debug)]
pub struct Provisioner {
    pool: PgPool,
    recorder: Arc<Recorder>,
    /// The group rules of each federated source.
    rules: HashMap<String, Vec<ClaimGroupRule>>,
    max_users: u32,
    percent: u32,
    floor: u32,
    refusals: LogBudget,
}

/// The account of a person, locked.
struct Locked {
    id: Uuid,
    name: String,
    display_name: String,
    external_id: String,
    active: bool,
    directory_disabled: bool,
    user_name: String,
    departed: bool,
}

/// One request being applied.
struct Change<'a> {
    tx: Tx<'a>,
    client: &'a Client,
    actor: String,
    revoked_by: String,
    now: u64,
    /// People counted by the guard before the request.
    lost_before: i64,
    extra: u32,
    /// Granting records, then protective ones, written last.
    granting: Vec<Event>,
    protective: Vec<Event>,
    appended: Vec<Appended>,
}

impl Change<'_> {
    fn origin(&self) -> Origin<'_> {
        Origin {
            source: &self.client.source,
            actor: &self.actor,
            revoked_by: &self.revoked_by,
        }
    }

    fn event(&self, kind: EventKind) -> Event {
        self.origin().event(kind)
    }
}

fn refuse(code: ScimCode, kind: ScimType, detail: impl Into<String>) -> Failure {
    ScimError::new(code, Some(kind), detail).into()
}

fn unknown(what: &str) -> Failure {
    ScimError::new(ScimCode::NotFound, None, format!("{what} inconnu")).into()
}

fn taken(what: &str) -> Failure {
    refuse(
        ScimCode::Conflict,
        ScimType::Uniqueness,
        format!("{what} déjà pris dans cette source"),
    )
}

/// How many people of a source may lose something in the window: a share of
/// `base`, at least `floor`, never everyone (from three people on), and what
/// an administrator admitted.
fn limit(base: u64, percent: u32, floor: u32, extra: u32) -> u64 {
    let share = base
        .saturating_mul(u64::from(percent))
        .div_ceil(100)
        .max(u64::from(floor));
    let share = if base >= 3 {
        share.min(base - 1)
    } else {
        share
    };
    share.saturating_add(u64::from(extra))
}

/// `(lost, base)`: who lost their account or a group in the window, and
/// that number with everyone still active. A person already gone before the
/// window, back in the group they left, or disabled by an administrator is
/// not counted.
async fn departures(tx: &mut Tx<'_>, source: &str, now: u64) -> Result<(i64, i64), CoreError> {
    let row = sqlx::query!(
        r#"WITH lost AS (
               SELECT s.user_id FROM scim_user s JOIN app_user u ON u.id = s.user_id
                WHERE u.source = $1 AND s.departed_at > $2
                  AND (u.state = 'active' OR u.directory_disabled)
               UNION
               SELECT s.user_id FROM access_history h JOIN scim_user s ON s.user_id = h.subject
                WHERE h.kind = 'user_group_member' AND h.value = $1
                  AND h.ended_at > to_timestamp($2::bigint)
                  AND (s.departed_at IS NULL OR s.departed_at > $2)
                  AND NOT EXISTS (SELECT 1 FROM user_group_member m
                                   WHERE m.user_id = h.subject AND m.group_id = h.object)
           ), base AS (
               SELECT s.user_id FROM scim_user s JOIN app_user u ON u.id = s.user_id
                WHERE u.source = $1 AND s.departed_at IS NULL AND u.state = 'active'
               UNION
               SELECT user_id FROM lost
           )
           SELECT (SELECT count(*) FROM lost) AS "lost!", (SELECT count(*) FROM base) AS "base!""#,
        source,
        i64_of(now.saturating_sub(WINDOW)),
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok((row.lost, row.base))
}

impl Provisioner {
    /// The provisioning of `config`, or `None` without `[core.scim]`.
    pub fn new(config: &CoreConfig, pool: PgPool, recorder: Arc<Recorder>) -> Option<Self> {
        let scim = config.scim.as_ref()?;
        Some(Self {
            pool,
            recorder,
            rules: config
                .federated_sources()
                .into_iter()
                .map(|(name, rules)| (name.to_owned(), rules.to_vec()))
                .collect(),
            max_users: scim.max_users,
            percent: scim.departures_percent,
            floor: scim.departures_floor,
            refusals: LogBudget::default(),
        })
    }

    pub(super) fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub(super) fn recorder(&self) -> &Recorder {
        &self.recorder
    }

    /// Opens the transaction of a request of `client`, and locks it.
    async fn begin<'a>(&self, client: &'a Client) -> Result<Change<'a>, Failure> {
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query!(
            "SELECT extra_departures, extra_until FROM scim_client
             WHERE id = $1::text::uuid AND revoked_at IS NULL FOR UPDATE",
            client.id.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ScimError::unauthorized)?;
        let (lost_before, _) = departures(&mut tx, &client.source, now).await?;
        Ok(Change {
            tx,
            client,
            actor: format!("scim:{}", client.name),
            revoked_by: format!("core:scim/{}", client.name),
            now,
            lost_before,
            extra: if row.extra_until > i64_of(now) {
                u32::try_from(row.extra_departures).unwrap_or(0)
            } else {
                0
            },
            granting: Vec::new(),
            protective: Vec::new(),
            appended: Vec::new(),
        })
    }

    /// The mass departure guard: called once every loss of the request is
    /// written, before what is long or locks the audit chain.
    async fn guard(&self, change: &mut Change<'_>) -> Result<(), Failure> {
        let source = &change.client.source;
        let (lost, base) = departures(&mut change.tx, source, change.now).await?;
        let limit = limit(audit::u64_of(base), self.percent, self.floor, change.extra);
        if lost <= change.lost_before || audit::u64_of(lost) <= limit {
            return Ok(());
        }
        if let Some(unlogged) = self.refusals.take(change.now) {
            tracing::error!(
                event = "scim.departures_refused",
                client = %change.client.name,
                source = %source,
                departures = lost,
                limit,
                unlogged,
                "trop de départs en 24 heures : requête SCIM refusée (au plus une ligne par \
                 minute) ; s'ils sont voulus : ostena core scim allow-departures"
            );
            self.recorder.emit(
                Event::new(
                    EventKind::ScimDeparturesRefused,
                    ostena_audit::Outcome::Refused,
                    ostena_audit::ActorKind::Core,
                    change.actor.clone(),
                )
                .text(field::IDENTITY_SOURCE, source.as_str())
                .u64(field::DEPARTURES, audit::u64_of(lost))
                .u64(field::DEPARTURES_LIMIT, limit),
            );
        }
        Err(ScimError::new(
            ScimCode::Departures,
            None,
            format!(
                "{lost} personnes perdraient leur compte ou un groupe en 24 heures, {limit} au \
                 plus sont admises : un administrateur du bastion doit l'autoriser"
            ),
        )
        .into())
    }

    /// Writes the records and commits.
    async fn finish(&self, mut change: Change<'_>) -> Result<(), Failure> {
        if !change.granting.is_empty() || !change.protective.is_empty() {
            notify_audit(&mut change.tx).await?;
        }
        if !change.granting.is_empty() {
            let events = std::mem::take(&mut change.granting);
            let appended = audit::append_many(&mut change.tx, events).await?;
            change.appended.extend(appended);
        }
        for event in std::mem::take(&mut change.protective) {
            let appended = audit::append_protective(&mut change.tx, event).await;
            change.appended.extend(appended);
        }
        change
            .tx
            .commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        if !change.appended.is_empty() {
            self.recorder.critical(&change.appended);
        }
        Ok(())
    }

    // ------------------------------------------------------------ people

    /// Creates a person, or takes over the account their logins created.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn create_user(
        &self,
        client: &Client,
        input: &UserInput,
    ) -> Result<UserView, Failure> {
        let external_id = input.external_id.as_deref().ok_or_else(|| {
            refuse(
                ScimCode::Value,
                ScimType::InvalidValue,
                "externalId : obligatoire, l'identifiant stable que le fournisseur présente à la \
                 connexion (sub, NameID)",
            )
        })?;
        let source = client.source.as_str();
        let login = login(&input.user_name)?;
        let name = format!("{source}/{login}");
        let display_name = display_of(input.display_name.as_deref(), &login);
        let mut change = self.begin(client).await?;
        let known = sqlx::query!(
            r#"SELECT u.id::text AS "id!", u.name, u.display_name, u.state = 'active' AS "active!",
                      u.directory_disabled,
                      EXISTS (SELECT 1 FROM scim_user s
                              WHERE s.user_id = u.id AND s.deleted_at IS NULL) AS "announced!"
               FROM app_user u WHERE u.source = $1 AND u.external_id = $2 FOR UPDATE OF u"#,
            source,
            external_id,
        )
        .fetch_optional(&mut *change.tx)
        .await?;
        if known.as_ref().is_some_and(|k| k.announced) {
            return Err(taken("externalId"));
        }
        let people = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM scim_user s JOIN app_user u ON u.id = s.user_id
               WHERE u.source = $1 AND s.deleted_at IS NULL"#,
            source,
        )
        .fetch_one(&mut *change.tx)
        .await?;
        if people >= i64::from(self.max_users) {
            return Err(refuse(
                ScimCode::Limit,
                ScimType::TooMany,
                format!("{} personnes au plus par source", self.max_users),
            ));
        }
        let mut person = if let Some(known) = known {
            Locked {
                id: uuid(&known.id)?,
                name: known.name,
                display_name: known.display_name,
                external_id: external_id.to_owned(),
                active: known.active,
                directory_disabled: known.directory_disabled,
                user_name: input.user_name.clone(),
                departed: false,
            }
        } else {
            let id = self
                .insert_account(&mut change, external_id, &name, &display_name)
                .await?;
            Locked {
                id,
                name: name.clone(),
                display_name: display_name.clone(),
                external_id: external_id.to_owned(),
                active: true,
                directory_disabled: false,
                user_name: input.user_name.clone(),
                departed: false,
            }
        };
        sqlx::query!(
            "INSERT INTO scim_user (user_id, user_name) VALUES ($1::text::uuid, $2)
             ON CONFLICT (user_id) DO UPDATE
             SET user_name = EXCLUDED.user_name, departed_at = NULL, deleted_at = NULL",
            person.id.to_string(),
            input.user_name,
        )
        .execute(&mut *change.tx)
        .await?;
        // What the logins gave: from now on SCIM alone says the groups.
        self.leave_groups(&mut change, person.id).await?;
        self.rename(
            &mut change,
            &mut person,
            &input.user_name,
            &name,
            &display_name,
        )
        .await?;
        self.set_active(&mut change, &person, input.active.unwrap_or(true), INACTIVE)
            .await?;
        self.finish(change).await?;
        self.user(client, &person.id.to_string()).await
    }

    /// Replaces a person (`PUT`): an absent `active` changes nothing.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn replace_user(
        &self,
        client: &Client,
        id: &str,
        input: UserInput,
    ) -> Result<UserView, Failure> {
        let change = UserChange {
            user_name: Some(input.user_name),
            external_id: input.external_id,
            display_name: Some(input.display_name),
            active: input.active,
        };
        self.change_user(client, id, &change).await
    }

    /// Changes a person (`PATCH`).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn change_user(
        &self,
        client: &Client,
        id: &str,
        asked: &UserChange,
    ) -> Result<UserView, Failure> {
        let mut change = self.begin(client).await?;
        let mut person = self.lock_user(&mut change, id).await?;
        if asked
            .external_id
            .as_ref()
            .is_some_and(|e| *e != person.external_id)
        {
            return Err(refuse(
                ScimCode::Mutability,
                ScimType::Mutability,
                "externalId : ne change pas, c'est l'identité de la personne à la connexion",
            ));
        }
        let user_name = asked
            .user_name
            .clone()
            .unwrap_or_else(|| person.user_name.clone());
        let login = login(&user_name)?;
        let name = format!("{}/{login}", client.source);
        let display_name = match &asked.display_name {
            Some(given) => display_of(given.as_deref(), &login),
            None => person.display_name.clone(),
        };
        self.rename(&mut change, &mut person, &user_name, &name, &display_name)
            .await?;
        if let Some(active) = asked.active {
            self.set_active(&mut change, &person, active, INACTIVE)
                .await?;
        }
        self.finish(change).await?;
        self.user(client, id).await
    }

    /// Deletes a person (`DELETE`): their account is disabled, leaves its
    /// groups, loses its factors, and stays until the retention erases it.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn delete_user(&self, client: &Client, id: &str) -> Result<(), Failure> {
        let mut change = self.begin(client).await?;
        let person = self.lock_user(&mut change, id).await?;
        sqlx::query!(
            "UPDATE scim_user SET departed_at = COALESCE(departed_at, $2), deleted_at = $2
             WHERE user_id = $1::text::uuid",
            person.id.to_string(),
            i64_of(change.now),
        )
        .execute(&mut *change.tx)
        .await?;
        self.leave_groups(&mut change, person.id).await?;
        self.depart(&mut change, &person, SCIM_DELETED).await?;
        self.finish(change).await
    }

    /// A new account, active.
    async fn insert_account(
        &self,
        change: &mut Change<'_>,
        external_id: &str,
        name: &str,
        display_name: &str,
    ) -> Result<Uuid, Failure> {
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let inserted = sqlx::query!(
            "INSERT INTO app_user (id, name, display_name, source, external_id, synced_at)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6)",
            id.to_string(),
            name,
            display_name,
            change.client.source,
            external_id,
            i64_of(change.now),
        )
        .execute(&mut *change.tx)
        .await;
        unique(inserted, "userName")?;
        let event = change
            .event(EventKind::IdentityUserProvisioned)
            .uuid(field::USER_ID, id.to_bytes())
            .text(field::NAME, name)
            .text(field::DISPLAY_NAME, truncate(display_name));
        change.granting.push(event);
        Ok(id)
    }

    async fn lock_user(&self, change: &mut Change<'_>, id: &str) -> Result<Locked, Failure> {
        let row = sqlx::query!(
            r#"SELECT u.id::text AS "id!", u.name, u.display_name, u.external_id AS "external_id!",
                      u.state = 'active' AS "active!", u.directory_disabled, s.user_name,
                      s.departed_at IS NOT NULL AS "departed!"
               FROM app_user u JOIN scim_user s ON s.user_id = u.id
               WHERE u.id = $1::text::uuid AND u.source = $2 AND s.deleted_at IS NULL
               FOR UPDATE OF u"#,
            id,
            change.client.source,
        )
        .fetch_optional(&mut *change.tx)
        .await?
        .ok_or_else(|| unknown("utilisateur"))?;
        Ok(Locked {
            id: uuid(&row.id)?,
            name: row.name,
            display_name: row.display_name,
            external_id: row.external_id,
            active: row.active,
            directory_disabled: row.directory_disabled,
            user_name: row.user_name,
            departed: row.departed,
        })
    }

    /// Names `person` as the provider does now.
    async fn rename(
        &self,
        change: &mut Change<'_>,
        person: &mut Locked,
        user_name: &str,
        name: &str,
        display_name: &str,
    ) -> Result<(), Failure> {
        let updated = sqlx::query!(
            "UPDATE app_user SET name = $2, display_name = $3, synced_at = $4
             WHERE id = $1::text::uuid",
            person.id.to_string(),
            name,
            display_name,
            i64_of(change.now),
        )
        .execute(&mut *change.tx)
        .await;
        unique(updated, "userName")?;
        if person.user_name != user_name {
            sqlx::query!(
                "UPDATE scim_user SET user_name = $2 WHERE user_id = $1::text::uuid",
                person.id.to_string(),
                user_name,
            )
            .execute(&mut *change.tx)
            .await?;
        }
        if person.name != name || person.display_name != display_name {
            let event = change
                .event(EventKind::IdentityUserUpdated)
                .uuid(field::USER_ID, person.id.to_bytes())
                .text(field::NAME, name)
                .text(field::DISPLAY_NAME, truncate(display_name));
            change.granting.push(event);
            name.clone_into(&mut person.name);
            display_name.clone_into(&mut person.display_name);
        }
        Ok(())
    }

    /// Applies `active`: only what the provider changes. An account an
    /// administrator disabled stays disabled.
    async fn set_active(
        &self,
        change: &mut Change<'_>,
        person: &Locked,
        active: bool,
        reason: &'static str,
    ) -> Result<(), Failure> {
        if !active {
            if person.departed {
                return Ok(());
            }
            sqlx::query!(
                "UPDATE scim_user SET departed_at = $2 WHERE user_id = $1::text::uuid",
                person.id.to_string(),
                i64_of(change.now),
            )
            .execute(&mut *change.tx)
            .await?;
            return self.depart(change, person, reason).await;
        }
        if person.departed {
            sqlx::query!(
                "UPDATE scim_user SET departed_at = NULL WHERE user_id = $1::text::uuid",
                person.id.to_string(),
            )
            .execute(&mut *change.tx)
            .await?;
        }
        if person.active {
            return self.guard(change).await;
        }
        if person.directory_disabled {
            // Last of the locks: the record takes the one of the chain.
            self.guard(change).await?;
            let granting = std::mem::take(&mut change.granting);
            if !granting.is_empty() {
                let appended = audit::append_many(&mut change.tx, granting).await?;
                change.appended.extend(appended);
            }
            let origin = Origin {
                source: &change.client.source,
                actor: &change.actor,
                revoked_by: &change.revoked_by,
            };
            let appended = reenable(&mut change.tx, person.id, &person.name, origin).await?;
            change.appended.push(appended);
        } else {
            sqlx::query!(
                "UPDATE app_user SET source_gone_at = NULL WHERE id = $1::text::uuid",
                person.id.to_string(),
            )
            .execute(&mut *change.tx)
            .await?;
        }
        Ok(())
    }

    /// The departure of `person`, already written in `scim_user`: the guard,
    /// then the account is disabled, its login sessions revoked and the
    /// agents told.
    async fn depart(
        &self,
        change: &mut Change<'_>,
        person: &Locked,
        reason: &str,
    ) -> Result<(), Failure> {
        self.guard(change).await?;
        // A chain that cannot be written never keeps someone in.
        let granting = std::mem::take(&mut change.granting);
        change.protective.extend(granting);
        let origin = Origin {
            source: &change.client.source,
            actor: &change.actor,
            revoked_by: &change.revoked_by,
        };
        if person.active {
            let revoked = disable(
                &mut change.tx,
                person.id,
                &person.name,
                origin,
                reason,
                &mut change.appended,
            )
            .await?;
            tracing::warn!(event = "user.disabled", user = %person.id, source = %change.client.source, reason, revoked_sessions = revoked, "utilisateur désactivé par son fournisseur d'identité (SCIM)");
            return Ok(());
        }
        // Already disabled: only since when its provider confirms it.
        sqlx::query!(
            "UPDATE app_user SET source_gone_at = LEAST(source_gone_at, $2)
             WHERE id = $1::text::uuid",
            person.id.to_string(),
            i64_of(gone_at(reason, change.now)),
        )
        .execute(&mut *change.tx)
        .await?;
        if reason == SCIM_DELETED
            && let Some(factors) = erasure::erase_factors(&mut change.tx, person.id).await?
        {
            let event = erasure::factors_event(
                change.event(EventKind::UserFactorsErased),
                person.id,
                &factors,
            );
            change.protective.push(event);
        }
        Ok(())
    }

    /// Takes `id` out of every group its source gave.
    async fn leave_groups(&self, change: &mut Change<'_>, id: Uuid) -> Result<(), Failure> {
        let left = sqlx::query_scalar!(
            r#"DELETE FROM user_group_member m USING user_group g
               WHERE g.id = m.group_id AND m.user_id = $1::text::uuid AND m.source = $2
               RETURNING g.name AS "name!""#,
            id.to_string(),
            change.client.source,
        )
        .fetch_all(&mut *change.tx)
        .await?;
        for group in left {
            let event = change
                .event(EventKind::UserGroupMemberRemoved)
                .uuid(field::USER_ID, id.to_bytes())
                .text(field::USER_GROUP, group);
            change.protective.push(event);
        }
        Ok(())
    }

    /// One person of the source of `client`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn user(&self, client: &Client, id: &str) -> Result<UserView, Failure> {
        let row = sqlx::query!(
            r#"SELECT u.id::text AS "id!", s.user_name, u.external_id AS "external_id!",
                      u.display_name, u.state = 'active' AS "active!",
                      extract(epoch FROM u.created_at)::bigint AS "created!"
               FROM app_user u JOIN scim_user s ON s.user_id = u.id
               WHERE u.id = $1::text::uuid AND u.source = $2 AND s.deleted_at IS NULL"#,
            id,
            client.source,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| unknown("utilisateur"))?;
        Ok(UserView {
            id: row.id,
            user_name: row.user_name,
            external_id: row.external_id,
            display_name: row.display_name,
            active: row.active,
            created: audit::u64_of(row.created),
        })
    }

    /// A page of the people of the source of `client`.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn users(&self, client: &Client, query: &Query) -> Result<Page<UserView>, Failure> {
        let (mut user_name, mut external_id) = (None, None);
        match &query.filter {
            None => {}
            Some(Filter { by, value }) => match by {
                FilterBy::UserName => user_name = Some(value.as_str()),
                FilterBy::ExternalId => external_id = Some(value.as_str()),
                FilterBy::DisplayName => return Err(filter_refused("userName ou externalId")),
            },
        }
        let total = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM app_user u JOIN scim_user s ON s.user_id = u.id
               WHERE u.source = $1 AND s.deleted_at IS NULL
                 AND ($2::text IS NULL OR lower(s.user_name) = lower($2))
                 AND ($3::text IS NULL OR u.external_id = $3)"#,
            client.source,
            user_name,
            external_id,
        )
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query!(
            r#"SELECT u.id::text AS "id!", s.user_name, u.external_id AS "external_id!",
                      u.display_name, u.state = 'active' AS "active!",
                      extract(epoch FROM u.created_at)::bigint AS "created!"
               FROM app_user u JOIN scim_user s ON s.user_id = u.id
               WHERE u.source = $1 AND s.deleted_at IS NULL
                 AND ($2::text IS NULL OR lower(s.user_name) = lower($2))
                 AND ($3::text IS NULL OR u.external_id = $3)
               ORDER BY u.id LIMIT $4 OFFSET $5"#,
            client.source,
            user_name,
            external_id,
            i64::from(query.count),
            i64::from(query.start_index) - 1,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(Page {
            total: audit::u64_of(total),
            items: rows
                .into_iter()
                .map(|r| UserView {
                    id: r.id,
                    user_name: r.user_name,
                    external_id: r.external_id,
                    display_name: r.display_name,
                    active: r.active,
                    created: audit::u64_of(r.created),
                })
                .collect(),
        })
    }

    // ------------------------------------------------------------ groups

    /// The group of the core that the rules of `source` give to a group of
    /// the provider: the same rules as for the groups of an assertion.
    fn mapped(
        &self,
        source: &str,
        external_id: Option<&str>,
        display_name: &str,
    ) -> Result<String, Failure> {
        let rules = self.rules.get(source).map_or(&[][..], Vec::as_slice);
        let groups: BTreeSet<&str> = rules
            .iter()
            .filter(|r| Some(r.claim.as_str()) == external_id || r.claim == display_name)
            .map(|r| r.group.as_str())
            .collect();
        match groups.iter().next() {
            Some(group) if groups.len() == 1 => Ok((*group).to_owned()),
            Some(_) => Err(refuse(
                ScimCode::Value,
                ScimType::InvalidValue,
                "groupe visé par plusieurs règles de la source : une seule attendue",
            )),
            None => Err(refuse(
                ScimCode::Value,
                ScimType::InvalidValue,
                "aucune règle de groupe de la source ne nomme ce groupe (externalId ou \
                 displayName) : le bastion ne le connaît pas",
            )),
        }
    }

    /// Ties a group of the provider to the group of the core of its rule.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn create_group(
        &self,
        client: &Client,
        input: &GroupInput,
    ) -> Result<GroupView, Failure> {
        let name = self.mapped(
            &client.source,
            input.external_id.as_deref(),
            &input.display_name,
        )?;
        let random = || Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")));
        let mut change = self.begin(client).await?;
        let created = sqlx::query_scalar!(
            r#"INSERT INTO user_group (id, name) VALUES ($1::text::uuid, $2)
               ON CONFLICT (name) DO NOTHING RETURNING true AS "created!""#,
            random()?.to_string(),
            name,
        )
        .fetch_optional(&mut *change.tx)
        .await?;
        if created.is_some() {
            let event = change
                .event(EventKind::UserGroupCreated)
                .text(field::USER_GROUP, name.as_str());
            change.granting.push(event);
        }
        let id = random()?;
        let inserted = sqlx::query!(
            "INSERT INTO scim_group (id, source, user_group_id, external_id, display_name)
             SELECT $1::text::uuid, $2, g.id, $4, $5 FROM user_group g WHERE g.name = $3",
            id.to_string(),
            client.source,
            name,
            input.external_id,
            input.display_name,
        )
        .execute(&mut *change.tx)
        .await;
        unique(inserted, "groupe, displayName ou externalId")?;
        let event = change
            .event(EventKind::ScimGroupLinked)
            .text(field::SCIM_GROUP, truncate(&input.display_name))
            .text(field::USER_GROUP, name.as_str());
        change.granting.push(event);
        if let Some(members) = &input.members {
            let replace = GroupOperation::Replace(members.clone());
            self.set_members(&mut change, &name, std::slice::from_ref(&replace))
                .await?;
        }
        self.finish(change).await?;
        self.group(client, &id.to_string()).await
    }

    /// Replaces a group (`PUT`): absent `members` change nothing.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn replace_group(
        &self,
        client: &Client,
        id: &str,
        input: GroupInput,
    ) -> Result<GroupView, Failure> {
        let mut operations = vec![
            GroupOperation::DisplayName(input.display_name),
            GroupOperation::ExternalId(input.external_id),
        ];
        operations.extend(input.members.map(GroupOperation::Replace));
        self.change_group(client, id, &operations).await?;
        self.group(client, id).await
    }

    /// Changes a group (`PATCH`).
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn change_group(
        &self,
        client: &Client,
        id: &str,
        operations: &[GroupOperation],
    ) -> Result<(), Failure> {
        let mut change = self.begin(client).await?;
        let row = self.lock_group(&mut change, id).await?;
        let (mut display_name, mut external_id) =
            (row.display_name.clone(), row.external_id.clone());
        for operation in operations {
            match operation {
                GroupOperation::DisplayName(name) => display_name.clone_from(name),
                GroupOperation::ExternalId(id) => external_id.clone_from(id),
                GroupOperation::Add(_) | GroupOperation::Remove(_) | GroupOperation::Replace(_) => {
                }
            }
        }
        if (&display_name, &external_id) != (&row.display_name, &row.external_id) {
            // Another rule would move everyone to another group at once.
            if self.mapped(&client.source, external_id.as_deref(), &display_name)? != row.name {
                return Err(refuse(
                    ScimCode::Mutability,
                    ScimType::Mutability,
                    "ce nom désigne un autre groupe du bastion : supprimez ce groupe et créez \
                     l'autre",
                ));
            }
            let updated = sqlx::query!(
                "UPDATE scim_group SET display_name = $2, external_id = $3
                 WHERE id = $1::text::uuid",
                id,
                display_name,
                external_id,
            )
            .execute(&mut *change.tx)
            .await;
            unique(updated, "displayName ou externalId")?;
            let event = change
                .event(EventKind::ScimGroupLinked)
                .text(field::SCIM_GROUP, truncate(&display_name))
                .text(field::USER_GROUP, row.name.as_str());
            change.granting.push(event);
        }
        self.set_members(&mut change, &row.name, operations).await?;
        self.finish(change).await
    }

    /// Unties a group (`DELETE`): its members leave the group of the core,
    /// which stays, with its rules.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn delete_group(&self, client: &Client, id: &str) -> Result<(), Failure> {
        let mut change = self.begin(client).await?;
        let row = self.lock_group(&mut change, id).await?;
        self.set_members(
            &mut change,
            &row.name,
            &[GroupOperation::Replace(Vec::new())],
        )
        .await?;
        sqlx::query!("DELETE FROM scim_group WHERE id = $1::text::uuid", id)
            .execute(&mut *change.tx)
            .await?;
        let event = change
            .event(EventKind::ScimGroupUnlinked)
            .text(field::SCIM_GROUP, truncate(&row.display_name))
            .text(field::USER_GROUP, row.name.as_str());
        change.protective.push(event);
        self.finish(change).await
    }

    async fn lock_group(&self, change: &mut Change<'_>, id: &str) -> Result<LockedGroup, Failure> {
        sqlx::query_as!(
            LockedGroup,
            "SELECT s.display_name, s.external_id, g.name
             FROM scim_group s JOIN user_group g ON g.id = s.user_group_id
             WHERE s.id = $1::text::uuid AND s.source = $2 FOR UPDATE OF s",
            id,
            change.client.source,
        )
        .fetch_optional(&mut *change.tx)
        .await?
        .ok_or_else(|| unknown("groupe"))
    }

    /// Applies the membership `operations`, in order, to the group `name` of
    /// the core: only what the source gives, only people it announced.
    async fn set_members(
        &self,
        change: &mut Change<'_>,
        name: &str,
        operations: &[GroupOperation],
    ) -> Result<(), Failure> {
        let source = change.client.source.as_str();
        let current: BTreeSet<String> = sqlx::query_scalar!(
            r#"SELECT m.user_id::text AS "id!"
               FROM user_group_member m JOIN user_group g ON g.id = m.group_id
               JOIN scim_user s ON s.user_id = m.user_id
               WHERE g.name = $1 AND m.source = $2"#,
            name,
            source,
        )
        .fetch_all(&mut *change.tx)
        .await?
        .into_iter()
        .collect();
        let mut wanted = current.clone();
        for operation in operations {
            match operation {
                GroupOperation::Add(ids) => wanted.extend(ids.iter().cloned()),
                GroupOperation::Remove(ids) => {
                    for id in ids {
                        wanted.remove(id);
                    }
                }
                GroupOperation::Replace(ids) => wanted = ids.iter().cloned().collect(),
                GroupOperation::DisplayName(_) | GroupOperation::ExternalId(_) => {}
            }
        }
        let added: Vec<String> = wanted.difference(&current).cloned().collect();
        let removed: Vec<String> = current.difference(&wanted).cloned().collect();
        if added.len() + removed.len() > MAX_CHANGES {
            return Err(refuse(
                ScimCode::Limit,
                ScimType::TooMany,
                format!("{MAX_CHANGES} changements de membres au plus par requête"),
            ));
        }
        if !added.is_empty() {
            let known = sqlx::query_scalar!(
                r#"SELECT u.id::text AS "id!" FROM app_user u JOIN scim_user s ON s.user_id = u.id
                   WHERE u.id = ANY($1::text[]::uuid[]) AND u.source = $2
                     AND s.deleted_at IS NULL
                   ORDER BY u.id FOR SHARE OF u"#,
                &added,
                source,
            )
            .fetch_all(&mut *change.tx)
            .await?;
            if known.len() != added.len() {
                return Err(refuse(
                    ScimCode::Value,
                    ScimType::InvalidValue,
                    "members : au moins un identifiant ne désigne pas une personne que ce \
                     client a annoncée",
                ));
            }
            sqlx::query!(
                "INSERT INTO user_group_member (group_id, user_id, source)
                 SELECT g.id, m.id::uuid, $3 FROM user_group g, unnest($2::text[]) AS m (id)
                 WHERE g.name = $1 ON CONFLICT DO NOTHING",
                name,
                &added,
                source,
            )
            .execute(&mut *change.tx)
            .await?;
        }
        if !removed.is_empty() {
            sqlx::query!(
                "DELETE FROM user_group_member m USING user_group g
                 WHERE g.id = m.group_id AND g.name = $1 AND m.source = $3
                   AND m.user_id = ANY($2::text[]::uuid[])",
                name,
                &removed,
                source,
            )
            .execute(&mut *change.tx)
            .await?;
            self.guard(change).await?;
        }
        for (ids, kind) in [
            (&added, EventKind::UserGroupMemberAdded),
            (&removed, EventKind::UserGroupMemberRemoved),
        ] {
            for id in ids {
                let event = change
                    .event(kind)
                    .uuid(field::USER_ID, uuid(id)?.to_bytes())
                    .text(field::USER_GROUP, name);
                if kind == EventKind::UserGroupMemberAdded {
                    change.granting.push(event);
                } else {
                    change.protective.push(event);
                }
            }
        }
        Ok(())
    }

    /// One group of the source of `client`, with its members.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn group(&self, client: &Client, id: &str) -> Result<GroupView, Failure> {
        let row = sqlx::query!(
            r#"SELECT s.external_id, s.display_name,
                      extract(epoch FROM s.created_at)::bigint AS "created!",
                      ARRAY(SELECT m.user_id::text FROM user_group_member m
                            JOIN scim_user p ON p.user_id = m.user_id
                            WHERE m.group_id = s.user_group_id AND m.source = s.source
                            ORDER BY m.user_id) AS "members!: Vec<String>"
               FROM scim_group s WHERE s.id = $1::text::uuid AND s.source = $2"#,
            id,
            client.source,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| unknown("groupe"))?;
        Ok(GroupView {
            id: id.to_owned(),
            external_id: row.external_id,
            display_name: row.display_name,
            members: Some(row.members),
            created: audit::u64_of(row.created),
        })
    }

    /// A page of the groups of the source of `client`, without their
    /// members.
    ///
    /// # Errors
    ///
    /// [`Failure`].
    pub async fn groups(&self, client: &Client, query: &Query) -> Result<Page<GroupView>, Failure> {
        let (mut display_name, mut external_id) = (None, None);
        match &query.filter {
            None => {}
            Some(Filter { by, value }) => match by {
                FilterBy::DisplayName => display_name = Some(value.as_str()),
                FilterBy::ExternalId => external_id = Some(value.as_str()),
                FilterBy::UserName => return Err(filter_refused("displayName ou externalId")),
            },
        }
        let total = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM scim_group
               WHERE source = $1
                 AND ($2::text IS NULL OR lower(display_name) = lower($2))
                 AND ($3::text IS NULL OR external_id = $3)"#,
            client.source,
            display_name,
            external_id,
        )
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query!(
            r#"SELECT id::text AS "id!", external_id, display_name,
                      extract(epoch FROM created_at)::bigint AS "created!"
               FROM scim_group
               WHERE source = $1
                 AND ($2::text IS NULL OR lower(display_name) = lower($2))
                 AND ($3::text IS NULL OR external_id = $3)
               ORDER BY id LIMIT $4 OFFSET $5"#,
            client.source,
            display_name,
            external_id,
            i64::from(query.count),
            i64::from(query.start_index) - 1,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(Page {
            total: audit::u64_of(total),
            items: rows
                .into_iter()
                .map(|r| GroupView {
                    id: r.id,
                    external_id: r.external_id,
                    display_name: r.display_name,
                    members: None,
                    created: audit::u64_of(r.created),
                })
                .collect(),
        })
    }

    /// Unties the groups whose rule left the configuration, or now gives
    /// another group: their members leave the group of the core. Done at the
    /// start, before any request.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn reconcile(&self) -> Result<(), CoreError> {
        let sources: Vec<String> = self.rules.keys().cloned().collect();
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "id!", s.source, s.external_id, s.display_name, g.name
               FROM scim_group s JOIN user_group g ON g.id = s.user_group_id
               WHERE s.source = ANY($1)"#,
            &sources,
        )
        .fetch_all(&self.pool)
        .await?;
        for row in rows {
            let mapped = self.mapped(&row.source, row.external_id.as_deref(), &row.display_name);
            if mapped.is_ok_and(|name| name == row.name) {
                continue;
            }
            let origin = Origin {
                source: &row.source,
                actor: CORE_ACTOR,
                revoked_by: CORE_ACTOR,
            };
            let mut tx = self.pool.begin().await?;
            let left = sqlx::query_scalar!(
                r#"DELETE FROM user_group_member m USING user_group g
                   WHERE g.id = m.group_id AND g.name = $1 AND m.source = $2
                   RETURNING m.user_id::text AS "id!""#,
                row.name,
                row.source,
            )
            .fetch_all(&mut *tx)
            .await?;
            sqlx::query!("DELETE FROM scim_group WHERE id = $1::text::uuid", row.id)
                .execute(&mut *tx)
                .await?;
            notify_audit(&mut tx).await?;
            let mut appended = Vec::new();
            for id in &left {
                let event = origin
                    .event(EventKind::UserGroupMemberRemoved)
                    .uuid(field::USER_ID, uuid(id)?.to_bytes())
                    .text(field::USER_GROUP, row.name.as_str());
                appended.extend(audit::append_protective(&mut tx, event).await);
            }
            let event = origin
                .event(EventKind::ScimGroupUnlinked)
                .text(field::SCIM_GROUP, truncate(&row.display_name))
                .text(field::USER_GROUP, row.name.as_str());
            appended.extend(audit::append_protective(&mut tx, event).await);
            tx.commit().await?;
            self.recorder.critical(&appended);
            tracing::warn!(
                event = "scim.group_unlinked",
                source = %row.source,
                group = %row.name,
                members = left.len(),
                "règle de groupe absente de la configuration : groupe SCIM délié"
            );
        }
        Ok(())
    }
}

struct LockedGroup {
    display_name: String,
    external_id: Option<String>,
    name: String,
}

fn login(user_name: &str) -> Result<String, Failure> {
    login_of(user_name).ok_or_else(|| {
        refuse(
            ScimCode::Value,
            ScimType::InvalidValue,
            "userName : la partie avant « @ » doit être un nom du bastion (de 1 à 64 lettres sans \
             accent, chiffres, « . », « _ » et « - »)",
        )
    })
}

fn filter_refused(expected: &str) -> Failure {
    refuse(
        ScimCode::BadRequest,
        ScimType::InvalidFilter,
        format!("filtre : {expected} attendu pour cette ressource"),
    )
}

/// The result of a write that a name already taken refuses.
fn unique<T>(result: Result<T, sqlx::Error>, what: &str) -> Result<(), Failure> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if is_unique_violation(&e) => Err(taken(what)),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::limit;

    #[test]
    fn the_guard_scales_with_the_source() {
        // (people, %, floor, admitted) and the limit.
        for (base, percent, floor, extra, expected) in [
            (0, 10, 5, 0, 5),
            (1, 10, 5, 0, 5),
            (3, 10, 5, 0, 2),
            (5, 10, 5, 0, 4),
            (40, 10, 5, 0, 5),
            (51, 10, 5, 0, 6),
            (10_000, 10, 5, 0, 1_000),
            (10_000, 10, 5, 9_000, 10_000),
        ] {
            assert_eq!(limit(base, percent, floor, extra), expected, "{base}");
        }
    }

    proptest! {
        /// Without an administrator, never everyone.
        #[test]
        fn never_everyone(base in 3u64..1_000_000, percent in 1u32..=50, floor in 1u32..=100) {
            let n = limit(base, percent, floor, 0);
            prop_assert!(n >= 1 && n < base);
        }
    }
}
