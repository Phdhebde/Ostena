//! The administration of the destinations from the portal (ADR-0054): what
//! a destination is, whole, its changes, its end.
//!
//! The commands `ostena core resource …` write the same rows. A change
//! applies to the next sessions; the open ones go on where they are. A
//! destination disabled, or an account, ends its sessions: the core decides
//! them again ([`crate::deadlines`]). What served is never deleted, the
//! journal names it.

mod farm;
pub mod groups;
mod probes;

use ostena_audit::{Event, EventKind, field};
use ostena_common::api::destinations::{
    AccountCustody, AccountMembership, CustodyChange, Destination, DestinationAccount,
    DestinationSettings, DestinationsQuery, NewDestination, RemoteApplication,
};
use ostena_common::api::portal::{RdpMode, ResourceRdp};
use ostena_crypto::p256::VerifyingKey;
use ostena_ssh::keys;
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};

pub use farm::{farm, remove_farm_member, set_farm_info, set_farm_member};
pub use probes::Probes;

use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::inventory::{
    Admin, Custody, NewTarget, RdpSettings, VncSettings, WebSettings, check_zone, commit_granting,
    group_id, hex_of, insert_account, insert_resource, is_entra_account, laps_admits, log_created,
    members_of, new_id, parse_host_key, settings_fields,
};
use crate::store::{notify_audit, truncate, uuid};

/// Why a change is refused.
#[derive(Debug)]
pub enum DestinationError {
    /// A field of the request to correct, or `used`: the destination served
    /// or a rule names it.
    Field(&'static str, String),
    /// Anything else.
    Core(CoreError),
}

impl From<CoreError> for DestinationError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for DestinationError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

/// A refusal of the inventory is one of `field`.
fn about(field: &'static str) -> impl Fn(CoreError) -> DestinationError {
    move |e| match e {
        CoreError::Invalid(message) | CoreError::Exists(message) => {
            DestinationError::Field(field, message)
        }
        e => DestinationError::Core(e),
    }
}

fn unknown(id: Uuid) -> DestinationError {
    CoreError::NotFound(format!("destination {id}")).into()
}

// ----------------------------------------------------------- the settings

/// The settings of a request, checked.
struct Checked {
    key: Option<VerifyingKey>,
    rdp: Option<RdpSettings>,
    web: Option<WebSettings>,
    vnc: Option<VncSettings>,
}

impl Checked {
    fn of(settings: &DestinationSettings) -> Result<Self, DestinationError> {
        ostena_scope::parse_host(&settings.host)
            .map_err(|e| DestinationError::Field("host", e.to_string()))?;
        if let Some(zone) = &settings.time_zone {
            check_zone(zone).map_err(about("time_zone"))?;
        }
        let key = settings.ssh_host_key.as_deref().map(parse_host_key);
        Ok(Self {
            key: key.transpose().map_err(about("ssh_host_key"))?,
            rdp: (settings.rdp.as_ref().map(RdpSettings::of).transpose()).map_err(about("rdp"))?,
            web: (settings.web.as_ref().map(WebSettings::of).transpose()).map_err(about("web"))?,
            vnc: (settings.vnc.as_ref().map(VncSettings::of).transpose()).map_err(about("vnc"))?,
        })
    }

    /// `settings` as [`load`] reads it back once stored.
    fn normal(&self, settings: &DestinationSettings) -> DestinationSettings {
        DestinationSettings {
            ssh_host_key: self.key.as_ref().map(|k| keys::public_line(k, "")),
            web: self.web.as_ref().map(WebSettings::view),
            vnc: self.vnc.as_ref().map(VncSettings::view),
            ..settings.clone()
        }
    }
}

/// The names of the settings that `new` changes in `old`.
fn changed(old: &DestinationSettings, new: &DestinationSettings) -> Vec<&'static str> {
    [
        ("display_name", old.display_name != new.display_name),
        ("host", old.host != new.host),
        ("port", old.port != new.port),
        ("group", old.group != new.group),
        ("ssh_host_key", old.ssh_host_key != new.ssh_host_key),
        ("rdp", old.rdp != new.rdp),
        ("vnc", old.vnc != new.vnc),
        ("web", old.web != new.web),
        ("remote_app", old.remote_app != new.remote_app),
        (
            "target_ends_sessions",
            old.target_ends_sessions != new.target_ends_sessions,
        ),
        ("time_zone", old.time_zone != new.time_zone),
    ]
    .into_iter()
    .filter_map(|(name, changes)| changes.then_some(name))
    .collect()
}

/// Whether `accounts` still open a destination served by `rdp`: Entra ID
/// and LAPS each take one kind of account.
fn check_accounts(
    rdp: Option<&RdpSettings>,
    farm: bool,
    accounts: &[DestinationAccount],
) -> Result<(), DestinationError> {
    for account in accounts {
        let name = &account.name;
        if rdp.is_some_and(|r| r.mode == RdpMode::Entra) {
            if !is_entra_account(name) {
                return Err(DestinationError::Field(
                    "accounts",
                    format!("« {name} » : avec Entra ID, un compte s'écrit nom@domaine"),
                ));
            }
            if account.custody != AccountCustody::Local {
                return Err(DestinationError::Field(
                    "accounts",
                    format!("« {name} » : avec Entra ID, aucun mot de passe n'est gardé"),
                ));
            }
        }
        if account.custody == AccountCustody::Laps
            && !rdp.is_some_and(|r| laps_admits(name, r.mode, r.target_name.as_deref(), farm))
        {
            return Err(DestinationError::Field(
                "accounts",
                format!("« {name} » : LAPS demande RDP en Restricted Admin et le nom DNS"),
            ));
        }
    }
    Ok(())
}

/// Whether the RDS farm behind a destination admits `new`.
async fn check_farm(
    tx: &mut Tx<'_>,
    id: Uuid,
    new: &DestinationSettings,
) -> Result<bool, DestinationError> {
    let hosts = members_of(tx, &id.to_string()).await?;
    if hosts.is_empty() {
        return Ok(false);
    }
    let refused = |field, message: &str| Err(DestinationError::Field(field, message.to_owned()));
    let Some(rdp) = new.rdp.as_ref().filter(|r| r.mode != RdpMode::Entra) else {
        return refused("rdp", "une ferme RDS demande RDP, et un domaine");
    };
    if new.target_ends_sessions {
        return refused(
            "target_ends_sessions",
            "avec une ferme RDS, la passerelle ferme elle-même les sessions",
        );
    }
    if rdp.certificate_sha256.is_some() && hosts.iter().any(|h| h.certificate_sha256.is_none()) {
        return refused(
            "rdp.certificate_sha256",
            "le certificat de chaque hôte de la ferme doit d'abord être déclaré",
        );
    }
    Ok(true)
}

// ----------------------------------------------------------- the changes

/// Adds to `event` what the settings of `resource.created` do not say.
fn option_fields(mut event: Event, settings: &DestinationSettings) -> Event {
    if let Some(name) = &settings.display_name {
        event = event.text(field::DISPLAY_NAME, truncate(name));
    }
    if let Some(app) = &settings.remote_app {
        event = event.text(field::REMOTE_APP, truncate(&app.program));
    }
    if settings.target_ends_sessions {
        event = event.bool(field::TARGET_ENDS_SESSIONS, true);
    }
    if let Some(zone) = &settings.time_zone {
        event = event.text(field::TIME_ZONE, zone.as_str());
    }
    event
}

/// Stores what [`insert_resource`] does not.
async fn store_options(
    tx: &mut Tx<'_>,
    id: Uuid,
    settings: &DestinationSettings,
) -> Result<(), CoreError> {
    let app = settings.remote_app.as_ref();
    sqlx::query!(
        "UPDATE resource SET display_name = $2, rdp_remote_app = $3,
                rdp_remote_app_arguments = $4, rdp_target_ends_sessions = $5
         WHERE id = $1::text::uuid",
        id.to_string(),
        settings.display_name,
        app.map(|a| a.program.as_str()),
        app.and_then(|a| a.arguments.as_deref()),
        settings.target_ends_sessions,
    )
    .execute(&mut **tx)
    .await?;
    // Apart: a write of the zone has the policy loaded again.
    sqlx::query!(
        "UPDATE resource SET time_zone = $2
         WHERE id = $1::text::uuid AND time_zone IS DISTINCT FROM $2",
        id.to_string(),
        settings.time_zone,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Creates a destination and its accounts, all or nothing.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn create(
    pool: &PgPool,
    by: Admin,
    new: &NewDestination,
) -> Result<Uuid, DestinationError> {
    let settings = &new.settings;
    let checked = Checked::of(settings)?;
    let accounts: Vec<_> = (new.accounts.iter())
        .map(|name| DestinationAccount {
            name: name.clone(),
            custody: AccountCustody::Local,
            disabled: false,
        })
        .collect();
    check_accounts(checked.rdp.as_ref(), false, &accounts)?;
    let target = NewTarget {
        name: &new.name,
        host: &settings.host,
        port: settings.port,
        group: &settings.group,
        ssh_host_key: checked.key.as_ref(),
        rdp: checked.rdp.as_ref(),
        web: checked.web.as_ref(),
        vnc: checked.vnc.as_ref(),
    };
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let (id, event) = insert_resource(&mut tx, by, actor.clone(), &target)
        .await
        .map_err(|e| match e {
            CoreError::NotFound(message) => DestinationError::Field("group", message),
            e => about("name")(e),
        })?;
    store_options(&mut tx, id, settings).await?;
    let mut last = option_fields(event, settings);
    for account in &accounts {
        let next = insert_account(&mut tx, by, actor.clone(), new_id()?, id, &account.name).await?;
        audit::append(&mut tx, std::mem::replace(&mut last, next)).await?;
    }
    commit_granting(tx, last).await?;
    log_created(id, &target);
    Ok(id)
}

/// Replaces what the destination `id` is. Returns whether something
/// changed. The open sessions go on; the next ones follow the new settings.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn change(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    settings: &DestinationSettings,
) -> Result<bool, DestinationError> {
    let checked = Checked::of(settings)?;
    let new = checked.normal(settings);
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let old = locked(&mut tx, id).await?;
    let changed = changed(&old.settings, &new);
    if changed.is_empty() {
        tx.rollback().await?;
        return Ok(false);
    }
    if old.federated && changed != ["display_name"] {
        return Err(DestinationError::Field(
            "federated",
            "application qui fait confiance à Ostena : ses réglages sont ceux de `ostena core \
             federation`"
                .into(),
        ));
    }
    if !old.federated && !new.serves() {
        return Err(DestinationError::Field(
            "ssh_host_key",
            "il reste au moins un protocole : SSH, RDP, VNC ou web".into(),
        ));
    }
    let farm = check_farm(&mut tx, id, &new).await?;
    check_accounts(checked.rdp.as_ref(), farm, &old.accounts)?;
    let group = group_id(&mut tx, &new.group).await.map_err(|e| match e {
        CoreError::NotFound(message) => DestinationError::Field("group", message),
        e => e.into(),
    })?;
    store(&mut tx, id, group, &new, &checked).await?;
    store_options(&mut tx, id, &new).await?;
    let mut event = by
        .event(EventKind::ResourceChanged, actor)
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::RESOURCE, old.name.as_str())
        .text(field::CHANGED_SETTINGS, changed.join(" "))
        .text(field::HOST, truncate(&new.host))
        .u64(field::PORT, u64::from(new.port))
        .uuid(field::GROUP_ID, group.to_bytes());
    if let Some(key) = &checked.key {
        event = event.bytes(
            field::SSH_HOST_SHA256,
            ostena_crypto::sha256::digest(&key.to_bytes()),
        );
    }
    event = settings_fields(
        event,
        checked.rdp.as_ref(),
        checked.web.as_ref(),
        checked.vnc.as_ref(),
    );
    commit_granting(tx, option_fields(event, &new)).await?;
    tracing::info!(event = "resource.changed", resource = %id, changed = changed.join(" "));
    Ok(true)
}

/// Stores the target of `new` and how it is reached.
async fn store(
    tx: &mut Tx<'_>,
    id: Uuid,
    group: Uuid,
    new: &DestinationSettings,
    checked: &Checked,
) -> Result<(), CoreError> {
    let Checked { key, rdp, web, vnc } = checked;
    let (rdp, web, vnc) = (rdp.as_ref(), web.as_ref(), vnc.as_ref());
    let pins: Option<Vec<Vec<u8>>> = web
        .and_then(|w| w.spki_sha256.as_ref())
        .map(|pins| pins.iter().map(|p| p.to_vec()).collect());
    sqlx::query!(
        "UPDATE resource SET
             host = $2, port = $3, ssh_host_p256_public = $4, gateway_group = $5::text::uuid,
             rdp_port = $6, rdp_target_name = $7, rdp_certificate_sha256 = $8, rdp_mode = $9,
             web_origins = $10, web_spki_sha256 = $11, web_mode = $12, web_tls12 = $13,
             web_paths = $14, web_auth = $15, web_auth_params = $16,
             vnc_port = $17, vnc_security = $18, vnc_target_name = $19,
             vnc_certificate_sha256 = $20, vnc_legacy = $21, vnc_credentials = $22,
             rdp_remote_app = NULL, rdp_remote_app_arguments = NULL,
             rdp_target_ends_sessions = false
         WHERE id = $1::text::uuid",
        id.to_string(),
        new.host,
        i32::from(new.port),
        key.as_ref().map(|k| k.to_bytes().to_vec()),
        group.to_string(),
        rdp.map(|r| i32::from(r.port)),
        rdp.and_then(|r| r.target_name.as_deref()),
        rdp.and_then(|r| r.certificate_sha256).map(|c| c.to_vec()),
        rdp.map(|r| r.mode.as_str()),
        web.map(|w| w.origins.as_slice()),
        pins.as_deref(),
        web.map(|w| w.mode.as_str()),
        web.is_some_and(|w| w.tls12),
        &web.map(|w| w.paths.clone()).unwrap_or_default(),
        web.map_or("none", |w| w.auth.kind()),
        &web.map(|w| w.auth.params()).unwrap_or_default(),
        vnc.map(|v| i32::from(v.port)),
        vnc.map(|v| v.security.as_str()),
        vnc.and_then(|v| v.target_name.as_deref()),
        vnc.and_then(|v| v.certificate_sha256).map(|c| c.to_vec()),
        &vnc.map(VncSettings::legacy_names).unwrap_or_default(),
        vnc.map(|v| v.credentials.as_str()),
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Writes that a destination or an account serves again, or not any more:
/// the first grants, the second is written even if the journal is not.
async fn commit_state(mut tx: Tx<'_>, enabled: bool, event: Event) -> Result<(), CoreError> {
    if enabled {
        return commit_granting(tx, event).await;
    }
    notify_audit(&mut tx).await?;
    audit::append_protective(&mut tx, event).await;
    tx.commit().await?;
    Ok(())
}

/// Disables the destination `id`, or enables it again. Disabled, nobody
/// opens it and its sessions end; its rights stay, for the day it is back.
/// Returns whether it changed.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn set_enabled(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    enabled: bool,
) -> Result<bool, DestinationError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let old = locked(&mut tx, id).await?;
    if old.disabled_at.is_none() == enabled {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE resource SET disabled_at = CASE WHEN $2 THEN NULL ELSE now() END
         WHERE id = $1::text::uuid",
        id.to_string(),
        enabled,
    )
    .execute(&mut *tx)
    .await?;
    let kind = if enabled {
        EventKind::ResourceEnabled
    } else {
        EventKind::ResourceDisabled
    };
    let event = by
        .event(kind, actor)
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::RESOURCE, old.name);
    commit_state(tx, enabled, event).await?;
    tracing::info!(event = kind.name(), resource = %id);
    Ok(true)
}

/// Disables the account `account` of the destination `id`, or enables it
/// again, as [`set_enabled`]. Returns whether it changed.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn set_account_enabled(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    account: &str,
    enabled: bool,
) -> Result<bool, DestinationError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let old = locked(&mut tx, id).await?;
    let known = (old.accounts.iter())
        .find(|a| a.name == account)
        .ok_or_else(|| CoreError::NotFound(format!("compte {account}")))?;
    if known.disabled != enabled {
        tx.rollback().await?;
        return Ok(false);
    }
    let row = sqlx::query_scalar!(
        r#"UPDATE target_account SET disabled_at = CASE WHEN $3 THEN NULL ELSE now() END
           WHERE resource_id = $1::text::uuid AND name = $2 RETURNING id::text AS "id!""#,
        id.to_string(),
        account,
        enabled,
    )
    .fetch_one(&mut *tx)
    .await?;
    let kind = if enabled {
        EventKind::TargetAccountEnabled
    } else {
        EventKind::TargetAccountDisabled
    };
    let event = by
        .event(kind, actor)
        .uuid(field::ACCOUNT_ID, uuid(&row)?.to_bytes())
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::RESOURCE, old.name)
        .text(field::ACCOUNT, truncate(account));
    commit_state(tx, enabled, event).await?;
    tracing::info!(event = kind.name(), resource = %id);
    Ok(true)
}

/// Has another keeper hold the password of an account of the destination
/// `id`, from the next session on (ADR-0055). Returns whether it changed.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn set_custody(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    change: &CustodyChange,
) -> Result<bool, DestinationError> {
    // The name of a destination never changes.
    let name = sqlx::query_scalar!(
        "SELECT name FROM resource WHERE id = $1::text::uuid",
        id.to_string()
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound("destination".into()))?;
    let custody = match change.custody {
        AccountCustody::Local => Custody::Local,
        AccountCustody::Vault => Custody::Vault,
        AccountCustody::Laps => Custody::Laps,
    };
    crate::inventory::set_account_custody(pool, by, &name, &change.account, custody)
        .await
        .map_err(|e| match e {
            CoreError::Invalid(message) => DestinationError::Field("custody", message),
            e => e.into(),
        })
}

/// A foreign key (`23503`) names what is deleted.
fn used(e: sqlx::Error) -> DestinationError {
    match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23503") => {
            DestinationError::Field(
                "used",
                "cette destination a déjà servi, ou un droit la nomme : désactivez-la".into(),
            )
        }
        _ => e.into(),
    }
}

/// Deletes the destination `id` and its accounts, if it never served and no
/// right nor requirement names it: a mistake to undo. The others are
/// disabled, the journal names them.
///
/// # Errors
///
/// [`DestinationError`], [`DestinationError::Field`] about `used`; nothing
/// is written then.
pub async fn delete(pool: &PgPool, by: Admin, id: Uuid) -> Result<(), DestinationError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let old = locked(&mut tx, id).await?;
    let key = id.to_string();
    sqlx::query!(
        "DELETE FROM account_group_member m USING target_account a
         WHERE a.id = m.account_id AND a.resource_id = $1::text::uuid",
        key,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "DELETE FROM rdp_farm_member WHERE resource_id = $1::text::uuid",
        key,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "DELETE FROM target_account WHERE resource_id = $1::text::uuid",
        key,
    )
    .execute(&mut *tx)
    .await
    .map_err(used)?;
    sqlx::query!("DELETE FROM resource WHERE id = $1::text::uuid", key)
        .execute(&mut *tx)
        .await
        .map_err(used)?;
    let event = by
        .event(EventKind::ResourceDeleted, actor)
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::RESOURCE, old.name)
        .text(field::HOST, truncate(&old.settings.host));
    commit_granting(tx, event).await?;
    tracing::info!(event = "resource.deleted", resource = %id);
    Ok(())
}

// ------------------------------------------------------------- the list

/// The destination `id`, its row locked: no change nor access decision
/// meanwhile.
async fn locked(tx: &mut Tx<'_>, id: Uuid) -> Result<Destination, DestinationError> {
    sqlx::query!(
        r#"SELECT 1 AS "one!" FROM resource WHERE id = $1::text::uuid FOR UPDATE"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| unknown(id))?;
    load(tx, Some(id), &DestinationsQuery::default())
        .await?
        .0
        .pop()
        .ok_or_else(|| unknown(id))
}

/// The identifier of the destination `name`, disabled or not, for the
/// commands.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn id_of(pool: &PgPool, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM resource WHERE name = $1"#,
        name
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {name}")))?;
    uuid(&id)
}

/// The destinations that `query` asks for, by name, and how many match in
/// all (zero past the last one).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(
    pool: &PgPool,
    query: &DestinationsQuery,
) -> Result<(Vec<Destination>, u64), CoreError> {
    let mut connection = pool.acquire().await?;
    load(&mut connection, None, query).await
}

/// The destination `id`, and the groups of accounts that hold its accounts.
///
/// # Errors
///
/// [`DestinationError::Core`].
pub async fn page(
    pool: &PgPool,
    id: Uuid,
) -> Result<(Destination, Vec<AccountMembership>), DestinationError> {
    let mut connection = pool.acquire().await?;
    let destination = load(&mut connection, Some(id), &DestinationsQuery::default())
        .await?
        .0
        .pop()
        .ok_or_else(|| unknown(id))?;
    let memberships = sqlx::query_as!(
        AccountMembership,
        r#"SELECT g.id::text AS "id!", g.name, array_agg(a.name ORDER BY a.name) AS "accounts!"
             FROM target_account a JOIN account_group_member m ON m.account_id = a.id
             JOIN account_group g ON g.id = m.group_id
            WHERE a.resource_id = $1::text::uuid GROUP BY g.id, g.name ORDER BY g.name"#,
        id.to_string(),
    )
    .fetch_all(&mut *connection)
    .await?;
    Ok((destination, memberships))
}

/// Those of `names` that a destination bears.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn taken(pool: &PgPool, names: &[String]) -> Result<Vec<String>, CoreError> {
    Ok(
        sqlx::query_scalar!("SELECT name FROM resource WHERE name = ANY($1)", names)
            .fetch_all(pool)
            .await?,
    )
}

fn custody(source: &str) -> AccountCustody {
    match Custody::parse(source) {
        Some(Custody::Vault) => AccountCustody::Vault,
        Some(Custody::Laps) => AccountCustody::Laps,
        Some(Custody::Local) | None => AccountCustody::Local,
    }
}

/// Which destinations are on the page, and how many there are in all.
async fn part_of(
    connection: &mut PgConnection,
    only: Option<Uuid>,
    query: &DestinationsQuery,
) -> Result<(Vec<String>, u64), CoreError> {
    let rows = sqlx::query!(
        r#"SELECT r.id::text AS "id!", count(*) OVER () AS "total!"
             FROM resource r JOIN gateway_group g ON g.id = r.gateway_group
            WHERE ($1::text IS NULL OR r.id = $1::text::uuid)
              AND CASE $3::text
                  WHEN 'on' THEN r.disabled_at IS NULL
                  WHEN 'off' THEN r.disabled_at IS NOT NULL
                  WHEN 'bare' THEN r.disabled_at IS NULL AND NOT EXISTS (
                           SELECT 1 FROM target_account a
                            WHERE a.resource_id = r.id AND a.disabled_at IS NULL)
                  WHEN 'vault' THEN r.disabled_at IS NULL AND EXISTS (
                           SELECT 1 FROM target_account a
                            WHERE a.resource_id = r.id AND a.disabled_at IS NULL
                              AND a.secret_source = 'vault')
                  ELSE true END
              AND plain_text(concat_ws(' ', r.name, r.display_name, r.host, g.name,
                                       array_to_string(r.web_origins, ' '))) LIKE ALL ($4)
            ORDER BY r.name LIMIT $2 OFFSET $5"#,
        only.map(|id| id.to_string()),
        i64::from(query.part.limit),
        query.filter.as_str(),
        &query.part.patterns(),
        i64::from(query.part.offset),
    )
    .fetch_all(connection)
    .await?;
    let total = rows
        .first()
        .and_then(|r| u64::try_from(r.total).ok())
        .unwrap_or(0);
    Ok((rows.into_iter().map(|r| r.id).collect(), total))
}

async fn load(
    connection: &mut PgConnection,
    only: Option<Uuid>,
    query: &DestinationsQuery,
) -> Result<(Vec<Destination>, u64), CoreError> {
    let (ids, total) = part_of(connection, only, query).await?;
    let rows = sqlx::query!(
        r#"SELECT r.id::text AS "id!", r.name, r.host, r.port, g.name AS "group!",
                  extract(epoch FROM r.disabled_at)::bigint AS disabled_at,
                  r.ssh_host_p256_public, r.display_name, r.time_zone,
                  r.rdp_port, r.rdp_target_name, r.rdp_certificate_sha256, r.rdp_mode,
                  r.rdp_remote_app, r.rdp_remote_app_arguments, r.rdp_target_ends_sessions,
                  r.web_origins, r.web_spki_sha256, r.web_mode, r.web_tls12, r.web_paths,
                  r.web_auth, r.web_auth_params,
                  r.vnc_port, r.vnc_security, r.vnc_target_name, r.vnc_certificate_sha256,
                  r.vnc_legacy, r.vnc_credentials,
                  (SELECT count(*) FROM rdp_farm_member m WHERE m.resource_id = r.id) AS "farm!",
                  EXISTS (SELECT 1 FROM federation_client f
                          WHERE f.resource_id = r.id) AS "federated!",
                  ARRAY(SELECT a.name FROM target_account a WHERE a.resource_id = r.id
                        ORDER BY a.name) AS "accounts!",
                  ARRAY(SELECT a.secret_source FROM target_account a WHERE a.resource_id = r.id
                        ORDER BY a.name) AS "custodies!",
                  ARRAY(SELECT a.disabled_at IS NOT NULL FROM target_account a
                        WHERE a.resource_id = r.id ORDER BY a.name) AS "disabled!"
           FROM resource r JOIN gateway_group g ON g.id = r.gateway_group
           WHERE r.id = ANY ($1::text[]::uuid[])
           ORDER BY r.name"#,
        &ids,
    )
    .fetch_all(connection)
    .await?;
    let port = |p: i32| u16::try_from(p).unwrap_or(0);
    let destinations = rows
        .into_iter()
        .map(|r| Destination {
            id: r.id,
            name: r.name,
            disabled_at: r.disabled_at.and_then(|t| u64::try_from(t).ok()),
            settings: DestinationSettings {
                display_name: r.display_name,
                host: r.host,
                port: port(r.port),
                group: r.group,
                ssh_host_key: (r.ssh_host_p256_public)
                    .and_then(|k| VerifyingKey::from_bytes(&k.try_into().ok()?).ok())
                    .map(|k| keys::public_line(&k, "")),
                rdp: (r
                    .rdp_port
                    .zip(r.rdp_mode.as_deref().and_then(RdpMode::parse)))
                .map(|(p, mode)| ResourceRdp {
                    port: port(p),
                    target_name: r.rdp_target_name,
                    certificate_sha256: r.rdp_certificate_sha256.as_deref().map(hex_of),
                    mode,
                }),
                vnc: VncSettings::stored(
                    r.vnc_port,
                    r.vnc_security.as_deref(),
                    r.vnc_target_name,
                    r.vnc_certificate_sha256,
                    &r.vnc_legacy,
                    r.vnc_credentials.as_deref(),
                )
                .map(|v| v.view()),
                web: WebSettings::stored(
                    r.web_origins,
                    r.web_spki_sha256,
                    r.web_mode.as_deref(),
                    r.web_tls12,
                    r.web_paths,
                    (&r.web_auth, &r.web_auth_params),
                )
                .map(|w| w.view()),
                remote_app: r.rdp_remote_app.map(|program| RemoteApplication {
                    program,
                    arguments: r.rdp_remote_app_arguments,
                }),
                target_ends_sessions: r.rdp_target_ends_sessions,
                time_zone: r.time_zone,
            },
            accounts: (r.accounts.into_iter())
                .zip(&r.custodies)
                .zip(&r.disabled)
                .map(|((name, source), &disabled)| DestinationAccount {
                    name,
                    custody: custody(source),
                    disabled,
                })
                .collect(),
            farm_hosts: u32::try_from(r.farm).unwrap_or(u32::MAX),
            federated: r.federated,
        })
        .collect();
    Ok((destinations, total))
}
