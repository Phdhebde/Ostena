//! The RDS farms (ADR-0042, section 7): the hosts a Connection Broker may
//! send the sessions of an RDP resource to, and the load balancing
//! information presented to it.
//!
//! The agent follows a redirection only to a member declared here, with the
//! certificate declared here. Declaring one is a change of target, audited
//! as granting; removing one only takes away.

use ostena_audit::{EventKind, field};
use ostena_common::config::Mode;
use ostena_common::config::scope::PolicySpec;
use ostena_scope::{CompiledPolicy, Host, ShortNames, parse_host};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{MAX_FARM_MEMBERS, is_load_balance_info};
use sqlx::PgPool;

use super::{Admin, commit_granting, hex_of, invalid, sha256_of_hex};
use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::store::{notify_audit, truncate, unix_now, uuid};

/// One host of a farm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FarmMemberRow {
    /// Its DNS name, normalised.
    pub name: String,
    /// The pinned SHA-256 of its DER certificate, lower-case hex.
    pub certificate_sha256: Option<String>,
}

/// The farm of a resource, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FarmRow {
    /// The resource, the entry point of the farm.
    pub resource: String,
    /// The port of the resource and of every member.
    pub port: u16,
    /// The load balancing information, if any.
    pub load_balance_info: Option<String>,
    /// The members, by name.
    pub members: Vec<FarmMemberRow>,
}

/// An RDP resource, locked for a change of its farm.
struct Entry {
    id: String,
    pinned: bool,
    load_balance_info: Option<String>,
    /// The scope policy pushed to the agents of its group, if any.
    policy: Option<String>,
}

/// The RDP resource `resource`. Its row is locked: one change of a farm at
/// a time, and none during an access decision.
async fn entry(tx: &mut Tx<'_>, resource: &str) -> Result<Entry, CoreError> {
    let row = sqlx::query!(
        r#"SELECT r.id::text AS "id!", r.rdp_port,
                  coalesce(r.rdp_mode = 'entra', false) AS "entra!",
                  r.rdp_certificate_sha256 IS NOT NULL AS "pinned!",
                  r.rdp_load_balance_info, g.policy
           FROM resource r JOIN gateway_group g ON g.id = r.gateway_group
           WHERE r.name = $1 AND r.disabled_at IS NULL FOR UPDATE OF r"#,
        resource
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {resource}")))?;
    if row.rdp_port.is_none() {
        return Err(invalid(format!(
            "« {resource} » n'est pas servie par RDP : une ferme demande des réglages RDP"
        )));
    }
    if row.entra {
        return Err(invalid(format!(
            "« {resource} » est jointe à Entra ID : une ferme demande un domaine"
        )));
    }
    Ok(Entry {
        id: row.id,
        pinned: row.pinned,
        load_balance_info: row.rdp_load_balance_info,
        policy: row.policy,
    })
}

/// The name of a member, normalised: a DNS name the scope control accepts.
/// What it resolves to is checked by the agent at each redirection
/// (ADR-0005): the core resolves no target.
fn member_name(name: &str) -> Result<String, CoreError> {
    match parse_host(name).map_err(|e| invalid(format!("membre : {e}")))? {
        Host::Name(name) => Ok(name.as_str().to_owned()),
        Host::Ip(_) => Err(invalid(
            "membre : un nom DNS est attendu, pas une adresse (certificat, Kerberos)",
        )),
    }
}

/// Whether the scope policy of the group accepts a single-label name: the
/// agents would refuse the member at each redirection otherwise
/// (`RDP-E037`). Without a pushed policy, only the agents know.
fn accepts_short_names(policy: &str, now: u64) -> bool {
    serde_json::from_str::<PolicySpec>(policy)
        .ok()
        .and_then(|spec| CompiledPolicy::compile_at(&spec, Mode::Production, now).ok())
        .is_some_and(|p| p.short_names_at(now) == ShortNames::Allowed)
}

/// Declares the host `name` in the farm of the RDP resource `resource`,
/// with the pinned SHA-256 of its certificate (lower-case hex), required
/// when that of the resource is pinned. `replace`: the member is already
/// declared, and its fingerprint changes. Returns whether something
/// changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid name or fingerprint, a fingerprint
/// missing, a member already declared (or not declared, with `replace`), a
/// farm full or a resource without RDP; [`CoreError::NotFound`] for an
/// unknown resource; [`CoreError::AuditWrite`].
pub async fn set_farm_member(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    name: &str,
    certificate_sha256: Option<&str>,
    replace: bool,
) -> Result<bool, CoreError> {
    let member = member_name(name)?;
    let fingerprint = certificate_sha256
        .map(|hex| {
            sha256_of_hex(hex).ok_or_else(|| {
                invalid("empreinte du certificat : SHA-256 en hexadécimal minuscule attendu")
            })
        })
        .transpose()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let entry = entry(&mut tx, resource).await?;
    if entry.pinned && fingerprint.is_none() {
        return Err(invalid(format!(
            "le certificat de « {resource} » est épinglé : l'empreinte du certificat de chaque \
             membre est obligatoire"
        )));
    }
    if !member.contains('.')
        && let Some(policy) = &entry.policy
        && !accepts_short_names(policy, unix_now())
    {
        return Err(invalid(format!(
            "membre « {member} » : nom court refusé par la politique de périmètre du groupe"
        )));
    }
    let known = sqlx::query!(
        "SELECT name, certificate_sha256 FROM rdp_farm_member WHERE resource_id = $1::text::uuid",
        entry.id,
    )
    .fetch_all(&mut *tx)
    .await?;
    let bytes = fingerprint.map(|f| f.to_vec());
    match (known.iter().find(|m| m.name == member), replace) {
        (Some(_), false) => {
            return Err(invalid(format!(
                "« {member} » est déjà membre de la ferme de « {resource} »"
            )));
        }
        (None, true) => {
            return Err(invalid(format!(
                "« {member} » n'est pas membre de la ferme de « {resource} »"
            )));
        }
        (Some(m), true) if m.certificate_sha256 == bytes => {
            tx.rollback().await?;
            return Ok(false);
        }
        (Some(_), true) => {
            sqlx::query!(
                "UPDATE rdp_farm_member SET certificate_sha256 = $3
                 WHERE resource_id = $1::text::uuid AND name = $2",
                entry.id,
                member,
                bytes,
            )
            .execute(&mut *tx)
            .await?;
        }
        (None, false) => {
            if known.len() >= MAX_FARM_MEMBERS {
                return Err(invalid(format!(
                    "une ferme a au plus {MAX_FARM_MEMBERS} membres"
                )));
            }
            sqlx::query!(
                "INSERT INTO rdp_farm_member (resource_id, name, certificate_sha256)
                 VALUES ($1::text::uuid, $2, $3)",
                entry.id,
                member,
                bytes,
            )
            .execute(&mut *tx)
            .await?;
        }
    }
    let mut event = by
        .event(EventKind::RdpFarmMemberSet, actor)
        .uuid(field::RESOURCE_ID, uuid(&entry.id)?.to_bytes())
        .text(field::RESOURCE, resource)
        .text(field::FARM_MEMBER, truncate(&member));
    if let Some(fingerprint) = fingerprint {
        event = event.bytes(field::CERTIFICATE_SHA256, fingerprint);
    }
    commit_granting(tx, event).await?;
    tracing::info!(event = "rdp_farm.member_set", resource, member);
    Ok(true)
}

/// What [`remove_farm_member`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FarmRemoval {
    /// Not a member: nothing changed.
    Absent,
    /// Removed; others remain.
    Removed,
    /// The last one: the resource has no farm any more, and its load
    /// balancing information went with it.
    Last,
}

/// Removes the host `name` from the farm of `resource`: no redirection to
/// it is followed any more. The sessions open on it continue.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid name or a resource without RDP,
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn remove_farm_member(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    name: &str,
) -> Result<FarmRemoval, CoreError> {
    let member = member_name(name)?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let entry = entry(&mut tx, resource).await?;
    let removed = sqlx::query!(
        "DELETE FROM rdp_farm_member WHERE resource_id = $1::text::uuid AND name = $2",
        entry.id,
        member,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if removed == 0 {
        tx.rollback().await?;
        return Ok(FarmRemoval::Absent);
    }
    let last = members_of(&mut tx, &entry.id).await?.is_empty();
    let cleared = last && entry.load_balance_info.is_some();
    if cleared {
        store_info(&mut tx, &entry.id, None).await?;
    }
    let id = uuid(&entry.id)?.to_bytes();
    notify_audit(&mut tx).await?;
    // Protective, last statements before the commit.
    audit::append_protective(
        &mut tx,
        by.event(EventKind::RdpFarmMemberRemoved, actor.clone())
            .uuid(field::RESOURCE_ID, id)
            .text(field::RESOURCE, resource)
            .text(field::FARM_MEMBER, truncate(&member)),
    )
    .await;
    if cleared {
        audit::append_protective(
            &mut tx,
            by.event(EventKind::RdpFarmLoadBalanceInfoSet, actor)
                .uuid(field::RESOURCE_ID, id)
                .text(field::RESOURCE, resource),
        )
        .await;
    }
    tx.commit().await?;
    tracing::warn!(event = "rdp_farm.member_removed", resource, member, last);
    Ok(if last {
        FarmRemoval::Last
    } else {
        FarmRemoval::Removed
    })
}

async fn store_info(tx: &mut Tx<'_>, id: &str, info: Option<&str>) -> Result<(), CoreError> {
    sqlx::query!(
        "UPDATE resource SET rdp_load_balance_info = $2 WHERE id = $1::text::uuid",
        id,
        info,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Sets the load balancing information of the farm of `resource` (`None`
/// clears it): the `loadbalanceinfo` line of a `.rdp` file, by which a
/// broker knows the collection asked for. Returns whether it changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a text out of bounds or a resource without
/// farm, [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn set_load_balance_info(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    info: Option<&str>,
) -> Result<bool, CoreError> {
    if info.is_some_and(|i| !is_load_balance_info(i)) {
        return Err(invalid(
            "information de répartition : 1 à 238 caractères ASCII imprimables",
        ));
    }
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let entry = entry(&mut tx, resource).await?;
    if entry.load_balance_info.as_deref() == info {
        tx.rollback().await?;
        return Ok(false);
    }
    if info.is_some() && members_of(&mut tx, &entry.id).await?.is_empty() {
        return Err(invalid(format!(
            "« {resource} » n'a pas de ferme : déclarez d'abord un membre"
        )));
    }
    store_info(&mut tx, &entry.id, info).await?;
    let mut event = by
        .event(EventKind::RdpFarmLoadBalanceInfoSet, actor)
        .uuid(field::RESOURCE_ID, uuid(&entry.id)?.to_bytes())
        .text(field::RESOURCE, resource);
    if let Some(info) = info {
        event = event.text(field::LOAD_BALANCE_INFO, truncate(info));
    }
    commit_granting(tx, event).await?;
    tracing::info!(event = "rdp_farm.load_balance_info_set", resource);
    Ok(true)
}

/// The members of the farm of the resource `id`, by name.
pub(crate) async fn members_of(
    tx: &mut Tx<'_>,
    id: &str,
) -> Result<Vec<FarmMemberRow>, sqlx::Error> {
    let rows = sqlx::query!(
        "SELECT name, certificate_sha256 FROM rdp_farm_member
         WHERE resource_id = $1::text::uuid ORDER BY name",
        id,
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|m| FarmMemberRow {
            name: m.name,
            certificate_sha256: m.certificate_sha256.as_deref().map(hex_of),
        })
        .collect())
}

/// Whether the certificate of the resource `id` is pinned: then those of
/// the members of its farm are too.
pub(crate) async fn is_pinned(pool: &PgPool, id: Uuid) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM resource WHERE id = $1::text::uuid
                             AND rdp_certificate_sha256 IS NOT NULL) AS "is!""#,
        id.to_string()
    )
    .fetch_one(pool)
    .await?)
}

/// Whether `name` is now a member of the farm of the resource the session
/// `session` was opened on.
pub(crate) async fn is_member_of_session(
    tx: &mut Tx<'_>,
    session: Uuid,
    name: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM access_session s
                 JOIN access_grant g ON g.jti = s.jti
                 JOIN rdp_farm_member m ON m.resource_id = g.resource_id
                WHERE s.id = $1::text::uuid AND m.name = lower($2)) AS "member!""#,
        session.to_string(),
        name,
    )
    .fetch_one(&mut **tx)
    .await
}

/// The farms, by resource; that of `resource` only, if given.
///
/// # Errors
///
/// [`CoreError::NotFound`] when `resource` is unknown, [`CoreError::Database`].
pub async fn list_farms(pool: &PgPool, resource: Option<&str>) -> Result<Vec<FarmRow>, CoreError> {
    if let Some(name) = resource {
        sqlx::query_scalar!(
            r#"SELECT true AS "known!" FROM resource WHERE name = $1 AND disabled_at IS NULL"#,
            name
        )
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| CoreError::NotFound(format!("ressource {name}")))?;
    }
    let rows = sqlx::query!(
        r#"SELECT r.name AS resource, r.rdp_port, r.rdp_load_balance_info,
                  m.name AS member, m.certificate_sha256
           FROM rdp_farm_member m JOIN resource r ON r.id = m.resource_id
           WHERE r.disabled_at IS NULL AND ($1::text IS NULL OR r.name = $1)
           ORDER BY r.name, m.name"#,
        resource,
    )
    .fetch_all(pool)
    .await?;
    let mut farms: Vec<FarmRow> = Vec::new();
    for row in rows {
        let member = FarmMemberRow {
            name: row.member,
            certificate_sha256: row.certificate_sha256.as_deref().map(hex_of),
        };
        match farms.last_mut() {
            Some(farm) if farm.resource == row.resource => farm.members.push(member),
            _ => farms.push(FarmRow {
                resource: row.resource,
                port: row
                    .rdp_port
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(0),
                load_balance_info: row.rdp_load_balance_info,
                members: vec![member],
            }),
        }
    }
    Ok(farms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_a_dns_name_normalised() {
        assert_eq!(
            member_name("RDSH1.Corp.Example.").unwrap(),
            "rdsh1.corp.example"
        );
        for bad in [
            "",
            "10.20.0.7",
            "[2001:db8::1]",
            "0x7f.1",
            "localhost",
            "rdsh1.local",
            "rdsh_1.corp.example",
            "rdsh1:3389",
            "é.example",
        ] {
            assert_eq!(member_name(bad).unwrap_err().code(), "CORE-E012", "{bad}");
        }
    }

    #[test]
    fn a_short_name_needs_the_policy_of_the_group() {
        let spec = |allow: bool| {
            serde_json::to_string(&PolicySpec {
                gateway_group: "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6".into(),
                allow_short_names: allow,
                short_names_justification: allow
                    .then(|| "noms courts de la ferme du laboratoire".into()),
                short_names_expires: allow.then(|| "2026-12-31".into()),
                ..PolicySpec::default()
            })
            .unwrap()
        };
        let before = 1_798_000_000; // 2026-12-23
        assert!(accepts_short_names(&spec(true), before));
        assert!(!accepts_short_names(&spec(true), before + 30 * 86_400));
        assert!(!accepts_short_names(&spec(false), before));
        assert!(!accepts_short_names("pas du JSON", before));
    }
}
