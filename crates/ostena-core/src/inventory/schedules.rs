//! Access windows (ADR-0031): schedules named by the allowing rules, and
//! the time zone of the resources. A schedule is created, never changed: a
//! rule under another window is another rule. Every change is written to
//! the audit chain, as granting: a window lets a rule allow, a zone moves
//! the windows that follow the target.

use ostena_audit::{EventKind, field};
use ostena_policy::Slot;
use ostena_policy::schedule::{MAX_SLOTS, is_time_zone, is_valid_slot, slot_text};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{Admin, commit_granting, invalid, is_name, new_id, unique};
use crate::error::CoreError;
use crate::store::uuid;

/// A window to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSchedule<'a> {
    /// Its name: lowercase letters, digits, `. _ -`, 63 at most.
    pub name: &'a str,
    /// IANA time zone (`Europe/Paris`).
    pub time_zone: &'a str,
    /// Whether the zone of the resource, when it has one, replaces
    /// `time_zone`.
    pub target_zone: bool,
    /// The ranges, 1 to 64.
    pub slots: Vec<Slot>,
}

/// A window, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRow {
    /// Identifier.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// IANA time zone.
    pub time_zone: String,
    /// Whether the zone of the target replaces it.
    pub target_zone: bool,
    /// The ranges, as typed (`mon,tue/08:00-18:00`).
    pub slots: Vec<String>,
}

fn check_schedule(schedule: &NewSchedule<'_>) -> Result<(), CoreError> {
    if !is_name(schedule.name, 63, b"._-") {
        return Err(invalid(
            "nom de fenêtre : minuscules, chiffres, « . _ - », 63 au plus",
        ));
    }
    check_zone(schedule.time_zone)?;
    if schedule.slots.is_empty() || schedule.slots.len() > MAX_SLOTS {
        return Err(invalid("une fenêtre a de 1 à 64 plages"));
    }
    if !schedule.slots.iter().all(is_valid_slot) {
        return Err(invalid("plage mal formée"));
    }
    Ok(())
}

/// The zone must be known to the embedded database of the decision point:
/// an unknown one would make the whole policy invalid (`POL-E004`).
pub(crate) fn check_zone(zone: &str) -> Result<(), CoreError> {
    if is_time_zone(zone) {
        Ok(())
    } else {
        Err(invalid(format!(
            "fuseau horaire « {zone} » inconnu de la base IANA embarquée"
        )))
    }
}

/// Creates the window `schedule`; returns its identifier.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a bad or taken name, an unknown zone or a bad
/// range, [`CoreError::AuditWrite`].
pub async fn create_schedule(pool: &PgPool, schedule: &NewSchedule<'_>) -> Result<Uuid, CoreError> {
    create_schedule_by(pool, Admin::Database, schedule).await
}

/// [`create_schedule`], made by `by` (a user of the portal with the role
/// `policy`, `POST /api/v1/admin/schedules`).
///
/// # Errors
///
/// As [`create_schedule`].
pub async fn create_schedule_by(
    pool: &PgPool,
    by: Admin,
    schedule: &NewSchedule<'_>,
) -> Result<Uuid, CoreError> {
    check_schedule(schedule)?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO access_schedule (id, name, time_zone, target_zone, created_by)
         VALUES ($1::text::uuid, $2, $3, $4, $5)",
        id.to_string(),
        schedule.name,
        schedule.time_zone,
        schedule.target_zone,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique(&format!("la fenêtre {}", schedule.name)))?;
    for (position, slot) in schedule.slots.iter().enumerate() {
        sqlx::query!(
            "INSERT INTO access_schedule_slot (schedule_id, position, days, start_minute, end_minute)
             VALUES ($1::text::uuid, $2, $3, $4, $5)",
            id.to_string(),
            i16::try_from(position).unwrap_or(i16::MAX),
            i16::from(slot.days.bits()),
            i16::try_from(slot.start).unwrap_or(i16::MAX),
            i16::try_from(slot.end).unwrap_or(i16::MAX),
        )
        .execute(&mut *tx)
        .await?;
    }
    let slots: Vec<String> = schedule.slots.iter().map(slot_text).collect();
    let event = by
        .event(EventKind::AccessScheduleCreated, actor)
        .uuid(field::SCHEDULE_ID, id.to_bytes())
        .text(field::SCHEDULE, schedule.name)
        .text(field::TIME_ZONE, schedule.time_zone)
        .bool(field::TARGET_ZONE, schedule.target_zone)
        .text(field::SLOTS, slots.join(" "));
    commit_granting(tx, event).await?;
    tracing::info!(event = "access_schedule.created", schedule = %id, name = schedule.name);
    Ok(id)
}

/// Every window, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_schedules(pool: &PgPool) -> Result<Vec<ScheduleRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT s.id::text AS "id!", s.name, s.time_zone, s.target_zone,
                  array_agg(l.days ORDER BY l.position) AS "days!",
                  array_agg(l.start_minute ORDER BY l.position) AS "starts!",
                  array_agg(l.end_minute ORDER BY l.position) AS "ends!"
           FROM access_schedule s JOIN access_schedule_slot l ON l.schedule_id = s.id
           GROUP BY s.id ORDER BY s.name"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let slots = r
                .days
                .iter()
                .zip(&r.starts)
                .zip(&r.ends)
                .map(|((&days, &start), &end)| {
                    slot_text(&Slot {
                        days: u8::try_from(days)
                            .ok()
                            .and_then(ostena_policy::Weekdays::from_bits)
                            .unwrap_or_default(),
                        start: u16::try_from(start).unwrap_or(0),
                        end: u16::try_from(end).unwrap_or(0),
                    })
                })
                .collect();
            Ok(ScheduleRow {
                id: uuid(&r.id)?,
                name: r.name,
                time_zone: r.time_zone,
                target_zone: r.target_zone,
                slots,
            })
        })
        .collect()
}

/// The identifier of the window `name`.
pub(super) async fn schedule_id(
    tx: &mut crate::audit::Tx<'_>,
    name: &str,
) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM access_schedule WHERE name = $1"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("fenêtre {name}")))?;
    uuid(&id)
}

/// Sets the time zone of the resource `resource` (`None` clears it): the
/// windows that follow the target use it. Returns whether it changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an unknown zone, [`CoreError::NotFound`] for
/// an unknown resource, [`CoreError::AuditWrite`].
pub async fn set_resource_time_zone(
    pool: &PgPool,
    resource: &str,
    zone: Option<&str>,
) -> Result<bool, CoreError> {
    if let Some(zone) = zone {
        check_zone(zone)?;
    }
    let by = Admin::Database;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let Some(row) = sqlx::query!(
        r#"SELECT id::text AS "id!", time_zone FROM resource WHERE name = $1 FOR UPDATE"#,
        resource
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(CoreError::NotFound(format!("ressource {resource}")));
    };
    if row.time_zone.as_deref() == zone {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE resource SET time_zone = $2 WHERE id = $1::text::uuid",
        row.id,
        zone,
    )
    .execute(&mut *tx)
    .await?;
    let id = uuid(&row.id)?;
    let event = by
        .event(EventKind::ResourceTimeZoneSet, actor)
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::RESOURCE, resource)
        .text(field::TIME_ZONE, zone.unwrap_or("-"));
    commit_granting(tx, event).await?;
    tracing::info!(
        event = "resource.time_zone_set",
        resource,
        time_zone = zone.unwrap_or("-")
    );
    Ok(true)
}
