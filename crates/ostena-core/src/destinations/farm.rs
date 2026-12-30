//! The RDS farm behind a destination, as the portal sets it (ADR-0068): the
//! rules are those of [`crate::inventory`].

use ostena_common::api::destinations::{Farm, FarmMember, FarmMemberChange};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::DestinationError;
use crate::error::CoreError;
use crate::inventory::{self, Admin};

/// The name of the destination `id`, which never changes.
async fn name_of(pool: &PgPool, id: Uuid) -> Result<String, CoreError> {
    sqlx::query_scalar!(
        "SELECT name FROM resource WHERE id = $1::text::uuid",
        id.to_string()
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {id}")))
}

/// A refusal of the rules, about `field`.
fn about(field: &'static str) -> impl Fn(CoreError) -> DestinationError {
    move |e| match e {
        CoreError::Invalid(message) => DestinationError::Field(field, message),
        e => e.into(),
    }
}

/// The farm behind the destination `id`, without a host when it has none.
///
/// # Errors
///
/// [`CoreError::NotFound`] when `id` is unknown or disabled,
/// [`CoreError::Database`].
pub async fn farm(pool: &PgPool, id: Uuid) -> Result<Farm, DestinationError> {
    let name = name_of(pool, id).await?;
    let farm = inventory::list_farms(pool, Some(&name)).await?.pop();
    Ok(farm.map_or_else(
        || Farm {
            members: Vec::new(),
            load_balance_info: None,
        },
        |f| Farm {
            members: (f.members.into_iter())
                .map(|m| FarmMember {
                    name: m.name,
                    certificate_sha256: m.certificate_sha256,
                })
                .collect(),
            load_balance_info: f.load_balance_info,
        },
    ))
}

/// Declares a host of the farm behind the destination `id`, or changes its
/// certificate.
///
/// # Errors
///
/// [`DestinationError`]; nothing is written then.
pub async fn set_farm_member(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    member: &FarmMemberChange,
) -> Result<(), DestinationError> {
    let name = name_of(pool, id).await?;
    let pin = member.certificate_sha256.as_deref();
    // Without a pin, the missing pin is what the rules refuse first.
    let field = if pin.is_none() && inventory::is_pinned(pool, id).await? {
        "farm.certificate_sha256"
    } else {
        "farm.name"
    };
    inventory::set_farm_member(pool, by, &name, &member.name, pin, member.replace)
        .await
        .map_err(about(field))?;
    Ok(())
}

/// Removes the host `member` of the farm behind the destination `id`; with
/// the last one, its load balancing information goes too.
///
/// # Errors
///
/// [`DestinationError`].
pub async fn remove_farm_member(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    member: &str,
) -> Result<(), DestinationError> {
    let name = name_of(pool, id).await?;
    inventory::remove_farm_member(pool, by, &name, member)
        .await
        .map_err(about("farm.name"))?;
    Ok(())
}

/// Sets what tells the broker of the farm the collection asked for.
///
/// # Errors
///
/// [`DestinationError`].
pub async fn set_farm_info(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    info: Option<&str>,
) -> Result<(), DestinationError> {
    let name = name_of(pool, id).await?;
    inventory::set_load_balance_info(pool, by, &name, info)
        .await
        .map_err(about("farm.load_balance_info"))?;
    Ok(())
}
