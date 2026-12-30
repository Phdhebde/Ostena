//! Networks of origin (ADR-0064), named by the allowing rules. As a window,
//! a network is created, never changed: a rule bound to another network is
//! another rule. The creation is written to the audit chain, as granting: a
//! network lets a rule allow.

use ostena_audit::{EventKind, field};
use ostena_policy::Prefix;
use ostena_policy::network::MAX_PREFIXES;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{Admin, commit_granting, invalid, is_name, new_id, unique};
use crate::error::CoreError;
use crate::store::uuid;

/// Longest list of prefixes, as one field of the audit chain.
const MAX_PREFIXES_TEXT: usize = 1000;

/// A network to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNetwork<'a> {
    /// Its name: lowercase letters, digits, `. _ -`, 63 at most.
    pub name: &'a str,
    /// The prefixes, 1 to 32.
    pub prefixes: Vec<Prefix>,
}

/// A network, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRow {
    /// Identifier.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// The prefixes (`10.2.0.0/16`).
    pub prefixes: Vec<String>,
}

/// The prefixes as written, once `network` is checked.
fn check_network(network: &NewNetwork<'_>) -> Result<Vec<String>, CoreError> {
    if !is_name(network.name, 63, b"._-") {
        return Err(invalid(
            "nom de réseau : minuscules, chiffres, « . _ - », 63 au plus",
        ));
    }
    if network.prefixes.is_empty() || network.prefixes.len() > MAX_PREFIXES {
        return Err(invalid("un réseau a de 1 à 32 préfixes"));
    }
    let prefixes: Vec<String> = network.prefixes.iter().map(Prefix::to_string).collect();
    if prefixes.iter().map(|p| p.len() + 1).sum::<usize>() > MAX_PREFIXES_TEXT {
        return Err(invalid(
            "liste de préfixes trop longue : regroupez-les en préfixes plus larges",
        ));
    }
    Ok(prefixes)
}

/// Creates `network`; returns its identifier.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a bad name or a bad number of prefixes,
/// [`CoreError::Exists`] for a taken name, [`CoreError::AuditWrite`].
pub async fn create_network(pool: &PgPool, network: &NewNetwork<'_>) -> Result<Uuid, CoreError> {
    create_network_by(pool, Admin::Database, network).await
}

/// [`create_network`], made by `by` (`POST /api/v1/admin/networks`).
///
/// # Errors
///
/// As [`create_network`].
pub async fn create_network_by(
    pool: &PgPool,
    by: Admin,
    network: &NewNetwork<'_>,
) -> Result<Uuid, CoreError> {
    let prefixes = check_network(network)?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO source_network (id, name, prefixes, created_by)
         VALUES ($1::text::uuid, $2, $3::text[]::cidr[], $4)",
        id.to_string(),
        network.name,
        &prefixes,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique(&format!("le réseau {}", network.name)))?;
    let event = by
        .event(EventKind::SourceNetworkCreated, actor)
        .uuid(field::NETWORK_ID, id.to_bytes())
        .text(field::NETWORK, network.name)
        .text(field::PREFIXES, prefixes.join(" "));
    commit_granting(tx, event).await?;
    tracing::info!(event = "source_network.created", network = %id, name = network.name);
    Ok(id)
}

/// Every network, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_networks(pool: &PgPool) -> Result<Vec<NetworkRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT id::text AS "id!", name, prefixes::text[] AS "prefixes!"
           FROM source_network ORDER BY name"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(NetworkRow {
                id: uuid(&r.id)?,
                name: r.name,
                prefixes: r.prefixes,
            })
        })
        .collect()
}

/// The identifier of the network `name`.
pub(super) async fn network_id(
    tx: &mut crate::audit::Tx<'_>,
    name: &str,
) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM source_network WHERE name = $1"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("réseau d'origine {name}")))?;
    uuid(&id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network<'a>(name: &'a str, prefixes: &[&str]) -> NewNetwork<'a> {
        NewNetwork {
            name,
            prefixes: prefixes.iter().filter_map(|p| Prefix::parse(p)).collect(),
        }
    }

    #[test]
    fn networks_are_checked_before_they_are_written() {
        assert_eq!(
            check_network(&network("siege", &["10.2.0.0/16", "2001:db8::/32"])).unwrap(),
            ["10.2.0.0/16", "2001:db8::/32"]
        );
        assert!(check_network(&network("Siège", &["10.2.0.0/16"])).is_err());
        assert!(check_network(&network("siege", &[])).is_err());
        assert!(check_network(&network("siege", &["10.2.0.0/16"; 32])).is_ok());
        assert!(check_network(&network("siege", &["10.2.0.0/16"; 33])).is_err());
        // More than one field of the audit chain holds.
        let long = "2001:db8:1111:2222:3333:4444:5555:6666/128";
        assert!(check_network(&network("siege", &[long; 23])).is_ok());
        assert!(check_network(&network("siege", &[long; 32])).is_err());
    }
}
