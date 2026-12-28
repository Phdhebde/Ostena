//! The administration of the gateways from the portal (ADR-0053): the
//! groups and their machines, the networks a group may reach, the token of
//! a new machine.
//!
//! The commands `ostena core group …` and `ostena core agent …` write the
//! same rows; what is **advised against** (a very wide network) is said
//! before by the portal and written after (`advice`), never refused.

use std::time::Duration;

use ostena_audit::{EventKind, field};
use ostena_common::api::gateways::{
    AllowedNetworks, EnrollmentSecret, GatewayGroup, GatewayLink, GatewayList, GatewayMachine,
    GatewayScope, NewGatewayGroup, RefusedNetworks,
};
use ostena_common::api::portal::is_display_name;
use ostena_common::config::scope::{AllowRuleSpec, DenyRuleSpec, PolicySpec};
use ostena_scope::{Network, PortRange};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::agent_updates;
use crate::audit::Tx;
use crate::error::CoreError;
use crate::inventory::{Admin, check_host_names, check_policy, commit_granting, new_id, unique};
use crate::store::{self, Notice, i64_of, notify_notice, truncate, unix_now, uuid};

/// A network wider than a /16 (IPv4) or a /48 (IPv6) is advised against:
/// the gateway would reach machines nobody thought of.
pub const WIDE_NETWORK: &str = "ADV-E004";
/// Opening the machine of the gateway itself is advised against: it holds
/// the keys and the passwords of the gateway (ADR-0062).
pub const OWN_HOST: &str = "ADV-E005";

/// Why a change is refused.
#[derive(Debug)]
pub enum GatewayError {
    /// A field of the request to correct.
    Field(&'static str, String),
    /// Someone changed the scope since it was read.
    Changed,
    /// The state of a machine or of its update forbids it (ADR-0063): the
    /// field at fault, and why.
    Conflict(&'static str, String),
    /// Anything else.
    Core(CoreError),
}

impl From<CoreError> for GatewayError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for GatewayError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

// -------------------------------------------------------------- the scope

fn check_networks(networks: &[String], what: &'static str) -> Result<(), GatewayError> {
    for network in networks {
        Network::parse(network).map_err(|e| {
            GatewayError::Field(what, format!("{} : {}", truncate(network), e.message()))
        })?;
    }
    Ok(())
}

/// The lines of `allow` and `deny` as the agents read them.
fn rules(
    allow: &[AllowedNetworks],
    deny: &[RefusedNetworks],
) -> Result<(Vec<AllowRuleSpec>, Vec<DenyRuleSpec>), GatewayError> {
    for rule in allow {
        check_networks(&rule.networks, "allow")?;
        if let Some(port) = rule.ports.iter().find(|p| PortRange::parse(p).is_none()) {
            return Err(GatewayError::Field(
                "ports",
                format!("{} : un port (1 à 65535) ou une plage a-b", truncate(port)),
            ));
        }
    }
    for rule in deny {
        check_networks(&rule.networks, "deny")?;
    }
    Ok((
        allow
            .iter()
            .map(|r| AllowRuleSpec {
                label: r.label.clone(),
                networks: r.networks.clone(),
                ports: r.ports.clone(),
            })
            .collect(),
        deny.iter()
            .map(|r| DenyRuleSpec {
                label: r.label.clone(),
                networks: r.networks.clone(),
            })
            .collect(),
    ))
}

fn is_wide(network: &str) -> bool {
    let (address, prefix) = network.split_once('/').unwrap_or((network, "128"));
    prefix
        .parse::<u8>()
        .is_ok_and(|p| p < if address.contains(':') { 48 } else { 16 })
}

/// The advice that `spec` goes against, codes separated by commas.
fn advice(spec: &PolicySpec) -> Option<String> {
    let wide = spec
        .allow
        .iter()
        .flat_map(|r| &r.networks)
        .any(|n| is_wide(n));
    let codes: Vec<&str> = [(wide, WIDE_NETWORK), (spec.own_host, OWN_HOST)]
        .into_iter()
        .filter_map(|(against, code)| against.then_some(code))
        .collect();
    (!codes.is_empty()).then(|| codes.join(","))
}

/// Stores `spec` as the scope of `group`, once compiled as the agents do.
async fn write_scope(
    tx: &mut Tx<'_>,
    group: Uuid,
    spec: &mut PolicySpec,
) -> Result<u64, GatewayError> {
    spec.gateway_group = group.to_string();
    check_policy(spec).map_err(|e| match e {
        CoreError::Invalid(message) => GatewayError::Field("allow", message),
        e => GatewayError::Core(e),
    })?;
    let json =
        serde_json::to_string(spec).map_err(|e| CoreError::Invalid(format!("politique : {e}")))?;
    let version = sqlx::query_scalar!(
        r#"UPDATE gateway_group
           SET policy = $2, policy_version = nextval('push_version'), updated_at = now()
           WHERE id = $1::text::uuid RETURNING policy_version AS "version!""#,
        group.to_string(),
        json,
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(u64::try_from(version).unwrap_or(0))
}

/// Creates a group, with its scope if `new` gives one.
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn create(pool: &PgPool, by: Admin, new: &NewGatewayGroup) -> Result<Uuid, GatewayError> {
    check_names(&new.ssh_names)?;
    let (allow, _) = rules(&new.allow, &[])?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO gateway_group (id, name, ssh_host_names) VALUES ($1::text::uuid, $2, $3)",
        id.to_string(),
        new.name,
        &new.ssh_names,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique("ce groupe"))?;
    let mut event = by
        .event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, new.name.as_str())
        .text(field::HOST_NAMES, truncate(&new.ssh_names.join(",")));
    if !allow.is_empty() || new.own_host {
        let mut spec = PolicySpec {
            allow,
            own_host: new.own_host,
            ..PolicySpec::default()
        };
        let advice = advice(&spec);
        let version = write_scope(&mut tx, id, &mut spec).await?;
        event = event.u64(field::POLICY_VERSION, version);
        if let Some(code) = advice {
            event = event.text(field::ADVICE, code);
        }
    }
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    commit_granting(tx, event).await?;
    tracing::info!(event = "gateway_group.updated", group = %id, "groupe créé");
    Ok(id)
}

fn check_names(names: &[String]) -> Result<(), GatewayError> {
    check_host_names(names).map_err(|e| match e {
        CoreError::Invalid(message) => GatewayError::Field("ssh_names", message),
        e => GatewayError::Core(e),
    })
}

/// Gives the group `id` the name `name` and the names `ssh_names` for the
/// SSH clients; the running core certifies the host keys again.
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn change(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    name: &str,
    ssh_names: &[String],
) -> Result<(), GatewayError> {
    check_names(ssh_names)?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let found = sqlx::query!(
        "UPDATE gateway_group SET name = $2, ssh_host_names = $3, updated_at = now()
         WHERE id = $1::text::uuid",
        id.to_string(),
        name,
        ssh_names,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique("ce groupe"))?
    .rows_affected();
    if found == 0 {
        return Err(CoreError::NotFound(format!("groupe {id}")).into());
    }
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    let event = by
        .event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::HOST_NAMES, truncate(&ssh_names.join(",")));
    commit_granting(tx, event).await?;
    tracing::info!(event = "gateway_group.updated", group = %id, "groupe modifié");
    Ok(())
}

/// Replaces what the group `id` may reach and what it never does; the
/// running core pushes it to its machines. What only the commands set (the
/// components of Ostena, the short names) stays.
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn set_scope(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    scope: &GatewayScope,
) -> Result<u64, GatewayError> {
    let (allow, deny) = rules(&scope.allow, &scope.deny)?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let row = sqlx::query!(
        "SELECT name, policy, policy_version FROM gateway_group
         WHERE id = $1::text::uuid FOR UPDATE",
        id.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe {id}")))?;
    if row.policy_version.and_then(|v| u64::try_from(v).ok()) != scope.from_version {
        return Err(GatewayError::Changed);
    }
    let mut spec = PolicySpec {
        allow,
        deny,
        own_host: scope.own_host,
        ..stored(row.policy.as_deref())?
    };
    let advice = advice(&spec);
    let version = write_scope(&mut tx, id, &mut spec).await?;
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    let mut event = by
        .event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, row.name)
        .u64(field::POLICY_VERSION, version);
    if let Some(code) = advice {
        event = event.text(field::ADVICE, code);
    }
    commit_granting(tx, event).await?;
    tracing::info!(event = "gateway_group.updated", group = %id, policy_version = version);
    Ok(version)
}

fn stored(policy: Option<&str>) -> Result<PolicySpec, CoreError> {
    policy.map_or_else(
        || Ok(PolicySpec::default()),
        |json| {
            serde_json::from_str(json)
                .map_err(|e| CoreError::Invalid(format!("politique enregistrée illisible : {e}")))
        },
    )
}

// ----------------------------------------------------------- the machines

/// A token for one new machine of the group `id`, to show once.
///
/// # Errors
///
/// [`GatewayError`]; no token is issued then.
pub async fn issue_token(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    minutes: u32,
) -> Result<EnrollmentSecret, GatewayError> {
    let known = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM gateway_group WHERE id = $1::text::uuid) AS "known!""#,
        id.to_string(),
    )
    .fetch_one(pool)
    .await?;
    if !known {
        return Err(CoreError::NotFound(format!("groupe {id}")).into());
    }
    let ttl = Duration::from_secs(u64::from(minutes) * 60);
    let expires_at = unix_now() + ttl.as_secs();
    let token = store::issue_token_by(pool, by, id, ttl).await?.to_text();
    // SECRET-EXPOSURE: shown once to the administrator who asked for it,
    // over TLS; the database keeps its digest only.
    #[expect(clippy::disallowed_methods)]
    let token = String::from_utf8_lossy(token.expose_secret()).into_owned();
    Ok(EnrollmentSecret { token, expires_at })
}

/// Gives the machine `id` a name to read (`None` clears it).
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn rename(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    display_name: Option<&str>,
) -> Result<(), GatewayError> {
    if display_name.is_some_and(|n| !is_display_name(n)) {
        return Err(GatewayError::Field(
            "display_name",
            "nom affiché : 1 à 64 caractères visibles".into(),
        ));
    }
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let found = sqlx::query!(
        "UPDATE agent SET display_name = $2 WHERE id = $1::text::uuid AND revoked_at IS NULL",
        id.to_string(),
        display_name,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if found == 0 {
        return Err(CoreError::NotFound(format!("agent {id}")).into());
    }
    let event = by
        .event(EventKind::AgentRenamed, actor)
        .uuid(field::AGENT_ID, id.to_bytes())
        .text(field::DISPLAY_NAME, truncate(display_name.unwrap_or("-")));
    commit_granting(tx, event).await?;
    tracing::info!(event = "agent.renamed", agent = %id);
    Ok(())
}

/// Notes that `agent` connected with `version` from `address`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn connected(
    pool: &PgPool,
    agent: Uuid,
    version: &str,
    address: std::net::IpAddr,
) -> Result<(), CoreError> {
    let version: String = truncate(version).chars().take(128).collect();
    sqlx::query!(
        "UPDATE agent SET last_version = nullif($2, ''), last_address = $3,
                last_seen_at = greatest(last_seen_at, $4)
         WHERE id = $1::text::uuid",
        agent.to_string(),
        version,
        address.to_string(),
        i64_of(unix_now()),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Notes that `agents` are connected now, or were until now.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn seen(pool: &PgPool, agents: &[Uuid]) -> Result<(), CoreError> {
    if agents.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = agents.iter().map(Uuid::to_string).collect();
    sqlx::query!(
        "UPDATE agent SET last_seen_at = greatest(last_seen_at, $2)
         WHERE id = ANY ($1::text[]::uuid[])",
        &ids,
        i64_of(unix_now()),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Every group with its machines and the update deposited for them, `link` telling how each is connected.
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::Invalid`] for a stored scope that
/// cannot be read.
pub async fn list(
    pool: &PgPool,
    link: impl Fn(Uuid) -> Option<GatewayLink>,
) -> Result<GatewayList, CoreError> {
    let machines = sqlx::query!(
        r#"SELECT id::text AS "id!", gateway_group::text AS "group!", display_name,
                  extract(epoch FROM enrolled_at)::bigint AS "enrolled_at!",
                  last_version, last_address, last_seen_at
           FROM agent WHERE revoked_at IS NULL ORDER BY enrolled_at, id"#
    )
    .fetch_all(pool)
    .await?;
    let groups = sqlx::query!(
        r#"SELECT g.id::text AS "id!", g.name, g.ssh_host_names, g.policy, g.policy_version,
                  (SELECT count(*) FROM resource r
                    WHERE r.gateway_group = g.id AND r.disabled_at IS NULL) AS "destinations!"
           FROM gateway_group g ORDER BY g.name"#
    )
    .fetch_all(pool)
    .await?;
    let release = agent_updates::offered(pool).await?;
    let mut updates = agent_updates::of_machines(pool, release.as_ref()).await?;
    let now = unix_now();
    let groups = groups
        .into_iter()
        .map(|g| {
            let spec = stored(g.policy.as_deref())?;
            let mut own = Vec::new();
            for m in machines.iter().filter(|m| m.group == g.id) {
                // Revoked between the two readings.
                let Some(update) = updates.remove(&m.id) else {
                    continue;
                };
                let link = link(uuid(&m.id)?);
                own.push(GatewayMachine {
                    id: m.id.clone(),
                    display_name: m.display_name.clone(),
                    enrolled_at: u64::try_from(m.enrolled_at).unwrap_or(0),
                    version: m.last_version.clone(),
                    address: m.last_address.clone(),
                    last_seen_at: if link.is_some() {
                        Some(now)
                    } else {
                        m.last_seen_at.and_then(|t| u64::try_from(t).ok())
                    },
                    link,
                    update,
                });
            }
            Ok(GatewayGroup {
                id: g.id,
                name: g.name,
                ssh_names: g.ssh_host_names,
                scope_version: g.policy_version.and_then(|v| u64::try_from(v).ok()),
                allow: spec
                    .allow
                    .into_iter()
                    .map(|r| AllowedNetworks {
                        label: r.label,
                        networks: r.networks,
                        ports: r.ports,
                    })
                    .collect(),
                deny: spec
                    .deny
                    .into_iter()
                    .map(|r| RefusedNetworks {
                        label: r.label,
                        networks: r.networks,
                    })
                    .collect(),
                own_host: spec.own_host,
                destinations: u32::try_from(g.destinations).unwrap_or(u32::MAX),
                machines: own,
            })
        })
        .collect::<Result<_, CoreError>>()?;
    Ok(GatewayList {
        version: env!("CARGO_PKG_VERSION").into(),
        release,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wide_network_is_advised_against() {
        for (network, wide) in [
            ("0.0.0.0/0", true),
            ("10.0.0.0/8", true),
            ("10.1.0.0/16", false),
            ("10.1.2.3", false),
            ("::/0", true),
            ("fd00::/47", true),
            ("fd00::/48", false),
            ("fd00::1", false),
        ] {
            assert_eq!(is_wide(network), wide, "{network}");
        }
    }

    #[test]
    fn a_line_names_its_field() {
        let allow = |network: &str, port: &str| {
            rules(
                &[AllowedNetworks {
                    label: None,
                    networks: vec![network.into()],
                    ports: vec![port.into()],
                }],
                &[],
            )
        };
        assert!(allow("10.0.0.0/24", "8000-8100").is_ok());
        assert!(matches!(
            allow("10.0.0.1/24", "22"),
            Err(GatewayError::Field("allow", _))
        ));
        assert!(matches!(
            allow("10.0.0.0/24", "ssh"),
            Err(GatewayError::Field("ports", _))
        ));
    }
}
