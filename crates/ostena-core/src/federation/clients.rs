//! The applications that trust Ostena (ADR-0047), managed by `ostena core
//! federation`: a resource of the inventory, where it lives and how it
//! proves who it is. Its accounts and its rules are those of any resource.

use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_authn::provider::{MAX_REDIRECT_URI, RESERVED_CLAIMS};
use ostena_authn::saml_provider::is_entity_id;
use ostena_common::config::parse_https_url;
use ostena_common::secret::SecretString;
use ostena_crypto::assertion::{Algorithm, PublicKey};
use ostena_crypto::p256::VerifyingKey;
use ostena_tunnel::Uuid;
use ostena_webproxy::url::AppOrigin;
use sqlx::PgPool;

use super::saml::request_key;
use super::{new_id, new_token};
use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::identity::sync::is_unique_violation;
use crate::store::{notify_audit, truncate, uuid};

/// What a secret starts with: found by the scanners of leaked secrets.
const SECRET_PREFIX: &str = "ostena-app-";
const MAX_REDIRECT_URIS: usize = 8;
const MAX_ATTRIBUTES: usize = 16;
const MAX_REQUEST_KEY: usize = 16 * 1024;
/// What the value of an attribute may name.
const NAMES: [&str; 3] = ["{account}", "{user.name}", "{user.display_name}"];

/// How the persons reach an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached<'a> {
    /// Directly, from their browser: a resource is made for it.
    Directly {
        /// The gateway group of that resource.
        group: &'a str,
        /// Where the portal sends the person.
        start_url: &'a str,
    },
    /// By an agent only: a web application already in the inventory
    /// (ADR-0030), whose assertion the agent carries.
    ByAgent,
}

/// An application to declare.
#[derive(Debug, Clone, Copy)]
pub struct NewClient<'a> {
    /// Its resource.
    pub resource: &'a str,
    /// How it is reached.
    pub reached: Reached<'a>,
    /// Where it gets its codes.
    pub redirect_uris: &'a [String],
    /// Where it is told of the end of a session.
    pub logout_url: Option<&'a str>,
    /// The key of its `private_key_jwt`; without, a secret is drawn.
    pub key: Option<&'a VerifyingKey>,
    /// Whether it must use PKCE.
    pub pkce_required: bool,
    /// Whether it only verifies RSA.
    pub rsa: bool,
    /// `claim=value`.
    pub attributes: &'a [String],
}

/// An application to declare, by SAML 2.0.
#[derive(Debug, Clone, Copy)]
pub struct NewSamlClient<'a> {
    /// Its resource.
    pub resource: &'a str,
    /// How it is reached.
    pub reached: Reached<'a>,
    /// What it calls itself (`entityID`).
    pub entity_id: &'a str,
    /// Where it gets its assertions.
    pub acs_url: &'a str,
    /// The certificate or the key (PEM) that signs its requests: an
    /// unsigned one is then refused.
    pub request_key: Option<&'a str>,
    /// Whether it only knows RSA.
    pub rsa: bool,
    /// `name=value`.
    pub attributes: &'a [String],
}

/// One application, for `ostena core federation list`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "the columns of a listing")]
pub struct ClientRow {
    /// Its `client_id`.
    pub id: String,
    /// Its `entityID`, by SAML; `None`: by `OpenID` Connect.
    pub entity_id: Option<String>,
    /// Its resource.
    pub resource: String,
    /// Where it gets its codes, or its assertions.
    pub redirect_uris: Vec<String>,
    /// Whether it signs: `private_key_jwt` rather than a secret, or its
    /// SAML requests.
    pub key: bool,
    /// Whether it must use PKCE.
    pub pkce_required: bool,
    /// What its assertions are signed with, `ES256` or `RS256`.
    pub algorithm: &'static str,
    /// Whether it is told of the end of a session.
    pub logout: bool,
    /// Whether it is opened by an agent only.
    pub by_agent: bool,
}

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::Invalid(message.into())
}

/// `url` as an application is reached at: `https`, without fragment.
fn https(what: &str, url: &str) -> Result<(String, u16), CoreError> {
    let bad = |e: &str| invalid(format!("{what} « {} » : {e}", url.escape_debug()));
    if url.len() > MAX_REDIRECT_URI || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("1 024 caractères ASCII visibles au plus"));
    }
    if url.contains('#') {
        return Err(bad("sans fragment (#)"));
    }
    let (host, port, _) = parse_https_url(url).map_err(|e| bad(&e))?;
    Ok((host, port))
}

/// The claim and the value of an attribute, as declared.
pub(super) fn attribute(text: &str) -> Result<(&str, &str), CoreError> {
    let bad = |e: &str| invalid(format!("attribut « {} » : {e}", text.escape_debug()));
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| bad("<nom>=<valeur> attendu"))?;
    let name_ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b));
    if !name_ok || RESERVED_CLAIMS.contains(&name) {
        return Err(bad("nom réservé, ou autre que lettres, chiffres et _-.:/"));
    }
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(bad("valeur de 1 à 256 octets attendue"));
    }
    let rest = NAMES.iter().fold(value.to_owned(), |v, n| v.replace(n, ""));
    if rest.contains(['{', '}']) {
        return Err(bad(&format!("seuls {} se remplacent", NAMES.join(", "))));
    }
    Ok((name, value))
}

impl Reached<'_> {
    fn check(&self) -> Result<(), CoreError> {
        match self {
            Self::Directly { start_url, .. } => https("adresse de départ", start_url).map(|_| ()),
            Self::ByAgent => Ok(()),
        }
    }

    /// The resource of the application and where it starts; `returns`, the
    /// addresses the assertions go to, are its own when an agent takes them
    /// there.
    async fn resource(
        &self,
        tx: &mut Tx<'_>,
        actor: &str,
        name: &str,
        returns: &[&str],
    ) -> Result<(Uuid, String), CoreError> {
        let (group, start_url) = match *self {
            Self::Directly { group, start_url } => (group, start_url),
            Self::ByAgent => return web_resource(tx, name, returns).await,
        };
        let (host, port) = https("adresse de départ", start_url)?;
        let id =
            crate::inventory::add_federated_resource(tx, actor, (name, &host, port), group).await?;
        Ok((id, start_url.to_owned()))
    }
}

/// The web application `name` of the inventory, opened by an agent.
async fn web_resource(
    tx: &mut Tx<'_>,
    name: &str,
    returns: &[&str],
) -> Result<(Uuid, String), CoreError> {
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", web_origins AS "origins!",
                  web_auth = 'none' AS "nobody!" FROM resource
           WHERE name = $1 AND disabled_at IS NULL AND web_mode IS NOT NULL
             AND web_origins IS NOT NULL
           FOR UPDATE"#,
        name,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("application web {name}, ouverte par un agent")))?;
    if !row.nobody {
        return Err(invalid(
            "l'agent rejoue déjà un compte dans cette application : l'inscrire sans (--web-auth none)",
        ));
    }
    let origins: Vec<AppOrigin> = row
        .origins
        .iter()
        .filter_map(|o| AppOrigin::parse(o).ok())
        .collect();
    for url in returns {
        if !within(&origins, url) {
            return Err(invalid(format!(
                "adresse de retour « {} » : hors des origines de l'application",
                url.escape_debug()
            )));
        }
    }
    let first = row.origins.first().cloned().unwrap_or_default();
    Ok((uuid(&row.id)?, format!("{first}/")))
}

/// Whether `url` is an address of one of `origins`.
fn within(origins: &[AppOrigin], url: &str) -> bool {
    let end = url
        .get("https://".len()..)
        .and_then(|rest| rest.find(['/', '?']))
        .map_or(url.len(), |at| at + "https://".len());
    AppOrigin::parse(&url[..end]).is_ok_and(|origin| origins.contains(&origin))
}

fn check(client: &NewClient<'_>) -> Result<(), CoreError> {
    client.reached.check()?;
    if !(1..=MAX_REDIRECT_URIS).contains(&client.redirect_uris.len()) {
        return Err(invalid(format!(
            "de 1 à {MAX_REDIRECT_URIS} adresses de retour attendues"
        )));
    }
    for uri in client.redirect_uris {
        https("adresse de retour", uri)?;
    }
    if let Some(url) = client.logout_url {
        https("adresse de déconnexion", url)?;
    }
    check_attributes(client.attributes)
}

fn check_attributes(attributes: &[String]) -> Result<(), CoreError> {
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(invalid(format!("{MAX_ATTRIBUTES} attributs au plus")));
    }
    for text in attributes {
        attribute(text)?;
    }
    Ok(())
}

/// The key that signs the requests: RSA only for an application admitted
/// to it (ADR-0009).
fn check_request_key(pem: &str, rsa: bool) -> Result<(), CoreError> {
    if pem.len() > MAX_REQUEST_KEY {
        return Err(invalid("clé des demandes : 16 Kio au plus"));
    }
    match request_key(pem)? {
        PublicKey::P256(_) => Ok(()),
        ref key if rsa && key.fits(Algorithm::Rs256) => Ok(()),
        PublicKey::Rsa { .. } => Err(invalid(
            "clé des demandes : ECDSA P-256 attendue, ou RSA pour une application admise en RSA",
        )),
    }
}

fn check_saml(client: &NewSamlClient<'_>) -> Result<(), CoreError> {
    client.reached.check()?;
    https("adresse de retour", client.acs_url)?;
    if !is_entity_id(client.entity_id) {
        return Err(invalid(
            "entityID : 1 à 1 024 caractères ASCII visibles attendus",
        ));
    }
    if let Some(pem) = client.request_key {
        check_request_key(pem, client.rsa)?;
    }
    check_attributes(client.attributes)
}

fn changed(actor: &str, id: Uuid, resource: &str, change: &'static str) -> Event {
    Event::new(
        EventKind::FederationClientChanged,
        Outcome::Success,
        ostena_audit::ActorKind::Admin,
        actor,
    )
    .uuid(field::FEDERATION_CLIENT, id.to_bytes())
    .text(field::RESOURCE, truncate(resource))
    .text(field::FEDERATION_CHANGE, change)
}

async fn commit(mut tx: Tx<'_>, event: Event) -> Result<(), CoreError> {
    notify_audit(&mut tx).await?;
    // Granting, last statement before the commit.
    audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// A resource, or an `entityID`, is that of one application.
fn taken(e: sqlx::Error) -> CoreError {
    if !is_unique_violation(&e) {
        return e.into();
    }
    let constraint = e.as_database_error().and_then(|e| e.constraint());
    invalid(if constraint == Some("federation_client_resource") {
        "cette ressource fait déjà confiance à Ostena"
    } else {
        "une autre application porte déjà cet entityID"
    })
}

/// Declares `client`: its resource, its `client_id`, and its secret unless
/// it has a key.
///
/// # Errors
///
/// [`CoreError::Invalid`], [`CoreError::NotFound`] for an unknown group,
/// [`CoreError::AuditWrite`], [`CoreError::Database`].
pub async fn add(
    pool: &PgPool,
    client: &NewClient<'_>,
) -> Result<(Uuid, Option<SecretString>), CoreError> {
    check(client)?;
    let id = new_id()?;
    let secret = match client.key {
        Some(_) => None,
        None => Some(new_token(SECRET_PREFIX)?),
    };
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let returns: Vec<&str> = client.redirect_uris.iter().map(String::as_str).collect();
    let (resource, start_url) = client
        .reached
        .resource(&mut tx, &actor, client.resource, &returns)
        .await?;
    sqlx::query!(
        "INSERT INTO federation_client (id, resource_id, start_url, redirect_uris, secret_sha256,
                                        key_p256, pkce_required, rsa, logout_url, attributes,
                                        created_by)
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        id.to_string(),
        resource.to_string(),
        start_url,
        client.redirect_uris,
        secret.as_ref().map(|(_, digest)| digest.to_vec()),
        client.key.map(|k| k.to_bytes().to_vec()),
        client.pkce_required,
        client.rsa,
        client.logout_url,
        client.attributes,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(taken)?;
    let event = changed(&actor, id, client.resource, "added")
        .uuid(field::RESOURCE_ID, resource.to_bytes())
        .text(
            field::REDIRECT_URIS,
            truncate(&client.redirect_uris.join(" ")),
        )
        .text(
            field::AUTH_METHOD,
            if client.key.is_some() {
                "private_key_jwt"
            } else {
                "client_secret"
            },
        )
        .text(field::SIGNATURE_ALGORITHM, algorithm(client.rsa))
        .bool(field::PKCE_REQUIRED, client.pkce_required);
    commit(tx, event).await?;
    if client.rsa || !client.pkce_required {
        tracing::warn!(
            event = "federation.client_weakened",
            client = %id,
            rsa = client.rsa,
            pkce = client.pkce_required,
            "application fédérée avec un écart admis (ADR-0047)"
        );
    }
    Ok((id, secret.map(|(text, _)| text)))
}

/// Declares `client`, an application of SAML 2.0: its resource.
///
/// # Errors
///
/// As [`add`].
pub async fn add_saml(pool: &PgPool, client: &NewSamlClient<'_>) -> Result<Uuid, CoreError> {
    check_saml(client)?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let (resource, start_url) = client
        .reached
        .resource(&mut tx, &actor, client.resource, &[client.acs_url])
        .await?;
    sqlx::query!(
        "INSERT INTO federation_client (id, resource_id, protocol, start_url, redirect_uris,
                                        entity_id, request_key, rsa, attributes, created_by)
         VALUES ($1::text::uuid, $2::text::uuid, 'saml', $3, ARRAY[$4::text], $5, $6, $7, $8, $9)",
        id.to_string(),
        resource.to_string(),
        start_url,
        client.acs_url,
        client.entity_id,
        client.request_key,
        client.rsa,
        client.attributes,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(taken)?;
    let event = changed(&actor, id, client.resource, "added")
        .uuid(field::RESOURCE_ID, resource.to_bytes())
        .text(field::REDIRECT_URIS, truncate(client.acs_url))
        .text(
            field::AUTH_METHOD,
            if client.request_key.is_some() {
                "saml_signed_request"
            } else {
                "saml"
            },
        )
        .text(field::SIGNATURE_ALGORITHM, algorithm(client.rsa));
    commit(tx, event).await?;
    if client.rsa {
        tracing::warn!(
            event = "federation.client_weakened",
            client = %id,
            rsa = true,
            "application fédérée avec un écart admis (ADR-0047)"
        );
    }
    Ok(id)
}

/// Gives the SAML application of `resource` another key for its requests;
/// `None`: they are no longer signed.
///
/// # Errors
///
/// As [`add`].
pub async fn renew_request_key(
    pool: &PgPool,
    resource: &str,
    pem: Option<&str>,
) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let id = of_resource(&mut tx, resource, "saml").await?;
    let rsa = sqlx::query_scalar!(
        "SELECT rsa FROM federation_client WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    if let Some(pem) = pem {
        check_request_key(pem, rsa)?;
    }
    sqlx::query!(
        "UPDATE federation_client SET request_key = $2 WHERE id = $1::text::uuid",
        id.to_string(),
        pem,
    )
    .execute(&mut *tx)
    .await?;
    let change = if pem.is_some() {
        "request_certificate"
    } else {
        "unsigned_requests"
    };
    commit(tx, changed(&actor, id, resource, change)).await
}

/// The name of the algorithm that signs for an application.
const fn algorithm(rsa: bool) -> &'static str {
    if rsa { "RS256" } else { "ES256" }
}

/// The application of `resource` declared by `protocol` (any, if empty),
/// locked.
async fn of_resource(tx: &mut Tx<'_>, resource: &str, protocol: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT c.id::text AS "id!" FROM federation_client c
           JOIN resource r ON r.id = c.resource_id
           WHERE r.name = $1 AND c.removed_at IS NULL AND $2 IN ('', c.protocol)
           FOR UPDATE OF c"#,
        resource,
        protocol,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("application fédérée {resource}")))?;
    uuid(&id)
}

/// Gives the application of `resource` a new way to prove who it is: `key`,
/// or a new secret. The former one stops at once.
///
/// # Errors
///
/// As [`add`].
pub async fn renew(
    pool: &PgPool,
    resource: &str,
    key: Option<&VerifyingKey>,
) -> Result<Option<SecretString>, CoreError> {
    let secret = match key {
        Some(_) => None,
        None => Some(new_token(SECRET_PREFIX)?),
    };
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let id = of_resource(&mut tx, resource, "oidc").await?;
    sqlx::query!(
        "UPDATE federation_client SET secret_sha256 = $2, key_p256 = $3 WHERE id = $1::text::uuid",
        id.to_string(),
        secret.as_ref().map(|(_, digest)| digest.to_vec()),
        key.map(|k| k.to_bytes().to_vec()),
    )
    .execute(&mut *tx)
    .await?;
    commit(tx, changed(&actor, id, resource, "secret")).await?;
    Ok(secret.map(|(text, _)| text))
}

/// The application of `resource` trusts Ostena no more: its open sessions
/// end. Its resource stays, with its history.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`],
/// [`CoreError::Database`].
pub async fn remove(pool: &PgPool, resource: &str) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let id = of_resource(&mut tx, resource, "").await?;
    sqlx::query!(
        "UPDATE federation_client SET removed_at = now() WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    commit(tx, changed(&actor, id, resource, "removed")).await
}

/// The declared applications, by resource.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool) -> Result<Vec<ClientRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT c.id::text AS "id!", c.entity_id, r.name, c.redirect_uris,
                  c.key_p256 IS NOT NULL OR c.request_key IS NOT NULL AS "key!", c.pkce_required, c.rsa,
                  c.logout_url IS NOT NULL AS "logout!", r.web_mode IS NOT NULL AS "by_agent!"
           FROM federation_client c JOIN resource r ON r.id = c.resource_id
           WHERE c.removed_at IS NULL ORDER BY r.name"#
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ClientRow {
            id: r.id,
            entity_id: r.entity_id,
            resource: r.name,
            redirect_uris: r.redirect_uris,
            key: r.key,
            pkce_required: r.pkce_required,
            algorithm: algorithm(r.rsa),
            logout: r.logout,
            by_agent: r.by_agent,
        })
        .collect())
}

/// Names the applications that weaken something, at every start.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn log_weakened(pool: &PgPool) -> Result<(), CoreError> {
    for client in list(pool).await? {
        if client.algorithm == "RS256" || !client.pkce_required {
            tracing::warn!(
                event = "federation.client_weakened",
                resource = %client.resource,
                rsa = client.algorithm == "RS256",
                pkce = client.pkce_required,
                "application fédérée avec un écart admis (ADR-0047)"
            );
        }
    }
    Ok(())
}

/// Whether `jti` of `client` is seen for the first time; remembered until
/// `expires_at`.
pub(super) async fn first_use(
    tx: &mut Tx<'_>,
    client: Uuid,
    jti: &str,
    expires_at: i64,
) -> Result<bool, CoreError> {
    let inserted = sqlx::query!(
        "INSERT INTO federation_assertion (client_id, jti, expires_at)
         VALUES ($1::text::uuid, $2, $3) ON CONFLICT DO NOTHING",
        client.to_string(),
        jti,
        expires_at,
    )
    .execute(&mut **tx)
    .await;
    match inserted {
        Ok(done) => Ok(done.rows_affected() == 1),
        Err(e) if is_unique_violation(&e) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_application_is_checked() {
        let uris = ["https://app.example/cb".to_owned()];
        let attributes = [
            "groups=admins".to_owned(),
            "name={user.name} ({account})".to_owned(),
        ];
        let good = NewClient {
            resource: "app",
            reached: Reached::Directly {
                group: "siege",
                start_url: "https://app.example:8443/login",
            },
            redirect_uris: &uris,
            logout_url: Some("https://app.example/logout"),
            key: None,
            pkce_required: true,
            rsa: false,
            attributes: &attributes,
        };
        check(&good).unwrap();
        for bad in [
            NewClient {
                reached: Reached::Directly {
                    group: "siege",
                    start_url: "http://app.example/",
                },
                ..good
            },
            NewClient {
                redirect_uris: &[],
                ..good
            },
            NewClient {
                redirect_uris: &["https://app.example/cb#x".to_owned()],
                ..good
            },
            NewClient {
                redirect_uris: &["https://app.example/c b".to_owned()],
                ..good
            },
            NewClient {
                logout_url: Some("https:///"),
                ..good
            },
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_agent_takes_the_assertions_to_the_application_only() {
        let origins = [
            AppOrigin::parse("https://app.example").unwrap(),
            AppOrigin::parse("https://sso.app.example:8443").unwrap(),
        ];
        for url in [
            "https://app.example/cb",
            "https://APP.example:443?x",
            "https://sso.app.example:8443/acs",
            "https://app.example",
        ] {
            assert!(within(&origins, url), "{url}");
        }
        for url in [
            "https://app.example:8443/cb",
            "https://app.example.evil/cb",
            "https://app.example@evil/cb",
            "http://app.example/cb",
            "https://",
            "é",
        ] {
            assert!(!within(&origins, url), "{url}");
        }
    }

    #[test]
    fn a_saml_application_is_checked() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use ostena_crypto::assertion::testing::IssuerKey;

        let pem = |key: IssuerKey| {
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(key.spki())
            )
        };
        let (p256, rsa) = (pem(IssuerKey::p256()), pem(IssuerKey::rsa()));
        let good = NewSamlClient {
            resource: "app",
            reached: Reached::ByAgent,
            entity_id: "urn:app:example",
            acs_url: "https://app.example/acs",
            request_key: Some(&p256),
            rsa: false,
            attributes: &[],
        };
        check_saml(&good).unwrap();
        // RSA, for its requests too, only where it is admitted.
        let admitted = NewSamlClient {
            request_key: Some(&rsa),
            rsa: true,
            ..good
        };
        check_saml(&admitted).unwrap();
        let two = format!("{p256}{p256}");
        for bad in [
            NewSamlClient {
                rsa: false,
                ..admitted
            },
            NewSamlClient {
                request_key: Some(&two),
                ..good
            },
            NewSamlClient {
                request_key: Some("no key"),
                ..good
            },
            NewSamlClient {
                entity_id: "an app",
                ..good
            },
            NewSamlClient {
                acs_url: "http://app.example/acs",
                ..good
            },
        ] {
            assert!(check_saml(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_attribute_never_takes_a_reserved_name() {
        assert_eq!(attribute("groups=a=b").unwrap(), ("groups", "a=b"));
        for bad in [
            "sub=root",
            "groups",
            "groups=",
            "=x",
            "a b=c",
            "g={user.mail}",
            "g={account",
        ] {
            assert!(attribute(bad).is_err(), "{bad}");
        }
    }
}
