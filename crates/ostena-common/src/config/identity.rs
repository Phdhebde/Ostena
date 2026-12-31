//! `[core.identity]`: the identity sources of the core (ADR-0021): LDAPS
//! directories read in read-only mode, besides the local accounts.
//!
//! Plain LDAP and StartTLS do not exist: a server address must be
//! `ldaps://` (`CFG-V020` otherwise, in every mode). The search filters are
//! read by the core at start (their syntax belongs to the LDAP client).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::core::KeySource;
use super::validation::{Code, Violation};

/// Name of the source of the local accounts, reserved.
pub const LOCAL_SOURCE: &str = "local";
/// Default interval of the check of the users with an open session, s.
pub const DEFAULT_CHECK_INTERVAL_SECS: u32 = 20;
/// Default interval of the full synchronisation of a source, s.
pub const DEFAULT_SYNC_INTERVAL_SECS: u32 = 900;
/// Default TCP and TLS connection timeout towards a directory, s.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u32 = 5;
/// Default timeout of one LDAP operation, s.
pub const DEFAULT_OPERATION_TIMEOUT_SECS: u32 = 10;
/// Default LDAPS port.
pub const LDAPS_PORT: u16 = 636;

const fn default_check() -> u32 {
    DEFAULT_CHECK_INTERVAL_SECS
}

const fn default_sync() -> u32 {
    DEFAULT_SYNC_INTERVAL_SECS
}

const fn default_connect() -> u32 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

const fn default_operation() -> u32 {
    DEFAULT_OPERATION_TIMEOUT_SECS
}

const fn yes() -> bool {
    true
}

/// `[core.identity]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreIdentityConfig {
    /// Source of a login name without `source/` nor `@suffix`; absent, such
    /// a name is a local account.
    #[serde(default)]
    pub default_source: Option<String>,
    /// Interval of the check of the users that hold an open login session
    /// (disabled, deleted, password changed, out of the allowed groups),
    /// 5 to 50 s: a user disabled in a directory loses their sessions within
    /// this interval and the time of one search.
    #[serde(default = "default_check")]
    pub check_interval_secs: u32,
    /// Interval of the full synchronisation of each source, 60 to 86 400 s.
    #[serde(default = "default_sync")]
    pub sync_interval_secs: u32,
    /// The LDAPS directories, 0 to 16.
    #[serde(default)]
    pub ldap: Vec<LdapSourceConfig>,
    /// The `OpenID` Connect providers, 0 to 16 (portal only).
    #[serde(default)]
    pub oidc: Vec<OidcSourceConfig>,
    /// The SAML 2.0 identity providers, 0 to 16 (portal only).
    #[serde(default)]
    pub saml: Vec<SamlSourceConfig>,
    /// The Kerberos realms whose tickets open a portal session (SPNEGO),
    /// 0 to 16, each tied to a directory.
    #[serde(default)]
    pub kerberos: Vec<KerberosRealmConfig>,
    /// The signing key of the SAML requests of the core (ECDSA P-256,
    /// PKCS#8 PEM, `ostena ca key new`), required as soon as a provider
    /// sets `sign_requests`; its public key is given to these providers.
    #[serde(default)]
    pub saml_signing_key: Option<KeySource>,
    /// The RADIUS sources of the second factor, 0 to 16, each serving
    /// directories whose users then give a RADIUS code instead of a TOTP
    /// code.
    #[serde(default)]
    pub radius: Vec<RadiusSourceConfig>,
}

/// Default `RadSec` port (RFC 6614).
pub const RADSEC_PORT: u16 = 2083;
/// Default timeout of one RADIUS server, s.
pub const DEFAULT_RADIUS_TIMEOUT_SECS: u32 = 5;

const fn default_radius_timeout() -> u32 {
    DEFAULT_RADIUS_TIMEOUT_SECS
}

fn default_nas_identifier() -> String {
    "ostena".into()
}

/// `[[core.identity.radius]]`: RADIUS servers checking the second factor
/// of the users of some directories (ADR-0021, amendment of 2026-11-30).
/// RADIUS/1.1 (RFC 9765) over `RadSec` (RFC 6614) only: classic RADIUS
/// (UDP, MD5) does not exist here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadiusSourceConfig {
    /// Name of the RADIUS source, `[a-z0-9][a-z0-9-]{0,31}` (logs, audit).
    pub name: String,
    /// The directories (`[[core.identity.ldap]]`) whose users give their
    /// second factor to these servers; a directory in one RADIUS source at
    /// most. The `User-Name` sent is the login of the user in its
    /// directory (`jdupont`).
    pub directories: Vec<String>,
    /// `radsec://host[:port]` (port 2083 by default), 1 to 8, tried in
    /// order while unreachable.
    pub servers: Vec<String>,
    /// CA bundle (PEM) of the server certificates: the only trust.
    pub ca_bundle: PathBuf,
    /// Name checked in every server certificate, the host of each server
    /// by default.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Certificate chain (PEM) presented by the core (mutual TLS, always).
    pub certificate: PathBuf,
    /// Its ECDSA P-256 private key: a systemd credential, or a file
    /// readable by the service account only.
    pub private_key: KeySource,
    /// `NAS-Identifier` of the requests.
    #[serde(default = "default_nas_identifier")]
    pub nas_identifier: String,
    /// Time allowed to one server (connection, TLS, answer), 1 to 30 s.
    #[serde(default = "default_radius_timeout")]
    pub timeout_secs: u32,
}

/// A server address of a RADIUS source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadsecServer {
    /// Host name or IP address (without brackets).
    pub host: String,
    /// Port.
    pub port: u16,
}

impl RadsecServer {
    /// Reads `radsec://host[:port][/]`.
    ///
    /// # Errors
    ///
    /// A message in French: another scheme (classic RADIUS is refused), no
    /// host, a bad port, a path.
    pub fn parse(url: &str) -> Result<Self, String> {
        let lower = url.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("radsec://").map(|_| &url[9..]) else {
            return Err(
                "radsec://hôte[:port] attendu (RADIUS/1.1 sur TLS ; RADIUS UDP refusé)".into(),
            );
        };
        let (host, port) = host_port(rest, RADSEC_PORT, "radsec")?;
        Ok(Self { host, port })
    }
}

impl CoreIdentityConfig {
    /// Every source name, directories and providers.
    pub fn source_names(&self) -> impl Iterator<Item = &str> {
        self.ldap
            .iter()
            .map(|s| s.name.as_str())
            .chain(self.oidc.iter().map(|s| s.name.as_str()))
            .chain(self.saml.iter().map(|s| s.name.as_str()))
    }
}

/// Default clock tolerance of the assertions of a provider, s.
pub const DEFAULT_CLOCK_SKEW_SECS: u32 = 60;

const fn default_skew() -> u32 {
    DEFAULT_CLOCK_SKEW_SECS
}

fn default_algorithms() -> Vec<String> {
    vec!["ES256".to_owned()]
}

fn default_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "profile".to_owned()]
}

fn default_username_claim() -> String {
    "preferred_username".to_owned()
}

/// The signature algorithms an identity provider may use: `ES256`
/// (default), and the accepted deviation `RS256`, `PS256` (ADR-0009,
/// `CFG-P025`).
pub const ASSERTION_ALGORITHMS: [&str; 3] = ["ES256", "RS256", "PS256"];

/// `[[core.identity.oidc]]`: one `OpenID` Connect provider, for the logins
/// of the portal (authorization code flow with PKCE). Static: every
/// endpoint is configured, nothing is discovered.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSourceConfig {
    /// Name of the source, as for a directory: the prefix of its users.
    pub name: String,
    /// The label of the login button of the portal (default: the name).
    #[serde(default)]
    pub label: Option<String>,
    /// The exact issuer (`iss`), `https://…`.
    pub issuer: String,
    /// The client identifier registered at the provider.
    pub client_id: String,
    /// The client secret (`client_secret_basic`): a systemd credential, or
    /// a file readable by the service account only.
    pub client_secret: KeySource,
    /// The authorization endpoint, `https://…`.
    pub authorization_endpoint: String,
    /// The token endpoint, `https://…`.
    pub token_endpoint: String,
    /// The JWK set endpoint, `https://…`; or `jwks_file`, or both (the file
    /// first, the endpoint for the keys it does not hold).
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// The JWK set of the provider, in a file (fully offline setup).
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
    /// The end-session endpoint (RP-initiated logout), `https://…`.
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    /// The CA bundle (PEM) of the endpoints: the only trust anchors.
    pub ca_bundle: PathBuf,
    /// Lowest TLS version offered to the endpoints: `"1.3"` (default) or
    /// `"1.2"` (`CFG-P021`, as for a directory).
    #[serde(default)]
    pub tls_min_version: DirectoryTlsVersion,
    /// Admitted signature algorithms of the tokens: `["ES256"]` by
    /// default; `"RS256"`, `"PS256"` are an accepted deviation
    /// (`CFG-P025`, ADR-0009).
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    /// Scopes asked; `openid` is required.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The claim of the login name (`preferred_username` by default).
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// The claim of the groups, if the provider sends them.
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Only the users of a group named by a rule are admitted (default).
    #[serde(default = "yes")]
    pub require_group: bool,
    /// Group rules: a value of the groups claim gives a group of users of
    /// the core (0 to 256).
    #[serde(default)]
    pub groups: Vec<ClaimGroupRule>,
    /// `acr` values that attest a strong authentication at the provider:
    /// the second factor of the core is then not asked.
    #[serde(default)]
    pub strong_acr: Vec<String>,
    /// `amr` values that attest a strong authentication (`mfa`, `hwk`…).
    #[serde(default)]
    pub strong_amr: Vec<String>,
    /// `acr_values` sent with the authorization request, if any.
    #[serde(default)]
    pub acr_values: Option<String>,
    /// Largest age of the authentication at the provider (`max_age`), s.
    #[serde(default)]
    pub max_age_secs: Option<u32>,
    /// Clock tolerance, 0 to 300 s.
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u32,
    /// TCP and TLS connection timeout of the endpoints, 1 to 30 s.
    #[serde(default = "default_connect")]
    pub connect_timeout_secs: u32,
}

/// The signature algorithms of the XML signatures of a SAML provider:
/// `ES256` (ECDSA P-256 with SHA-256, default) and the accepted deviation
/// `RS256` (RSA PKCS#1 v1.5 with SHA-256, ADR-0009, `CFG-P025`).
pub const SAML_ALGORITHMS: [&str; 2] = ["ES256", "RS256"];

/// Shortest justification of the flow initiated by the provider, in
/// characters (`CFG-P026`).
pub const MIN_IDP_INITIATED_JUSTIFICATION: usize = 20;

/// `[[core.identity.saml]]`: one SAML 2.0 identity provider, for the
/// logins of the portal (Web Browser SSO profile, HTTP-Redirect binding
/// towards the provider, HTTP-POST binding back). Static: no metadata is
/// fetched.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlSourceConfig {
    /// Name of the source, as for a directory: the prefix of its users.
    pub name: String,
    /// The label of the login button of the portal (default: the name).
    #[serde(default)]
    pub label: Option<String>,
    /// The entity ID of the provider (`Issuer`), unique among the
    /// providers: it designates the source of a response.
    pub idp_entity_id: String,
    /// The single sign-on service of the provider (HTTP-Redirect),
    /// `https://…`.
    pub sso_url: String,
    /// The single logout service of the provider (HTTP-Redirect),
    /// `https://…`; absent, the logout is not propagated to the provider.
    #[serde(default)]
    pub slo_url: Option<String>,
    /// The signing keys of the provider: a PEM file of certificates or
    /// public keys. The certificates are not checked: only their keys
    /// count, pinned by this file.
    pub idp_certificate: PathBuf,
    /// The entity ID of the core at this provider (`Audience`); default:
    /// `{core.web.origin}/api/v1/sso/saml/metadata`.
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    /// Admitted signature algorithms: `["ES256"]` by default; `"RS256"` is
    /// an accepted deviation (`CFG-P025`, ADR-0009).
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    /// The attribute of the login name; absent, the `NameID`.
    #[serde(default)]
    pub username_attribute: Option<String>,
    /// The attribute of the display name, if the provider sends it.
    #[serde(default)]
    pub display_attribute: Option<String>,
    /// The attribute of the groups, if the provider sends it.
    #[serde(default)]
    pub groups_attribute: Option<String>,
    /// Only the users of a group named by a rule are admitted (default).
    #[serde(default = "yes")]
    pub require_group: bool,
    /// Group rules: a value of the groups attribute gives a group of users
    /// of the core (0 to 256).
    #[serde(default)]
    pub groups: Vec<ClaimGroupRule>,
    /// `AuthnContextClassRef` values that attest a strong authentication
    /// at the provider: the second factor of the core is then not asked.
    #[serde(default)]
    pub strong_authn_contexts: Vec<String>,
    /// Admits the responses that answer no request of the core (flow
    /// initiated by the provider): refused by default, and in production
    /// without [`Self::idp_initiated_justification`] (`CFG-P026`).
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// Why the flow initiated by the provider is needed, at least
    /// [`MIN_IDP_INITIATED_JUSTIFICATION`] characters; logged at every
    /// start.
    #[serde(default)]
    pub idp_initiated_justification: Option<String>,
    /// Clock tolerance, 0 to 300 s.
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u32,
    /// Signs the requests sent to this provider (`AuthnRequest`,
    /// `LogoutRequest`, `LogoutResponse`) with
    /// [`CoreIdentityConfig::saml_signing_key`], for a provider that
    /// requires it.
    #[serde(default)]
    pub sign_requests: bool,
}

impl SamlSourceConfig {
    /// The justification of the flow initiated by the provider, if long
    /// enough.
    pub fn justification(&self) -> Option<&str> {
        self.idp_initiated_justification
            .as_deref()
            .map(str::trim)
            .filter(|j| j.chars().count() >= MIN_IDP_INITIATED_JUSTIFICATION)
    }
}

/// `[[core.identity.oidc.groups]]`, `[[core.identity.saml.groups]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimGroupRule {
    /// The value of the groups claim (a name or an identifier).
    pub claim: String,
    /// Group of users of the core.
    pub group: String,
}

/// A `https://` URL of a provider: `https://host[:port][/path][?query]`,
/// without user, fragment, space nor control character, 2 048 bytes at
/// most. Returns `(host, port, path and query)`.
///
/// # Errors
///
/// A message in French.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    if url.len() > 2048 || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("URL de 1 à 2 048 octets sans espace ni caractère de contrôle attendue".into());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("https:// attendu".into());
    };
    if rest.contains('#') {
        return Err("fragment refusé".into());
    }
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        return Err("identifiant dans l'URL refusé".into());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| "adresse IPv6 sans « ] »".to_owned())?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => 443,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("port « {p} » invalide"))?,
    };
    let ok_host = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !ok_host {
        return Err(format!("hôte « {} » invalide", host.escape_debug()));
    }
    let path = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    Ok((host.to_ascii_lowercase(), port, path))
}

/// Default clock skew of a Kerberos realm, s.
pub const DEFAULT_KERBEROS_SKEW_SECS: u32 = 300;

const fn default_kerberos_skew() -> u32 {
    DEFAULT_KERBEROS_SKEW_SECS
}

/// `[[core.identity.kerberos]]`: one Kerberos realm accepted by the portal
/// (HTTP `Negotiate`, ADR-0021, amendment of 2026-11-30).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KerberosRealmConfig {
    /// The directory (`[[core.identity.ldap]]`) whose users the tickets
    /// name: `jdupont@CORP.EXAMPLE` is the user `corp/jdupont`, read and
    /// checked in this source.
    pub directory: String,
    /// The realm of the service principal, upper case (`CORP.EXAMPLE`).
    pub realm: String,
    /// The service principal without its realm (`HTTP/bastion.corp.example`).
    pub service_principal: String,
    /// The keytab of the service principal: a systemd credential, or a file
    /// readable by the service account only. Only its keys of an admitted
    /// type are used (`aes256-cts-hmac-sha384-192`, and the SHA-1 types of
    /// RFC 3962 unless [`Self::require_sha2`]); RC4 and DES keys are
    /// ignored.
    pub keytab: KeySource,
    /// Realms whose clients are admitted; empty: `realm` only.
    #[serde(default)]
    pub client_realms: Vec<String>,
    /// Clock skew tolerated, 30 to 600 s.
    #[serde(default = "default_kerberos_skew")]
    pub max_skew_secs: u32,
    /// Refuse the SHA-1 types of RFC 3962 (`aes256-cts-hmac-sha1-96`,
    /// `aes128-cts-hmac-sha1-96`), the types of Active Directory: RFC 8009
    /// only. Off by default: they are admitted, an accepted deviation of
    /// ADR-0009 logged at every start (`CFG-P027`).
    #[serde(default)]
    pub require_sha2: bool,
}

impl KerberosRealmConfig {
    /// The admitted client realms, `realm` if none is listed.
    pub fn admitted_realms(&self) -> Vec<String> {
        if self.client_realms.is_empty() {
            vec![self.realm.clone()]
        } else {
            self.client_realms.clone()
        }
    }
}

/// A Kerberos realm name: upper-case letters, digits, `.` and `-`.
pub fn is_realm_name(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

/// The kind of a directory: the attributes the core reads depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DirectoryKind {
    /// Active Directory (a forest per source).
    ActiveDirectory,
    /// OpenLDAP (with the `ppolicy` overlay for locked accounts).
    Openldap,
    /// FreeIPA (389 Directory Server).
    Freeipa,
}

/// `tls_min_version` of a source: the lowest TLS version offered to its
/// directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum DirectoryTlsVersion {
    /// TLS 1.3 only (default).
    #[default]
    #[serde(rename = "1.3")]
    Tls13,
    /// TLS 1.3 or TLS 1.2 (ECDHE, AES-256-GCM, extended master secret):
    /// accepted deviation for the domain controllers before Windows
    /// Server 2022 (ADR-0009), `CFG-P021`, logged at every start and at
    /// every connection in TLS 1.2, admitted in production.
    #[serde(rename = "1.2")]
    Tls12,
}

/// `[[core.identity.ldap]]`: one LDAPS directory.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapSourceConfig {
    /// Name of the source, `[a-z0-9][a-z0-9-]{0,31}`, not `local`: the
    /// prefix of its users (`corp/jdupont`).
    pub name: String,
    /// Kind of directory.
    pub kind: DirectoryKind,
    /// Its servers, `ldaps://host[:port]`, tried in order (1 to 8).
    pub servers: Vec<String>,
    /// The CA bundle (PEM) that issues the certificates of the servers:
    /// the only trust anchors of this source.
    pub ca_bundle: PathBuf,
    /// Lowest TLS version offered: `"1.3"` (default) or `"1.2"`.
    #[serde(default)]
    pub tls_min_version: DirectoryTlsVersion,
    /// DN of the read-only service account.
    pub bind_dn: String,
    /// Its password: a systemd credential, or a file readable by the
    /// service account only.
    pub bind_password: KeySource,
    /// Base DN of the users.
    pub user_base: String,
    /// Filter of the users (RFC 4515); default by kind.
    #[serde(default)]
    pub user_filter: Option<String>,
    /// Attribute of the login name; default by kind (`sAMAccountName`,
    /// `uid`).
    #[serde(default)]
    pub login_attribute: Option<String>,
    /// Base DN of the groups; default: `user_base`.
    #[serde(default)]
    pub group_base: Option<String>,
    /// Base DN of the machines to discover (ADR-0067); default: the whole
    /// domain (Active Directory), `cn=computers,cn=accounts` (`FreeIPA`).
    #[serde(default)]
    pub computer_base: Option<String>,
    /// Suffixes routed to this source: `jdupont@corp.example` (0 to 16).
    #[serde(default)]
    pub suffixes: Vec<String>,
    /// Only the users of a group named by a rule are created and may log
    /// in (default); `false` takes every user of the filter.
    #[serde(default = "yes")]
    pub require_group: bool,
    /// TCP and TLS connection timeout, 1 to 30 s.
    #[serde(default = "default_connect")]
    pub connect_timeout_secs: u32,
    /// Timeout of one LDAP operation, 1 to 120 s.
    #[serde(default = "default_operation")]
    pub operation_timeout_secs: u32,
    /// Group rules: a group of the directory (nested groups included)
    /// gives a group of users of the core (0 to 256).
    #[serde(default)]
    pub groups: Vec<GroupRule>,
}

/// `[[core.identity.ldap.groups]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRule {
    /// DN of the group in the directory.
    pub directory: String,
    /// Group of users of the core, `[a-z0-9][a-z0-9._-]{0,62}`.
    pub group: String,
}

/// A server address of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapsServer {
    /// Host name or IP address (without brackets).
    pub host: String,
    /// Port.
    pub port: u16,
}

impl LdapsServer {
    /// Reads `ldaps://host[:port][/]`.
    ///
    /// # Errors
    ///
    /// A message in French: another scheme (`ldap://`: plain LDAP and
    /// StartTLS are refused), no host, a bad port, a path or a query.
    pub fn parse(url: &str) -> Result<Self, String> {
        let lower = url.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("ldaps://").map(|_| &url[8..]) else {
            return Err(if lower.starts_with("ldap://") {
                "LDAP en clair refusé (StartTLS non plus) : ldaps:// attendu".into()
            } else {
                "ldaps://hôte[:port] attendu".into()
            });
        };
        let (host, port) = host_port(rest, LDAPS_PORT, "ldaps")?;
        Ok(Self { host, port })
    }
}

/// `host[:port][/]` after a scheme, the host in lower case.
fn host_port(rest: &str, default: u16, scheme: &str) -> Result<(String, u16), String> {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#', '@']) || rest.is_empty() {
        return Err(format!(
            "{scheme}://hôte[:port] attendu, sans chemin ni identifiant"
        ));
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| "adresse IPv6 sans « ] »".to_owned())?;
        (host, after.strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        }
    };
    let port = match port {
        None => default,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("port « {p} » invalide"))?,
    };
    let ok_host = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !ok_host {
        return Err(format!("hôte « {} » invalide", host.escape_debug()));
    }
    Ok((host.to_ascii_lowercase(), port))
}

/// A source name: `[a-z0-9][a-z0-9-]{0,31}`.
pub fn is_source_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A group of users: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn is_user_group_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

fn violation(out: &mut Vec<Violation>, message: String) {
    out.push(Violation::new(Code::CoreIdentity, message));
}

fn dn_rule(out: &mut Vec<Violation>, field: &str, dn: &str) {
    if dn.trim().is_empty() || dn.len() > 1024 || dn.chars().any(char::is_control) {
        violation(
            out,
            format!("{field} : DN de 1 à 1 024 octets sans caractère de contrôle attendu."),
        );
    }
}

fn bounds(out: &mut Vec<Violation>, field: &str, value: u32, min: u32, max: u32) {
    if !(min..=max).contains(&value) {
        violation(
            out,
            format!("{field} = {value} : attendu de {min} à {max}."),
        );
    }
}

/// Rules of `[core.identity]` (`CFG-V020`).
pub(crate) fn rules(identity: &CoreIdentityConfig, has_web: bool, out: &mut Vec<Violation>) {
    bounds(
        out,
        "core.identity.check_interval_secs",
        identity.check_interval_secs,
        5,
        50,
    );
    bounds(
        out,
        "core.identity.sync_interval_secs",
        identity.sync_interval_secs,
        60,
        86_400,
    );
    if identity.ldap.len() > 16 {
        violation(out, "core.identity.ldap : 16 sources au plus.".into());
    }
    if identity.oidc.len() > 16 {
        violation(out, "core.identity.oidc : 16 fournisseurs au plus.".into());
    }
    if !identity.oidc.is_empty() && !has_web {
        violation(
            out,
            "core.identity.oidc : les fournisseurs OIDC servent au portail ; [core.web] est \
             requis (adresse de retour sous core.web.origin)."
                .into(),
        );
    }
    if identity.saml.len() > 16 {
        violation(out, "core.identity.saml : 16 fournisseurs au plus.".into());
    }
    if !identity.saml.is_empty() && !has_web {
        violation(
            out,
            "core.identity.saml : les fournisseurs SAML servent au portail ; [core.web] est \
             requis (service de consommation des assertions sous core.web.origin)."
                .into(),
        );
    }
    if let Some(default) = &identity.default_source
        && default != LOCAL_SOURCE
        && !identity.ldap.iter().any(|s| &s.name == default)
    {
        violation(
            out,
            format!(
                "core.identity.default_source = « {} » : source inconnue.",
                default.escape_debug()
            ),
        );
    }
    let mut suffixes: Vec<String> = Vec::new();
    for i in 0..identity.ldap.len() {
        source_rules(identity, i, &mut suffixes, out);
    }
    for i in 0..identity.oidc.len() {
        oidc_rules(identity, i, out);
    }
    for i in 0..identity.saml.len() {
        saml_rules(identity, i, out);
    }
    for (i, source) in identity.saml.iter().enumerate() {
        if source.sign_requests && identity.saml_signing_key.is_none() {
            violation(
                out,
                format!(
                    "core.identity.saml[{i}].sign_requests = true sans \
                     core.identity.saml_signing_key : les demandes envoyées au fournisseur ne \
                     pourraient pas être signées."
                ),
            );
        }
    }
    kerberos_rules(identity, out);
    radius_rules(identity, out);
}

/// Rules of the RADIUS sources.
fn radius_rules(identity: &CoreIdentityConfig, out: &mut Vec<Violation>) {
    if identity.radius.len() > 16 {
        violation(out, "core.identity.radius : 16 sources au plus.".into());
    }
    for (i, source) in identity.radius.iter().enumerate() {
        let at = format!("core.identity.radius[{i}]");
        if !is_source_name(&source.name)
            || identity.radius[..i].iter().any(|r| r.name == source.name)
        {
            violation(
                out,
                format!(
                    "{at}.name = « {} » : nom [a-z0-9][a-z0-9-]{{0,31}} unique attendu.",
                    source.name.escape_debug()
                ),
            );
        }
        if source.directories.is_empty() {
            violation(
                out,
                format!("{at}.directories : au moins une source attendue."),
            );
        }
        for (j, directory) in source.directories.iter().enumerate() {
            if !identity.ldap.iter().any(|s| &s.name == directory) {
                violation(
                    out,
                    format!(
                        "{at}.directories : « {} » n'est pas une source [[core.identity.ldap]].",
                        directory.escape_debug()
                    ),
                );
            }
            let earlier = identity.radius[..i]
                .iter()
                .flat_map(|r| &r.directories)
                .chain(&source.directories[..j]);
            if earlier.into_iter().any(|d| d == directory) {
                violation(
                    out,
                    format!(
                        "{at}.directories : « {} » est déjà servie par une source RADIUS.",
                        directory.escape_debug()
                    ),
                );
            }
        }
        if !(1..=8).contains(&source.servers.len()) {
            violation(out, format!("{at}.servers : 1 à 8 serveurs attendus."));
        }
        for server in &source.servers {
            if let Err(e) = RadsecServer::parse(server) {
                violation(
                    out,
                    format!("{at}.servers : « {} » : {e}.", server.escape_debug()),
                );
            }
        }
        if let Some(name) = &source.server_name
            && (name.is_empty()
                || name.len() > 253
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
        {
            violation(
                out,
                format!(
                    "{at}.server_name = « {} » : nom DNS attendu.",
                    name.escape_debug()
                ),
            );
        }
        path_rule(out, &format!("{at}.ca_bundle"), &source.ca_bundle);
        path_rule(out, &format!("{at}.certificate"), &source.certificate);
        if let KeySource::File(path) = &source.private_key {
            path_rule(out, &format!("{at}.private_key"), path);
        }
        let nas = &source.nas_identifier;
        if nas.is_empty() || nas.len() > 253 || !nas.bytes().all(|b| b.is_ascii_graphic()) {
            violation(
                out,
                format!("{at}.nas_identifier : 1 à 253 caractères ASCII visibles attendus."),
            );
        }
        bounds(
            out,
            &format!("{at}.timeout_secs"),
            source.timeout_secs,
            1,
            30,
        );
    }
}

fn name_rule(
    identity: &CoreIdentityConfig,
    at: &str,
    name: &str,
    index: usize,
    out: &mut Vec<Violation>,
) {
    if !is_source_name(name) || name == LOCAL_SOURCE {
        violation(
            out,
            format!(
                "{at}.name = « {} » : [a-z0-9][a-z0-9-]{{0,31}} attendu, « local » réservé.",
                name.escape_debug()
            ),
        );
    }
    if identity.source_names().take(index).any(|n| n == name) {
        violation(out, format!("{at}.name = « {name} » : déjà utilisé."));
    }
}

fn text_rule(out: &mut Vec<Violation>, field: &str, value: &str, max: usize) {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        violation(
            out,
            format!("{field} : texte de 1 à {max} octets sans caractère de contrôle attendu."),
        );
    }
}

fn url_rule(out: &mut Vec<Violation>, field: &str, url: &str) {
    if let Err(reason) = parse_https_url(url) {
        violation(
            out,
            format!("{field} = « {} » : {reason}.", url.escape_debug()),
        );
    }
}

/// Rules of one `OpenID` Connect provider.
fn oidc_rules(identity: &CoreIdentityConfig, i: usize, out: &mut Vec<Violation>) {
    let source = &identity.oidc[i];
    let at = format!("core.identity.oidc[{i}]");
    name_rule(identity, &at, &source.name, identity.ldap.len() + i, out);
    if let Some(label) = &source.label {
        text_rule(out, &format!("{at}.label"), label, 64);
    }
    url_rule(out, &format!("{at}.issuer"), &source.issuer);
    text_rule(out, &format!("{at}.client_id"), &source.client_id, 256);
    if let KeySource::File(path) = &source.client_secret {
        path_rule(out, &format!("{at}.client_secret"), path);
    }
    url_rule(
        out,
        &format!("{at}.authorization_endpoint"),
        &source.authorization_endpoint,
    );
    url_rule(out, &format!("{at}.token_endpoint"), &source.token_endpoint);
    if let Some(url) = &source.jwks_uri {
        url_rule(out, &format!("{at}.jwks_uri"), url);
    }
    if let Some(url) = &source.end_session_endpoint {
        url_rule(out, &format!("{at}.end_session_endpoint"), url);
    }
    match (&source.jwks_uri, &source.jwks_file) {
        (None, None) => violation(
            out,
            format!("{at} : jwks_uri ou jwks_file attendu (clés de signature du fournisseur)."),
        ),
        (_, Some(path)) => path_rule(out, &format!("{at}.jwks_file"), path),
        (Some(_), None) => {}
    }
    path_rule(out, &format!("{at}.ca_bundle"), &source.ca_bundle);
    if source.algorithms.is_empty()
        || source
            .algorithms
            .iter()
            .any(|a| !ASSERTION_ALGORITHMS.contains(&a.as_str()))
    {
        violation(
            out,
            format!(
                "{at}.algorithms : un ou plusieurs de « ES256 », « RS256 », « PS256 » attendus."
            ),
        );
    }
    if !source.scopes.iter().any(|s| s == "openid")
        || source.scopes.len() > 16
        || source.scopes.iter().any(|s| {
            s.is_empty()
                || s.len() > 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        })
    {
        violation(
            out,
            format!("{at}.scopes : « openid » et 16 portées au plus attendus."),
        );
    }
    oidc_claim_rules(source, &at, out);
    if let Some(max_age) = source.max_age_secs {
        bounds(out, &format!("{at}.max_age_secs"), max_age, 0, 86_400);
    }
    bounds(
        out,
        &format!("{at}.clock_skew_secs"),
        source.clock_skew_secs,
        0,
        300,
    );
    bounds(
        out,
        &format!("{at}.connect_timeout_secs"),
        source.connect_timeout_secs,
        1,
        30,
    );
}

/// Claims and group rules of one provider.
fn oidc_claim_rules(source: &OidcSourceConfig, at: &str, out: &mut Vec<Violation>) {
    text_rule(
        out,
        &format!("{at}.username_claim"),
        &source.username_claim,
        64,
    );
    if let Some(claim) = &source.groups_claim {
        text_rule(out, &format!("{at}.groups_claim"), claim, 64);
    }
    if source.require_group && (source.groups.is_empty() || source.groups_claim.is_none()) {
        violation(
            out,
            format!(
                "{at} : require_group sans groups_claim ni règle de groupe : aucun utilisateur ne \
                 serait admis (ajoutez groups_claim et [[…groups]] ou require_group = false)."
            ),
        );
    }
    provider_group_rules(&source.groups, at, out);
    for (field, list) in [
        ("strong_acr", &source.strong_acr),
        ("strong_amr", &source.strong_amr),
    ] {
        if list.len() > 16 {
            violation(out, format!("{at}.{field} : 16 valeurs au plus."));
        }
        for value in list {
            text_rule(out, &format!("{at}.{field}"), value, 256);
        }
    }
    if let Some(acr) = &source.acr_values {
        text_rule(out, &format!("{at}.acr_values"), acr, 512);
    }
}

/// The group rules of a provider.
fn provider_group_rules(groups: &[ClaimGroupRule], at: &str, out: &mut Vec<Violation>) {
    if groups.len() > 256 {
        violation(out, format!("{at}.groups : 256 règles au plus."));
    }
    for (j, rule) in groups.iter().enumerate() {
        text_rule(out, &format!("{at}.groups[{j}].claim"), &rule.claim, 256);
        if !is_user_group_name(&rule.group) {
            violation(
                out,
                format!(
                    "{at}.groups[{j}].group = « {} » : [a-z0-9][a-z0-9._-]{{0,62}} attendu.",
                    rule.group.escape_debug()
                ),
            );
        }
    }
}

/// Rules of one SAML 2.0 identity provider.
fn saml_rules(identity: &CoreIdentityConfig, i: usize, out: &mut Vec<Violation>) {
    let source = &identity.saml[i];
    let at = format!("core.identity.saml[{i}]");
    name_rule(
        identity,
        &at,
        &source.name,
        identity.ldap.len() + identity.oidc.len() + i,
        out,
    );
    if let Some(label) = &source.label {
        text_rule(out, &format!("{at}.label"), label, 64);
    }
    text_rule(
        out,
        &format!("{at}.idp_entity_id"),
        &source.idp_entity_id,
        1024,
    );
    if identity.saml[..i]
        .iter()
        .any(|s| s.idp_entity_id == source.idp_entity_id)
    {
        violation(
            out,
            format!("{at}.idp_entity_id : déjà celui d'un autre fournisseur SAML."),
        );
    }
    url_rule(out, &format!("{at}.sso_url"), &source.sso_url);
    if let Some(url) = &source.slo_url {
        url_rule(out, &format!("{at}.slo_url"), url);
    }
    path_rule(
        out,
        &format!("{at}.idp_certificate"),
        &source.idp_certificate,
    );
    if let Some(entity) = &source.sp_entity_id {
        text_rule(out, &format!("{at}.sp_entity_id"), entity, 1024);
    }
    if source.algorithms.is_empty()
        || source
            .algorithms
            .iter()
            .any(|a| !SAML_ALGORITHMS.contains(&a.as_str()))
    {
        violation(
            out,
            format!("{at}.algorithms : un ou plusieurs de « ES256 », « RS256 » attendus."),
        );
    }
    for (field, value) in [
        ("username_attribute", &source.username_attribute),
        ("display_attribute", &source.display_attribute),
        ("groups_attribute", &source.groups_attribute),
    ] {
        if let Some(value) = value {
            text_rule(out, &format!("{at}.{field}"), value, 256);
        }
    }
    if source.require_group && (source.groups.is_empty() || source.groups_attribute.is_none()) {
        violation(
            out,
            format!(
                "{at} : require_group sans groups_attribute ni règle de groupe : aucun \
                 utilisateur ne serait admis (ajoutez groups_attribute et [[…groups]] ou \
                 require_group = false)."
            ),
        );
    }
    provider_group_rules(&source.groups, &at, out);
    if source.strong_authn_contexts.len() > 16 {
        violation(
            out,
            format!("{at}.strong_authn_contexts : 16 valeurs au plus."),
        );
    }
    for value in &source.strong_authn_contexts {
        text_rule(out, &format!("{at}.strong_authn_contexts"), value, 256);
    }
    if let Some(justification) = &source.idp_initiated_justification {
        text_rule(
            out,
            &format!("{at}.idp_initiated_justification"),
            justification,
            1024,
        );
    }
    bounds(
        out,
        &format!("{at}.clock_skew_secs"),
        source.clock_skew_secs,
        0,
        300,
    );
}

/// Rules of the Kerberos realms.
fn kerberos_rules(identity: &CoreIdentityConfig, out: &mut Vec<Violation>) {
    if identity.kerberos.len() > 16 {
        violation(out, "core.identity.kerberos : 16 royaumes au plus.".into());
    }
    for (i, realm) in identity.kerberos.iter().enumerate() {
        let at = format!("core.identity.kerberos[{i}]");
        if !identity.ldap.iter().any(|s| s.name == realm.directory) {
            violation(
                out,
                format!(
                    "{at}.directory = « {} » : aucune source [[core.identity.ldap]] de ce nom.",
                    realm.directory.escape_debug()
                ),
            );
        }
        if !is_realm_name(&realm.realm) {
            violation(
                out,
                format!(
                    "{at}.realm = « {} » : royaume en majuscules attendu (CORP.EXAMPLE).",
                    realm.realm.escape_debug()
                ),
            );
        }
        let parts: Vec<&str> = realm.service_principal.split('/').collect();
        let principal_ok = (1..=8).contains(&parts.len())
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 255
                    && p.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
            });
        if !principal_ok {
            violation(
                out,
                format!(
                    "{at}.service_principal = « {} » : principal sans royaume attendu \
                     (HTTP/bastion.corp.example).",
                    realm.service_principal.escape_debug()
                ),
            );
        }
        if identity.kerberos[..i]
            .iter()
            .any(|r| r.realm == realm.realm && r.service_principal == realm.service_principal)
        {
            violation(
                out,
                format!("{at} : même royaume et même principal qu'un royaume précédent."),
            );
        }
        if realm.client_realms.len() > 16 {
            violation(out, format!("{at}.client_realms : 16 au plus."));
        }
        for client in &realm.client_realms {
            if !is_realm_name(client) {
                violation(
                    out,
                    format!(
                        "{at}.client_realms : « {} » n'est pas un royaume en majuscules.",
                        client.escape_debug()
                    ),
                );
            }
        }
        if let KeySource::File(path) = &realm.keytab {
            path_rule(out, &format!("{at}.keytab"), path);
        }
        bounds(
            out,
            &format!("{at}.max_skew_secs"),
            realm.max_skew_secs,
            30,
            600,
        );
    }
}

/// Rules of one source.
fn source_rules(
    identity: &CoreIdentityConfig,
    i: usize,
    suffixes: &mut Vec<String>,
    out: &mut Vec<Violation>,
) {
    let source = &identity.ldap[i];
    let at = format!("core.identity.ldap[{i}]");
    if !is_source_name(&source.name) || source.name == LOCAL_SOURCE {
        violation(
            out,
            format!(
                "{at}.name = « {} » : [a-z0-9][a-z0-9-]{{0,31}} attendu, « local » réservé.",
                source.name.escape_debug()
            ),
        );
    }
    if identity.ldap[..i].iter().any(|s| s.name == source.name) {
        violation(
            out,
            format!("{at}.name = « {} » : déjà utilisé.", source.name),
        );
    }
    if source.servers.is_empty() || source.servers.len() > 8 {
        violation(out, format!("{at}.servers : de 1 à 8 serveurs attendus."));
    }
    for server in &source.servers {
        if let Err(reason) = LdapsServer::parse(server) {
            violation(
                out,
                format!("{at}.servers : « {} » : {reason}.", server.escape_debug()),
            );
        }
    }
    path_rule(out, &format!("{at}.ca_bundle"), &source.ca_bundle);
    if let KeySource::File(path) = &source.bind_password {
        path_rule(out, &format!("{at}.bind_password"), path);
    }
    dn_rule(out, &format!("{at}.bind_dn"), &source.bind_dn);
    dn_rule(out, &format!("{at}.user_base"), &source.user_base);
    if let Some(base) = &source.group_base {
        dn_rule(out, &format!("{at}.group_base"), base);
    }
    if let Some(base) = &source.computer_base {
        dn_rule(out, &format!("{at}.computer_base"), base);
    }
    if let Some(attr) = &source.login_attribute {
        let ok = !attr.is_empty()
            && attr.len() <= 64
            && attr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !ok {
            violation(
                out,
                format!("{at}.login_attribute : nom d'attribut attendu."),
            );
        }
    }
    suffix_rules(source, &at, suffixes, out);
    bounds(
        out,
        &format!("{at}.connect_timeout_secs"),
        source.connect_timeout_secs,
        1,
        30,
    );
    bounds(
        out,
        &format!("{at}.operation_timeout_secs"),
        source.operation_timeout_secs,
        1,
        120,
    );
    group_rules(source, &at, out);
}

/// Suffixes of one source: domain names, each routed to one source.
fn suffix_rules(
    source: &LdapSourceConfig,
    at: &str,
    suffixes: &mut Vec<String>,
    out: &mut Vec<Violation>,
) {
    if source.suffixes.len() > 16 {
        violation(out, format!("{at}.suffixes : 16 au plus."));
    }
    for suffix in &source.suffixes {
        let lower = suffix.to_ascii_lowercase();
        let ok = !lower.is_empty()
            && lower.len() <= 253
            && lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
        if !ok {
            violation(
                out,
                format!(
                    "{at}.suffixes : « {} » n'est pas un nom de domaine.",
                    suffix.escape_debug()
                ),
            );
        } else if suffixes.contains(&lower) {
            violation(
                out,
                format!("{at}.suffixes : « {lower} » routé vers deux sources."),
            );
        } else {
            suffixes.push(lower);
        }
    }
}

/// Group rules of one source.
fn group_rules(source: &LdapSourceConfig, at: &str, out: &mut Vec<Violation>) {
    if source.groups.len() > 256 {
        violation(out, format!("{at}.groups : 256 règles au plus."));
    }
    if source.require_group && source.groups.is_empty() {
        violation(
            out,
            format!(
                "{at} : require_group sans règle de groupe : aucun utilisateur ne serait admis \
                 (ajoutez [[…groups]] ou require_group = false)."
            ),
        );
    }
    for (j, rule) in source.groups.iter().enumerate() {
        dn_rule(out, &format!("{at}.groups[{j}].directory"), &rule.directory);
        if !is_user_group_name(&rule.group) {
            violation(
                out,
                format!(
                    "{at}.groups[{j}].group = « {} » : [a-z0-9][a-z0-9._-]{{0,62}} attendu.",
                    rule.group.escape_debug()
                ),
            );
        }
    }
}

/// The password and keytab files of the sources, for the permission rule
/// (`CFG-P020`).
pub(crate) fn secret_paths(identity: &CoreIdentityConfig) -> Vec<(String, &Path)> {
    let ldap = identity
        .ldap
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match &s.bind_password {
            KeySource::File(path) => Some((
                format!("core.identity.ldap[{i}].bind_password"),
                path.as_path(),
            )),
            KeySource::Credential(_) => None,
        });
    let oidc = identity
        .oidc
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match &s.client_secret {
            KeySource::File(path) => Some((
                format!("core.identity.oidc[{i}].client_secret"),
                path.as_path(),
            )),
            KeySource::Credential(_) => None,
        });
    let keytabs = identity
        .kerberos
        .iter()
        .enumerate()
        .filter_map(|(i, r)| match &r.keytab {
            KeySource::File(path) => Some((
                format!("core.identity.kerberos[{i}].keytab"),
                path.as_path(),
            )),
            KeySource::Credential(_) => None,
        });
    let keys = identity
        .radius
        .iter()
        .enumerate()
        .filter_map(|(i, r)| match &r.private_key {
            KeySource::File(path) => Some((
                format!("core.identity.radius[{i}].private_key"),
                path.as_path(),
            )),
            KeySource::Credential(_) => None,
        });
    ldap.chain(oidc).chain(keytabs).chain(keys).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        let ok = |url: &str, host: &str, port: u16| {
            assert_eq!(
                LdapsServer::parse(url),
                Ok(LdapsServer {
                    host: host.into(),
                    port
                }),
                "{url}"
            );
        };
        ok("ldaps://dc01.corp.example", "dc01.corp.example", 636);
        ok("LDAPS://DC01.corp.example:3269/", "dc01.corp.example", 3269);
        ok("ldaps://10.0.0.5:636", "10.0.0.5", 636);
        ok("ldaps://[fd00::5]:1636", "fd00::5", 1636);
        for bad in [
            "ldap://dc01.corp.example",
            "LDAP://dc01",
            "dc01.corp.example",
            "ldaps://",
            "ldaps://dc01:0",
            "ldaps://dc01:70000",
            "ldaps://dc01/dc=corp",
            "ldaps://user@dc01",
            "ldaps://dc 01",
            "ldapi:///",
        ] {
            assert!(LdapsServer::parse(bad).is_err(), "{bad}");
        }
        assert!(
            LdapsServer::parse("ldap://dc01")
                .unwrap_err()
                .contains("en clair")
        );
    }

    #[test]
    fn https_urls() {
        assert_eq!(
            parse_https_url("https://IdP.corp.test/realms/x/protocol/openid-connect/token"),
            Ok((
                "idp.corp.test".into(),
                443,
                "/realms/x/protocol/openid-connect/token".into()
            ))
        );
        assert_eq!(
            parse_https_url("https://idp.test:8443?a=b"),
            Ok(("idp.test".into(), 8443, "/?a=b".into()))
        );
        assert_eq!(
            parse_https_url("https://[fd00::1]"),
            Ok(("fd00::1".into(), 443, "/".into()))
        );
        for bad in [
            "http://idp.test",
            "https://",
            "https://u@idp.test/",
            "https://idp.test/#x",
            "https://idp.test/a b",
            "https://idp.test:0/",
            "https://id_p.test/",
        ] {
            assert!(parse_https_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names() {
        assert!(is_source_name("corp-fr"));
        assert!(!is_source_name("Corp"));
        assert!(!is_source_name("-corp"));
        assert!(!is_source_name(&"a".repeat(33)));
        assert!(is_user_group_name("rdp.admins_1"));
        assert!(!is_user_group_name("RDP"));
    }
}
