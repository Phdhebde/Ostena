//! The running core (ADR-0011): tunnel listener, enrolment listener,
//! certificate renewal, revocation that closes live tunnels.
//!
//! The copy of the registry is reloaded every [`RELOAD_INTERVAL`], and every
//! [`RETRY_INTERVAL`] while it cannot be read. Notifications from the
//! administration commands (token issued, agent revoked, login session
//! revoked, group changed) apply at once. Notifications sent while the
//! listening connection is lost are lost: once it listens again, the core
//! replays from the database what they would have applied, until it
//! succeeds; so does a notification it fails to apply.
//!
//! Native SSH access (ADR-0014): when an agent connects, the core pushes
//! the grant key set, the scope policy of its group, its SSH trust and the
//! revoked login sessions it received grants for; then it answers its host
//! key, grant and session requests.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, HeadSigningKey, Outcome, field};
use ostena_common::api::gateways::GatewaySetup;
use ostena_common::config::{CoreConfig, KeySource, Output};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::{key_file, signature as hybrid};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::{IssuingAuthority, Validity};
use ostena_crypto::tls::{self, ClientAuth, Identity, TrustAnchor, WebGroups};
use ostena_grant::Issuer;
use ostena_tunnel::control::{
    ASSERTIONS_SINCE, AgentMessage, CoreMessage, HYBRID_GRANTS_SINCE, OBSERVATION_SINCE,
    PROTOCOL_VERSION, UPDATES_SINCE,
};
use ostena_tunnel::enroll::{AgentRegistry, EnrollmentService};
use ostena_tunnel::{ALPN, CoreListener, CoreTunnel, Limits, TunnelError, Uuid, renewal};
use sqlx::postgres::PgListener;
use tokio::task::JoinHandle;

use crate::access::{self, Refusal, SshRequest};
use crate::agent_updates::{self, Followed};
use crate::api::{Attempts, Limits as LoginLimits, LoginListener};
use crate::audit::{self, Cadence, HeadSigner, Recorder, SystemClock};
use crate::authn::PgAuthenticator;
use crate::cache::AgentCache;
use crate::credential::TotpKey;
use crate::destinations::Probes;
use crate::error::CoreError;
use crate::federation::FedCode;
use crate::forwarding::{Forwarder, Pseudonyms};
use crate::grant_keys::GrantAuthority;
use crate::identity::Directories;
use crate::name_mac::NameMac;
use crate::policy::Policies;
use crate::scim::ScimListener;
use crate::scim::store::Provisioner;
use crate::ssh_ca::SshAuthorities;
use crate::store::{CHANNEL, Notice, PgStore, agent_event, truncate};
use crate::timestamping::Timestamper;
use crate::transcripts::{self, RecordingKey, RecordingKeys, Transcripts};
use crate::web::gateway::Relays;
use crate::web::pg::{Agents, PgWebBackend, WebAccess};
use crate::web::{WebListener, WebSettings};
use crate::{login, pushes, rate, vault_link};
use ostena_crypto::hmac::HmacKey;

/// Full reload of the registry copy.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// Reload attempts while the copy is unavailable.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// Tolerated clock difference at the start of an agent certificate.
const SKEW: u64 = 300;
const DAY: u64 = 86_400;
/// Time allowed for the enrolment handshake and exchange.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(10);
/// Interval between two looks for host certificates due for renewal.
pub const HOST_RENEWAL_INTERVAL: Duration = Duration::from_hours(1);

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The keys and certificates of the core.
pub struct Keys {
    /// The root the agents pin (signs the server certificate).
    pub root: TrustAnchor,
    /// The server certificate and its key.
    pub server: Identity,
    /// The issuing CA (agent certificates).
    pub issuing: Arc<IssuingAuthority>,
    /// The key that signs the heads of the audit chain (ADR-0012), hybrid
    /// or P-256 alone (ADR-0044).
    pub audit: HeadSigningKey,
    /// The key that signs the session grants (ADR-0004).
    pub grant: Arc<Issuer>,
    /// The SSH certificate authorities, if `[core.ssh]` is set (ADR-0014).
    pub ssh: Option<Arc<SshAuthorities>>,
    /// The key of the TOTP secrets, if `[core.login]` is set (ADR-0010).
    pub totp: Option<Arc<TotpKey>>,
    /// The transcript directory and the command key, with `[core.ssh]`
    /// (ADR-0016): no SSH without them.
    pub transcripts: Option<Arc<Transcripts>>,
    /// The keyed hash of unknown login names, under the same key as the
    /// commands, with `[core.ssh]` (ADR-0016, amendment of 2026-12-07).
    pub name_mac: Option<Arc<NameMac>>,
    /// The LDAPS identity sources of `[core.identity]` (ADR-0021).
    pub directories: Option<Arc<Directories>>,
    /// The key that signs the SAML requests, if
    /// `core.identity.saml_signing_key` is set (ADR-0021).
    pub saml: Option<Arc<SigningKey>>,
    /// The listener authority of the native RDP listeners, with the
    /// validity of their certificates in days, if `[core.rdp_native]` is
    /// set (ADR-0028).
    pub listener: Option<(Arc<ostena_crypto::pki::ListenerAuthority>, u32)>,
    /// The signed `.rdp` files of the portal, if `[core.rdp_files]` is set
    /// (ADR-0028).
    pub rdp_files: Option<Arc<crate::rdp_file::RdpFiles>>,
    /// The keys of the assertions, if `[core.federation]` is set (ADR-0047).
    pub federation: Option<Arc<crate::federation::FederationKeys>>,
}

/// Writes `core.started`, with the version and the tunnel address.
async fn write_started(store: &PgStore, tunnel_addr: SocketAddr) -> Result<(), CoreError> {
    write_granting(
        store,
        vec![
            core_event(EventKind::CoreStarted)
                .text(field::VERSION, env!("CARGO_PKG_VERSION"))
                .text(field::PEER_ADDR, tunnel_addr.to_string()),
        ],
    )
    .await
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys")
            .field("issuing", &self.issuing.common_name())
            .finish_non_exhaustive()
    }
}

fn read(path: &Path) -> Result<Vec<u8>, CoreError> {
    std::fs::read(path).map_err(|e| CoreError::Keys(format!("{} : {e}", path.display())))
}

/// The listener authority of `[core.rdp_native]` (ADR-0028), its public
/// key (for the distinct-keys rule) and the validity of its certificates.
fn load_listener(
    rdp: &ostena_common::config::core::CoreRdpNativeConfig,
    credentials: Option<&Path>,
) -> Result<
    (
        ostena_crypto::pki::ListenerAuthority,
        ostena_crypto::p256::VerifyingKey,
        u32,
    ),
    CoreError,
> {
    let keys = |what: &str, e: &dyn std::fmt::Display| CoreError::Keys(format!("{what} : {e}"));
    let field = "core.rdp_native.listener_private_key";
    let pkcs8 = ostena_crypto::pki::pkcs8_from_pem(&read_key(
        field,
        &rdp.listener_private_key,
        credentials,
    )?)
    .map_err(|e| keys(field, &e))?;
    let certificate = TrustAnchor::from_pem(&read(&rdp.listener_certificate)?)
        .map_err(|e| keys("core.rdp_native.listener_certificate", &e))?
        .certificate()
        .clone();
    let public = SigningKey::from_pkcs8(&pkcs8)
        .map_err(|e| keys(field, &e))?
        .verifying_key();
    let authority = ostena_crypto::pki::ListenerAuthority::from_certificate(&pkcs8, certificate)
        .map_err(|e| {
            keys(
                "core.rdp_native.listener_certificate / listener_private_key",
                &format!("{e} (la clé n'est pas celle du certificat ?)"),
            )
        })?;
    Ok((authority, public, rdp.listener_certificate_days))
}

/// The `.rdp` files of `[core.rdp_files]` (ADR-0028): the publisher, when
/// they are signed, must be of the algorithm chosen and valid now.
fn load_rdp_files(
    files: &ostena_common::config::CoreRdpFilesConfig,
    credentials: Option<&Path>,
) -> Result<crate::rdp_file::RdpFiles, CoreError> {
    use ostena_common::config::{RdpFileModeSetting, RdpFileSignatureSetting};
    use ostena_crypto::rdp_file::{Algorithm, Publisher};
    let publisher = match (
        files.sign,
        &files.publisher_certificate,
        &files.publisher_private_key,
    ) {
        (true, Some(certificate), Some(key)) => {
            let field = "core.rdp_files.publisher_private_key";
            let key = read_key(field, key, credentials)?;
            let algorithm = match files.signature {
                RdpFileSignatureSetting::Ecdsa => Algorithm::EcdsaP256,
                RdpFileSignatureSetting::Rsa => Algorithm::Rsa,
            };
            let publisher = Publisher::from_pem(&read(certificate)?, &key, algorithm)
                .map_err(|e| CoreError::Keys(format!("core.rdp_files : {e}")))?;
            if publisher.not_after() <= ostena_grant::unix_now() {
                return Err(CoreError::Keys(
                    "core.rdp_files.publisher_certificate : certificat expiré".into(),
                ));
            }
            Some(publisher)
        }
        (true, _, _) => {
            return Err(CoreError::Keys(
                "core.rdp_files : éditeur requis pour signer".into(),
            ));
        }
        (false, _, _) => None,
    };
    Ok(crate::rdp_file::RdpFiles {
        publisher,
        ttl_secs: files.ttl_secs,
        direct_port: files.direct_port,
        gateway_port: (files.mode == RdpFileModeSetting::Gateway).then_some(files.gateway_port),
    })
}

/// Reads a private key: a plain file (`CFG-P012`), or a systemd credential
/// from `credentials` (`$CREDENTIALS_DIRECTORY`).
/// The transcripts and the keyed hash of the unknown login names, both
/// under the command key, if `[core.ssh]` is set.
type CommandKey = (Option<Arc<Transcripts>>, Option<Arc<NameMac>>);

/// The transcript directory and the command key of `[core.ssh]`
/// (ADR-0016): no SSH without them. The same key hashes the unknown login
/// names, under its own domain (amendment of 2026-12-07).
fn load_transcripts(
    config: &CoreConfig,
    credentials: Option<&Path>,
) -> Result<CommandKey, CoreError> {
    let Some(ssh) = &config.ssh else {
        return Ok((None, None));
    };
    let field = "core.ssh.command_mac_key";
    let bytes = read_key(field, &ssh.command_mac_key, credentials)?;
    let mac = |bytes| {
        HmacKey::new(bytes).map_err(|e| {
            CoreError::Keys(format!(
                "{field} : {e} (32 octets aléatoires attendus : ostena ca key new-mac)"
            ))
        })
    };
    let names = Arc::new(NameMac::new(mac(&bytes)?));
    let mut transcripts = Transcripts::open(&ssh.transcripts_dir, mac(&bytes)?, config.audit.worm)?;
    if let Some(keys) = load_recording_keys(config, ssh, &bytes, credentials)? {
        transcripts = transcripts.with_recording_keys(keys);
    }
    Ok((Some(Arc::new(transcripts)), Some(names)))
}

/// Whether two secrets are the same bytes (constant time).
fn same_secret(a: &SecretBytes, b: &SecretBytes) -> bool {
    // SECRET-EXPOSURE: compared in constant time, never copied.
    #[expect(clippy::disallowed_methods)]
    let same = ostena_crypto::constant_time_eq(a.expose_secret(), b.expose_secret());
    same
}

/// The master keys of the recordings (ADR-0035): `recording_key`, and
/// the former ones for reading. Each is 32 random bytes, distinct from the
/// command key, from the TOTP key and from one another. `None` without
/// `recording_key`: recordings in clear, refused in production
/// (`CFG-P035`).
fn load_recording_keys(
    config: &CoreConfig,
    ssh: &ostena_common::config::CoreSshConfig,
    command_key: &SecretBytes,
    credentials: Option<&Path>,
) -> Result<Option<RecordingKeys>, CoreError> {
    let Some(source) = &ssh.recording_key else {
        return Ok(None);
    };
    let totp = match &config.login {
        Some(login) => Some(read_key(
            "core.login.totp_key",
            &login.totp_key,
            credentials,
        )?),
        None => None,
    };
    let mut loaded: Vec<(&'static str, SecretBytes)> = Vec::new();
    let mut load = |field: &'static str, source: &KeySource| {
        let bytes = read_key(field, source, credentials)?;
        let fixed = [
            Some(("core.ssh.command_mac_key", command_key)),
            totp.as_ref().map(|t| ("core.login.totp_key", t)),
        ];
        let reused = fixed
            .into_iter()
            .flatten()
            .chain(loaded.iter().map(|(f, b)| (*f, b)))
            .find(|(_, other)| same_secret(other, &bytes))
            .map(|(other, _)| other);
        if let Some(other) = reused {
            return Err(CoreError::Keys(format!(
                "{field} : même clé que {other} (une clé, un usage)"
            )));
        }
        let key = RecordingKey::new(&bytes).map_err(|e| {
            CoreError::Keys(format!(
                "{field} : {e} (32 octets aléatoires attendus : ostena ca key new-mac)"
            ))
        })?;
        loaded.push((field, bytes));
        Ok::<_, CoreError>(key)
    };
    let current = load("core.ssh.recording_key", source)?;
    let previous = ssh
        .recording_previous_keys
        .iter()
        .map(|source| load("core.ssh.recording_previous_keys", source))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(RecordingKeys::new(current, previous)))
}

pub(crate) fn read_key(
    field: &str,
    source: &KeySource,
    credentials: Option<&Path>,
) -> Result<SecretBytes, CoreError> {
    let path = match source {
        KeySource::File(path) => path.clone(),
        KeySource::Credential(name) => credentials
            .ok_or_else(|| {
                CoreError::Keys(format!(
                    "{field} : credential « {name} » demandé, mais CREDENTIALS_DIRECTORY n'est pas \
                     défini (LoadCredentialEncrypted= dans l'unité systemd)"
                ))
            })?
            .join(name),
    };
    std::fs::read(&path)
        .map(SecretBytes::from)
        .map_err(|e| CoreError::Keys(format!("{field} {} : {e}", path.display())))
}

impl Keys {
    /// Loads the keys and certificates named by `config`; credentials are
    /// read from `credentials`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] naming the file at fault.
    #[allow(
        clippy::too_many_lines,
        reason = "one key after the other, then the rule of distinct keys over all"
    )]
    pub fn load(config: &CoreConfig, credentials: Option<&Path>) -> Result<Self, CoreError> {
        let keys = |what: &str, e: &dyn std::fmt::Display| CoreError::Keys(format!("{what} : {e}"));
        let root = TrustAnchor::from_pem(&read(&config.tls_root_ca)?)
            .map_err(|e| keys("core.tls_root_ca", &e))?;
        let server_key = read_key("core.tls_private_key", &config.tls_private_key, credentials)?;
        let server = Identity::from_pem(&read(&config.tls_certificate)?, &server_key)
            .map_err(|e| keys("core.tls_certificate / core.tls_private_key", &e))?;
        let issuing_key = ostena_crypto::pki::pkcs8_from_pem(&read_key(
            "core.issuing_private_key",
            &config.issuing_private_key,
            credentials,
        )?)
        .map_err(|e| keys("core.issuing_private_key", &e))?;
        let issuing_certificate = TrustAnchor::from_pem(&read(&config.issuing_certificate)?)
            .map_err(|e| keys("core.issuing_certificate", &e))?
            .certificate()
            .clone();
        let issuing_scalar = SigningKey::from_pkcs8(&issuing_key).and_then(|k| k.scalar());
        let issuing = IssuingAuthority::from_certificate(&issuing_key, issuing_certificate)
            .map_err(|e| {
                keys(
                    "core.issuing_certificate / core.issuing_private_key",
                    &format!("{e} (la clé n'est pas celle du certificat ?)"),
                )
            })?;
        let signing = |field: &str, source: &KeySource| -> Result<SigningKey, CoreError> {
            ostena_crypto::pki::signing_key_from_pem(&read_key(field, source, credentials)?)
                .map_err(|e| keys(field, &e))
        };
        let audit = load_audit_key(&config.audit.signing_key, credentials)?;
        let grant = signing("core.grant_signing_key", &config.grant_signing_key)?;
        let grant_hybrid = config
            .grant_hybrid_key
            .as_ref()
            .map(|source| load_grant_hybrid_key(source, credentials))
            .transpose()?;
        let ssh = match &config.ssh {
            Some(ssh) => Some(SshAuthorities::new(
                signing("core.ssh.user_ca_key", &ssh.user_ca_key)?,
                signing("core.ssh.host_ca_key", &ssh.host_ca_key)?,
                ssh.host_certificate_days,
            )?),
            None => None,
        };
        let saml = config
            .identity
            .as_ref()
            .and_then(|i| i.saml_signing_key.as_ref())
            .map(|source| signing("core.identity.saml_signing_key", source))
            .transpose()?;
        let (transcripts, name_mac) = load_transcripts(config, credentials)?;
        let listener = config
            .rdp_native
            .as_ref()
            .map(|rdp| load_listener(rdp, credentials))
            .transpose()?;
        // One key, one use, whatever the files (CFG-V016 compares sources).
        let issuing_public = SigningKey::from_pkcs8(&issuing_key)
            .map_err(|e| keys("core.issuing_private_key", &e))?
            .verifying_key();
        let tls_public = ostena_crypto::pki::signing_key_from_pem(&server_key)
            .map_err(|e| keys("core.tls_private_key", &e))?
            .verifying_key();
        let mut publics = vec![
            ("core.tls_private_key", tls_public),
            ("core.issuing_private_key", issuing_public),
            ("core.audit.signing_key", classical_half(&audit)),
            ("core.grant_signing_key", grant.verifying_key()),
        ];
        if let Some(key) = &grant_hybrid {
            publics.push(("core.grant_hybrid_key", *key.verifying_key().classical()));
        }
        if let Some(ssh) = &ssh {
            publics.push(("core.ssh.user_ca_key", ssh.user_ca_public()));
            publics.push(("core.ssh.host_ca_key", ssh.host_ca_public()));
        }
        if let Some(saml) = &saml {
            publics.push(("core.identity.saml_signing_key", saml.verifying_key()));
        }
        if let Some((_, public, _)) = &listener {
            publics.push(("core.rdp_native.listener_private_key", *public));
        }
        let rdp_files = config
            .rdp_files
            .as_ref()
            .map(|files| load_rdp_files(files, credentials))
            .transpose()?;
        if let Some(public) = rdp_files
            .as_ref()
            .and_then(|f| f.publisher.as_ref())
            .and_then(ostena_crypto::rdp_file::Publisher::p256_public_key)
        {
            publics.push(("core.rdp_files.publisher_private_key", public));
        }
        let federation = crate::federation::start::load_keys(config, |field, source| {
            read_key(field, source, credentials)
        })?;
        if let Some(federation) = &federation {
            publics.extend(&federation.publics);
        }
        distinct_keys(&publics)?;
        let (federation, federation_scalar) =
            federation.map(|f| (Arc::new(f.keys), f.scalar)).unzip();
        let totp = match &config.login {
            Some(login) => {
                // A key of its own: never the bytes of another key.
                let mut others = other_scalars(
                    &[
                        ("core.grant_signing_key", Some(&grant)),
                        ("core.identity.saml_signing_key", saml.as_ref()),
                    ],
                    issuing_scalar,
                    &server_key,
                    ssh.as_ref(),
                );
                if let Ok(scalar) = match &audit {
                    HeadSigningKey::Classical(key) => key.scalar(),
                    HeadSigningKey::Hybrid(key) => key.classical_scalar(),
                } {
                    others.push(("core.audit.signing_key", scalar));
                }
                if let Some(Ok(scalar)) = grant_hybrid
                    .as_ref()
                    .map(hybrid::SigningKey::classical_scalar)
                {
                    others.push(("core.grant_hybrid_key", scalar));
                }
                others.extend(federation_scalar.map(|s| ("core.federation.signing_key", s)));
                let bytes = read_key("core.login.totp_key", &login.totp_key, credentials)?;
                Some(Arc::new(TotpKey::from_bytes(&bytes, &others)?))
            }
            None => None,
        };
        let directories = load_directories(config, credentials)?;
        Ok(Self {
            root,
            server,
            issuing: Arc::new(issuing),
            audit,
            grant: Arc::new(match grant_hybrid {
                Some(key) => Issuer::new(grant).with_hybrid(key),
                None => Issuer::new(grant),
            }),
            ssh: ssh.map(Arc::new),
            totp,
            transcripts,
            name_mac,
            directories,
            saml: saml.map(Arc::new),
            listener: listener.map(|(authority, _, days)| (Arc::new(authority), days)),
            rdp_files: rdp_files.map(Arc::new),
            federation,
        })
    }
}

/// The key of the grants in double signature.
fn load_grant_hybrid_key(
    source: &KeySource,
    credentials: Option<&Path>,
) -> Result<hybrid::SigningKey, CoreError> {
    const FIELD: &str = "core.grant_hybrid_key";
    let text = read_key(FIELD, source, credentials)?;
    key_file::decode_private(&text).map_err(|e| {
        CoreError::Keys(format!(
            "{FIELD} : {e} (une clé de « ostena ca key new --hybrid » est attendue)"
        ))
    })
}

/// The key of the heads: the kind of its file decides their version.
fn load_audit_key(
    source: &KeySource,
    credentials: Option<&Path>,
) -> Result<HeadSigningKey, CoreError> {
    const FIELD: &str = "core.audit.signing_key";
    let text = read_key(FIELD, source, credentials)?;
    let failed = |e: &dyn std::fmt::Display| CoreError::Keys(format!("{FIELD} : {e}"));
    if key_file::is_private(&text) {
        let key = key_file::decode_private(&text).map_err(|e| failed(&e))?;
        return Ok(Arc::new(key).into());
    }
    let key = ostena_crypto::pki::signing_key_from_pem(&text).map_err(|e| failed(&e))?;
    Ok(Arc::new(key).into())
}

/// The P-256 public key of the key of the heads, whole or half of it.
fn classical_half(key: &HeadSigningKey) -> ostena_crypto::p256::VerifyingKey {
    match key {
        HeadSigningKey::Classical(key) => key.verifying_key(),
        HeadSigningKey::Hybrid(key) => *key.verifying_key().classical(),
    }
}

/// The scalars of the other keys of the core, that the TOTP key must not
/// repeat: the signing keys, the issuing key, the TLS key and the SSH
/// authorities.
fn other_scalars(
    signing: &[(&'static str, Option<&SigningKey>)],
    issuing: Result<SecretBytes, ostena_crypto::CryptoError>,
    server_key: &SecretBytes,
    ssh: Option<&SshAuthorities>,
) -> Vec<(&'static str, SecretBytes)> {
    let mut others: Vec<_> = signing
        .iter()
        .filter_map(|(field, key)| Some((*field, key.as_ref()?.scalar().ok()?)))
        .collect();
    if let Ok(s) = issuing {
        others.push(("core.issuing_private_key", s));
    }
    if let Some(s) = ostena_crypto::pki::pkcs8_from_pem(server_key)
        .ok()
        .and_then(|p| SigningKey::from_pkcs8(&p).ok())
        .and_then(|k| k.scalar().ok())
    {
        others.push(("core.tls_private_key", s));
    }
    if let Some(ssh) = ssh {
        others.extend(ssh.scalars());
    }
    others
}

/// Each key of the core has one use: two fields with the same public key
/// are refused, whatever their sources.
fn distinct_keys(publics: &[(&str, ostena_crypto::p256::VerifyingKey)]) -> Result<(), CoreError> {
    for (i, (field, key)) in publics.iter().enumerate() {
        if let Some((other, _)) = publics[..i].iter().find(|(_, k)| k == key) {
            return Err(CoreError::Keys(format!(
                "{field} : même clé que {other} ; chaque clé du core a un seul usage"
            )));
        }
    }
    Ok(())
}

/// The key of the TOTP secrets alone, for `ostena core user totp-enroll`:
/// its format is checked, not its distinctness from the other keys (the
/// core checks it at startup).
///
/// # Errors
///
/// [`CoreError::Keys`], also when `[core.login]` is absent.
pub fn load_totp_key(
    config: &CoreConfig,
    credentials: Option<&Path>,
) -> Result<TotpKey, CoreError> {
    let login = config
        .login
        .as_ref()
        .ok_or_else(|| CoreError::Keys("section [core.login] absente".into()))?;
    let bytes = read_key("core.login.totp_key", &login.totp_key, credentials)?;
    TotpKey::from_bytes(&bytes, &[])
}

/// The keyed hash of the reasons alone, for `ostena core user erase`, under
/// the key of the command hashes; `None` without `[core.ssh]`.
///
/// # Errors
///
/// [`CoreError::Keys`].
pub fn load_reason_mac(
    config: &CoreConfig,
    credentials: Option<&Path>,
) -> Result<Option<NameMac>, CoreError> {
    let Some(ssh) = &config.ssh else {
        return Ok(None);
    };
    let field = "core.ssh.command_mac_key";
    let bytes = read_key(field, &ssh.command_mac_key, credentials)?;
    HmacKey::new(&bytes)
        .map(|key| Some(NameMac::new(key)))
        .map_err(|e| CoreError::Keys(format!("{field} : {e}")))
}

/// `$CREDENTIALS_DIRECTORY`, set by systemd for the credentials of the unit.
pub fn credentials_directory() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from)
}

/// A tunnel and its rank of arrival.
type Ranked = (u64, Arc<CoreTunnel>);

/// Open tunnels, by certificate fingerprint.
#[derive(Debug, Default)]
struct Tunnels {
    map: Mutex<HashMap<[u8; 32], Vec<Ranked>>>,
    next: AtomicU64,
}

impl Tunnels {
    fn add(&self, fingerprint: [u8; 32], tunnel: Arc<CoreTunnel>) {
        if let Ok(mut map) = self.map.lock() {
            let list = map.entry(fingerprint).or_default();
            list.retain(|(_, t)| !t.is_closed());
            list.push((self.next.fetch_add(1, Ordering::Relaxed), tunnel));
        }
    }

    /// Closes the tunnels of `fingerprints` with `error`.
    fn close(&self, fingerprints: &[[u8; 32]], error: &TunnelError) -> usize {
        let Ok(mut map) = self.map.lock() else {
            return 0;
        };
        let mut closed = 0;
        for fp in fingerprints {
            for (_, tunnel) in map.remove(fp).unwrap_or_default() {
                if !tunnel.is_closed() {
                    tunnel.close(error.clone());
                    closed += 1;
                }
            }
        }
        closed
    }

    /// Closes the tunnels whose certificate `keep` refuses.
    fn sweep(&self, keep: impl Fn(&[u8; 32]) -> bool) -> usize {
        let doomed: Vec<[u8; 32]> = self
            .map
            .lock()
            .map(|map| map.keys().filter(|fp| !keep(fp)).copied().collect())
            .unwrap_or_default();
        self.close(&doomed, &TunnelError::Revoked)
    }

    /// The open tunnels, with their certificate fingerprint, the oldest
    /// first. An agent that died without a word leaves its tunnel here until
    /// the idle timeout: of two tunnels of one agent, the last is the good
    /// one.
    fn live(&self) -> Vec<([u8; 32], Arc<CoreTunnel>)> {
        let mut live: Vec<_> = self.map.lock().map_or_else(
            |_| Vec::new(),
            |map| {
                map.iter()
                    .flat_map(|(fp, list)| list.iter().map(|(rank, t)| (*rank, *fp, t.clone())))
                    .filter(|(_, _, t)| !t.is_closed())
                    .collect()
            },
        );
        live.sort_unstable_by_key(|(rank, _, _)| *rank);
        live.into_iter().map(|(_, fp, t)| (fp, t)).collect()
    }

    fn open(&self) -> usize {
        self.map.lock().map_or(0, |map| {
            map.values()
                .flatten()
                .filter(|(_, t)| !t.is_closed())
                .count()
        })
    }

    fn close_all(&self, error: &TunnelError) {
        let all = self
            .map
            .lock()
            .map(|mut map| std::mem::take(&mut *map))
            .unwrap_or_default();
        for (_, tunnel) in all.into_values().flatten() {
            tunnel.close(error.clone());
        }
    }
}

/// The connected agents by gateway group, for the web listener.
struct Directory {
    tunnels: Arc<Tunnels>,
    cache: Arc<AgentCache>,
}

impl Agents for Directory {
    fn pick(&self, group: Uuid) -> Option<Uuid> {
        // The load of an agent is that of its last tunnel.
        let loads: HashMap<Uuid, usize> = self
            .group_tunnels(group)
            .into_iter()
            .map(|(agent, tunnel)| (agent, tunnel.open_channels()))
            .collect();
        loads
            .into_iter()
            .map(|(agent, load)| (load, agent))
            .min()
            .map(|(_, agent)| agent)
    }

    fn tunnel(&self, agent: Uuid) -> Option<Arc<CoreTunnel>> {
        self.tunnels
            .live()
            .into_iter()
            .rev()
            .find_map(|(fp, tunnel)| (self.cache.active(&fp)?.agent == agent).then_some(tunnel))
    }

    fn group_tunnels(&self, group: Uuid) -> Vec<(Uuid, Arc<CoreTunnel>)> {
        self.tunnels
            .live()
            .into_iter()
            .filter_map(|(fp, tunnel)| {
                let entry = self.cache.active(&fp)?;
                (entry.group == group).then_some((entry.agent, tunnel))
            })
            .collect()
    }
}

struct Shared {
    store: PgStore,
    cache: Arc<AgentCache>,
    issuer: Arc<IssuingAuthority>,
    enrollment: EnrollmentService,
    tunnels: Arc<Tunnels>,
    /// The gateway sessions of the portal (ADR-0020).
    relays: Arc<Relays>,
    /// The tests of destinations asked to the agents (ADR-0054).
    probes: Arc<Probes>,
    certificate_lifetime: u64,
    limits: Limits,
    recorder: Arc<Recorder>,
    grants: Arc<GrantAuthority>,
    ssh: Option<Arc<SshAuthorities>>,
    /// The listener authority of the native RDP listeners and the validity
    /// of their certificates, days (ADR-0028).
    listener: Option<(Arc<ostena_crypto::pki::ListenerAuthority>, u32)>,
    /// The signed `.rdp` files (ADR-0028).
    rdp_files: Option<Arc<crate::rdp_file::RdpFiles>>,
    transcripts: Option<Arc<Transcripts>>,
    /// Who watches which session (ADR-0045).
    observations: Arc<crate::observation::Observations>,
    /// The decision point of the accesses (ADR-0022).
    policies: Arc<Policies>,
    /// Asks for a replay of what lost notices would have applied.
    resync: tokio::sync::Notify,
    /// Per-agent limits of `ssh_grant_request` and `ssh_host_key`.
    grant_requests: rate::Limiter,
    host_keys: rate::Limiter,
    stream_refusals: rate::Limiter,
    /// Requests of the agents to the vault, and who carries them
    /// (ADR-0038, section 6).
    vault_requests: rate::Limiter,
    /// Requests of the web applications that trust Ostena, carried by the
    /// agents (ADR-0047), and who answers them.
    assertions: rate::Limiter,
    federation: std::sync::OnceLock<Arc<crate::federation::Federation>>,
    /// The origin of the portal, if applications trust Ostena.
    asserting: Option<String>,
    vault: Option<Arc<vault_link::Relay>>,
    /// The public side of the web applications, with `core.web.apps_domain`
    /// (ADR-0030).
    apps: Option<access::AppsSite>,
    /// The SSH banner of the agents: the information notice.
    banner: String,
    /// The term of this activation, sent to the agents (ADR-0041).
    term: u64,
    /// Whether a write waits for the standby ([`crate::node::Lease`]).
    stalled: tokio::sync::watch::Receiver<bool>,
}

/// The public side of the web applications of `config`: the domain and
/// the port of the portal origin.
fn apps_site(config: &CoreConfig) -> Option<access::AppsSite> {
    access::AppsSite::of(config.web.as_ref()?)
}

/// What the start of the core writes to the audit chain besides
/// `core.started`: the weakenings in effect. The core no longer migrates:
/// `ostena core migrate` writes `core.migrated` itself (ADR-0011).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartInfo {
    /// Weakening options and dated waivers in effect: (code, message).
    pub waivers: Vec<(String, String)>,
    /// `[[audit.outputs]]`: the syslog collectors of the audit export.
    pub audit_outputs: Vec<Output>,
    /// The information notice of `[core.notice]`, its files read
    /// (the template by default): login page of the portal and banner of
    /// the native SSH access.
    pub notice: ostena_common::config::Notice,
    /// The pair this core belongs to, with `[pair]` (ADR-0041).
    pub pair: Option<crate::node::Pair>,
    /// The directory of the sockets of its relay, through which the
    /// recordings are copied to the other node.
    pub pair_sockets: Option<PathBuf>,
}

/// What leaves the core besides the chain itself: the time-stamps of the
/// heads and the SIEM export (ADR-0012).
struct Exports {
    timestamper: Option<Arc<Timestamper>>,
    forwarders: Vec<Forwarder>,
}

impl Exports {
    /// Reads the anchors, bundles and keys of both.
    fn load(config: &CoreConfig, info: &StartInfo) -> Result<Self, CoreError> {
        Ok(Self {
            timestamper: Timestamper::of(&config.audit)?.map(Arc::new),
            forwarders: {
                let credentials = credentials_directory();
                let forwarders = Forwarder::load_all(&info.audit_outputs, credentials.as_deref())?;
                match &config.audit.siem_pseudonym_key {
                    Some(key) => {
                        let pseudonyms = Arc::new(Pseudonyms::load(key, credentials.as_deref())?);
                        forwarders
                            .into_iter()
                            .map(|f| f.with_pseudonyms(pseudonyms.clone()))
                            .collect()
                    }
                    None if config.audit.siem_names => {
                        if !forwarders.is_empty() {
                            tracing::warn!(
                                event = "audit.siem_names",
                                "les collecteurs SIEM reçoivent les noms en clair \
                                 (core.audit.siem_names) : ils y restent après l'effacement d'un \
                                 compte (ADR-0036)"
                            );
                        }
                        forwarders.into_iter().map(Forwarder::with_names).collect()
                    }
                    None => forwarders,
                }
            },
        })
    }

    fn spawn(self, pool: &sqlx::PgPool, recorder: &Arc<Recorder>) -> Vec<JoinHandle<()>> {
        let mut tasks: Vec<_> = self
            .forwarders
            .into_iter()
            .map(|f| f.spawn(pool.clone(), recorder.clone()))
            .collect();
        tasks.extend(
            self.timestamper
                .map(|t| t.spawn(pool.clone(), recorder.clone())),
        );
        tasks
    }
}

/// Time allowed at stop for the queue, `core.stopped` and the final head.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Time allowed to a core that lost its role: with the interval between two
/// looks at PostgreSQL, well below [`crate::node::LOSS_BOUND`].
const HALT_TIMEOUT: Duration = Duration::from_millis(100);

/// Writes granting events in one transaction and tells the signer.
/// The grant key, activated (granting record) if new, and the access
/// policy, compiled before any agent connects (ADR-0022).
async fn load_authorities(
    store: &PgStore,
    keys: &Keys,
    recorder: &Arc<Recorder>,
) -> Result<(GrantAuthority, Arc<Policies>), CoreError> {
    if keys.grant.hybrid_key().is_none() {
        tracing::warn!(
            event = "grant.signing_classical",
            "grants signés par ECDSA P-256 seul : donner une clé hybride à core.grant_hybrid_key \
             (« ostena ca key new --hybrid ») une fois les agents et le coffre à jour"
        );
    }
    let (grants, activated) = GrantAuthority::load(store.pool(), keys.grant.clone()).await?;
    if let Some(appended) = activated {
        recorder.critical(&[appended]);
    }
    let policies = Policies::recorded(recorder.clone());
    policies.reload(store.pool(), unix_now()).await?;
    Ok((grants, policies))
}

async fn write_granting(store: &PgStore, events: Vec<Event>) -> Result<(), CoreError> {
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    let appended = audit::append_many(&mut tx, events).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    store.recorder().critical(&appended);
    Ok(())
}

fn core_event(kind: EventKind) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Core, audit::CORE_ACTOR)
}

/// Writes `core.stopped`; with `term`, nothing was lost in the queue, and
/// that activation is marked as ended in order.
async fn write_stopped(store: &PgStore, term: Option<u64>) -> Result<(), CoreError> {
    let write = |e: sqlx::Error| CoreError::AuditWrite(e.to_string());
    let mut tx = store.pool().begin().await.map_err(write)?;
    if let Some(term) = term {
        crate::node::stopped(&mut tx, term).await?;
    }
    let appended = audit::append(&mut tx, core_event(EventKind::CoreStopped)).await?;
    tx.commit().await.map_err(write)?;
    store.recorder().critical(&[appended]);
    Ok(())
}

/// The start records besides `core.started`.
fn start_events(signer: &HeadSigner, info: &StartInfo) -> Vec<Event> {
    let mut events = vec![signer.signing_started()];
    for (code, message) in &info.waivers {
        events.push(
            core_event(EventKind::ConfigWaiver)
                .text(field::CODE, truncate(code))
                .text(field::REASON, truncate(message)),
        );
    }
    events
}

/// The identity sources of `[core.identity]` (ADR-0021).
fn load_directories(
    config: &CoreConfig,
    credentials: Option<&Path>,
) -> Result<Option<Arc<Directories>>, CoreError> {
    let Some(identity) = &config.identity else {
        return Ok(None);
    };
    Directories::load(identity, credentials).map(|d| Some(Arc::new(d)))
}

/// The synchronisation of the identity sources of `keys`, if any.
fn identity_of(
    keys: &Keys,
    store: &PgStore,
    recorder: &Arc<Recorder>,
) -> Option<Arc<crate::identity::Identity>> {
    let directories = keys.directories.clone()?;
    Some(Arc::new(crate::identity::Identity::new(
        directories,
        store.pool().clone(),
        recorder.clone(),
    )))
}

/// The purge past the retention periods (ADR-0033).
fn retention(shared: &Shared, config: &CoreConfig) -> JoinHandle<()> {
    Arc::new(crate::retention::Retention::new(
        shared.store.pool().clone(),
        shared.recorder.clone(),
        shared.transcripts.clone(),
        config.retention(),
        crate::erasure::directories(config),
        Arc::new(SystemClock),
    ))
    .spawn()
}

/// The index of the search in the history (ADR-0046), if it is enabled and
/// the recordings have their key.
fn indexer(shared: &Shared, config: &CoreConfig) -> Option<JoinHandle<()>> {
    if !config.search.enabled {
        return None;
    }
    let transcripts = shared.transcripts.clone()?;
    crate::search::Indexer::new(shared.store.pool().clone(), transcripts)
        .map(crate::search::Indexer::spawn)
}

/// The epochs of the audit chain (ADR-0034).
fn epoch_keeper(
    shared: &Shared,
    signer: &Arc<HeadSigner>,
    stamping: Option<Arc<Timestamper>>,
    config: &CoreConfig,
) -> JoinHandle<()> {
    crate::epochs::Keeper::new(
        shared.store.pool().clone(),
        signer.clone(),
        stamping,
        shared.recorder.clone(),
        (config.audit.epoch_days, config.retention().audit_days),
        Arc::new(SystemClock),
    )
    .spawn()
}

/// The background tasks of a started core.
fn background(
    listener: &Arc<CoreListener>,
    notices: PgListener,
    shared: &Arc<Shared>,
    signer: &Arc<HeadSigner>,
    identity: Option<&Arc<crate::identity::Identity>>,
) -> Vec<JoinHandle<()>> {
    let mut tasks = vec![
        tokio::spawn(accept(listener.clone(), shared.clone())),
        tokio::spawn(follow_notices(notices, shared.clone())),
        tokio::spawn(resync_on_request(shared.clone())),
        tokio::spawn(reload_periodically(shared.clone())),
        tokio::spawn(signer.clone().run()),
        tokio::spawn(renew_host_certificates(shared.clone())),
        tokio::spawn(follow_policy_changes(shared.clone())),
        tokio::spawn(repeat_deadlines(shared.clone())),
        tokio::spawn(follow_observations(shared.clone())),
        tokio::spawn(order_updates(shared.clone())),
    ];
    // The synchronisation of the identity sources (ADR-0021).
    if let Some(identity) = identity {
        tasks.extend(identity.spawn());
    }
    tasks
}

/// The accounts of the vault in the portal (ADR-0038, section 13), if this
/// core has one; the tickets are those of the access requests.
fn checkouts(
    config: &CoreConfig,
    keys: &Keys,
    shared: &Shared,
    recorder: &Arc<Recorder>,
    tickets: (
        Vec<ostena_common::ticket::TicketFormat>,
        Option<Arc<crate::ticket_webhook::TicketWebhook>>,
    ),
) -> Option<crate::checkout::Checkouts> {
    let (vault, relay) = (config.vault.as_ref()?, shared.vault.clone()?);
    Some(crate::checkout::Checkouts::new(
        shared.store.pool().clone(),
        recorder.clone(),
        shared.policies.clone(),
        shared.transcripts.clone(),
        keys.grant.clone(),
        Arc::new(move |request| {
            let relay = relay.clone();
            Box::pin(async move { relay.ask(request).await })
        }),
        crate::checkout::Settings {
            enabled: vault.checkout,
            ttl_secs: config.approval.request_ttl_secs,
            keep_secs: u64::from(config.retention().sessions_days) * 86_400,
            tickets: tickets.0,
            webhook: tickets.1,
        },
    ))
}

/// The access requests of the portal (ADR-0031, ADR-0039), and its
/// emergency accesses, with the ticket system of both.
fn approvals(
    config: &CoreConfig,
    keys: &Keys,
    shared: &Shared,
    recorder: &Arc<Recorder>,
    credentials: Option<&Path>,
) -> Result<
    (
        crate::approval::Approvals,
        crate::emergency::Emergencies,
        Option<crate::checkout::Checkouts>,
    ),
    CoreError,
> {
    // Checked with the configuration (CFG-V012).
    let tickets = ostena_common::ticket::parse_all(&config.approval.ticket_formats).map_err(
        |(format, e)| {
            CoreError::Invalid(format!(
                "core.approval.ticket_formats : « {} » : {e}",
                format.escape_debug()
            ))
        },
    )?;
    let webhook = config
        .approval
        .ticket_webhook
        .as_ref()
        .map(|w| crate::ticket_webhook::TicketWebhook::load(w, credentials).map(Arc::new))
        .transpose()?;
    let emergencies = crate::emergency::Emergencies::new(
        shared.store.pool().clone(),
        recorder.clone(),
        shared.policies.clone(),
        shared.transcripts.clone(),
        config.approval.emergency,
    )
    .with_tickets(tickets.clone(), webhook.clone());
    let passwords = (tickets.clone(), webhook.clone());
    let checkouts = checkouts(config, keys, shared, recorder, passwords);
    let approvals = crate::approval::Approvals::new(
        shared.store.pool().clone(),
        recorder.clone(),
        shared.policies.clone(),
        shared.transcripts.clone(),
        config.approval.request_ttl_secs,
    )
    .with_ticket_formats(tickets)
    .with_ticket_webhook(webhook);
    Ok((approvals, emergencies, checkouts))
}

/// The alerts outside the portal (ADR-0066): with a portal, where they are
/// set, and the key that seals their secrets.
fn alerts(config: &CoreConfig, keys: &Keys, shared: &Shared) -> Option<Arc<crate::alerts::Alerts>> {
    let (web, key) = (config.web.as_ref()?, keys.totp.clone()?);
    Some(Arc::new(crate::alerts::Alerts::new(
        shared.store.pool().clone(),
        shared.recorder.clone(),
        key,
        web.origin.clone(),
        Arc::new(SystemClock),
    )))
}

/// The machines of the directories (ADR-0067), if there is one.
fn discovery(keys: &Keys, shared: &Shared) -> Option<Arc<crate::discovery::Discovery>> {
    Some(Arc::new(crate::discovery::Discovery::new(
        shared.store.pool().clone(),
        keys.directories.clone()?,
        Arc::new(SystemClock),
    )))
}

/// The review of the rights (ADR-0040, section 10).
fn reviews(shared: &Shared, config: &CoreConfig) -> JoinHandle<()> {
    crate::review::Reviews::new(
        shared.store.pool().clone(),
        shared.recorder.clone(),
        config.rights_review.clone(),
        Arc::new(SystemClock),
    )
    .spawn()
}

/// The OIDC and SAML providers of the portal (ADR-0021).
fn providers(
    config: &CoreConfig,
    keys: &Keys,
) -> Result<
    (
        Arc<crate::identity::oidc::OidcProviders>,
        Arc<crate::identity::saml::SamlProviders>,
    ),
    CoreError,
> {
    // Their secrets and keys are read now, so that a wrong file stops the start.
    let oidc = Arc::new(match &config.identity {
        Some(identity) => crate::identity::oidc::OidcProviders::load(
            &identity.oidc,
            credentials_directory().as_deref(),
        )?,
        None => crate::identity::oidc::OidcProviders::default(),
    });
    // The SAML providers: their signing keys read now, likewise.
    let saml = Arc::new(match &config.identity {
        Some(identity) => {
            crate::identity::saml::SamlProviders::load(&identity.saml, keys.saml.as_ref())?
        }
        None => crate::identity::saml::SamlProviders::default(),
    });
    Ok((oidc, saml))
}

/// The listeners of `[core.login]` (ADR-0010, ADR-0015) and of
/// `[core.web]` (ADR-0020): one authenticator and one attempt limiter for
/// both.
async fn start_login(
    config: &CoreConfig,
    keys: &Keys,
    shared: &Arc<Shared>,
    identity: Option<Arc<crate::identity::Identity>>,
    federation: Option<Arc<crate::federation::Federation>>,
    alerts: Option<Arc<crate::alerts::Alerts>>,
    notice: &ostena_common::config::Notice,
) -> Result<(Option<LoginListener>, Option<WebListener>), CoreError> {
    let Some(settings) = &config.login else {
        return Ok((None, None));
    };
    let (Some(ssh), Some(totp), Some(name_mac)) =
        (keys.ssh.clone(), keys.totp.clone(), keys.name_mac.clone())
    else {
        return Err(CoreError::Startup(
            "[core.login] exige [core.ssh] et core.login.totp_key".into(),
        ));
    };
    let tls = tls::server_config(&keys.server, ClientAuth::None, &[b"http/1.1"])
        .map_err(|e| CoreError::Startup(e.to_string()))?;
    let mut authenticator = PgAuthenticator::new(
        shared.store.pool().clone(),
        shared.recorder.clone(),
        ssh,
        totp,
        settings,
    )
    .with_name_mac(name_mac);
    if let Some(identity) = identity {
        authenticator = authenticator.with_identity(identity);
    }
    // WebAuthn second factor: the relying party is the portal (ADR-0021).
    if let Some(web) = &config.web {
        authenticator = authenticator.with_webauthn(crate::authn::WebAuthnRp::new(
            &web.origin,
            web.webauthn_rs256,
        ));
        // `ostena login --device` is confirmed in the portal, on its device
        // view: without a portal, `AUTH-E006`.
        authenticator = authenticator.with_device_flow(format!("{}/#device", web.origin));
    }
    let authenticator = Arc::new(authenticator);
    let limits = LoginLimits::from_config(settings);
    let attempts = Arc::new(Attempts::new(limits.attempts_per_minute));
    let login = LoginListener::bind_sharing(
        settings.listen,
        tls,
        limits,
        authenticator.clone(),
        attempts.clone(),
    )
    .await?;
    let Some(web) = &config.web else {
        return Ok((Some(login), None));
    };
    let groups = if web.tls_classic_fallback {
        WebGroups::HybridThenClassic
    } else {
        WebGroups::Hybrid
    };
    let tls = tls::web_server_config(&keys.server, groups)
        .map_err(|e| CoreError::Startup(e.to_string()))?;
    let (oidc, saml) = providers(config, keys)?;
    let (approvals, emergencies, checkouts) = approvals(
        config,
        keys,
        shared,
        &shared.recorder,
        credentials_directory().as_deref(),
    )?;
    let listener = WebListener::bind(
        web.listen,
        tls,
        WebSettings::from_config(web).with_notice(notice),
        Arc::new(
            PgWebBackend::new(authenticator)
                .with_alerts(alerts)
                .with_discovery(discovery(keys, shared))
                .with_stalled(shared.stalled.clone())
                .with_separation(crate::policy::separation(&config.admin))
                .with_approvals(approvals)
                .with_emergencies(emergencies)
                .with_checkouts(checkouts)
                .with_suspend_after_days(config.rights_review.suspend_after_days)
                .with_access(web_access(shared))
                .with_gateway_setup(gateway_setup(config, keys))
                .with_transcripts(shared.transcripts.clone())
                .with_search(config.search.enabled)
                .with_observations(shared.observations.clone())
                .with_oidc(oidc)
                .with_saml(saml)
                .with_federation(federation),
        ),
        attempts,
    )
    .await?;
    tracing::info!(
        event = "web.tls_groups",
        groups = ?groups.names(),
        origin = %web.origin,
        "groupes TLS de l'écouteur web (X25519MLKEM768 : écart admis, ADR-0009)"
    );
    Ok((Some(login), Some(listener)))
}

/// Ostena as an identity provider (ADR-0047), if `[core.federation]` is set.
async fn start_federation(
    config: &CoreConfig,
    keys: &Keys,
    shared: &Shared,
    recorder: &Arc<Recorder>,
) -> Result<Option<crate::federation::start::Running>, CoreError> {
    let Some(signing) = &keys.federation else {
        return Ok(None);
    };
    let parts = crate::federation::Parts {
        pool: shared.store.pool().clone(),
        recorder: recorder.clone(),
        policies: shared.policies.clone(),
        grants: shared.grants.clone(),
        certificates: crate::federation::saml::Certificates::load(shared.store.pool(), signing)
            .await?,
        keys: signing.clone(),
        logout: crate::federation::start::logout_client(config)?,
    };
    crate::federation::start::start(config, &keys.server, parts).await
}

/// The listener of `[core.scim]` (ADR-0040, section 9).
async fn start_scim(
    config: &CoreConfig,
    keys: &Keys,
    shared: &Shared,
    recorder: &Arc<Recorder>,
) -> Result<Option<ScimListener>, CoreError> {
    let pool = shared.store.pool().clone();
    let (Some(settings), Some(provisioner)) = (
        &config.scim,
        Provisioner::new(config, pool, recorder.clone()),
    ) else {
        return Ok(None);
    };
    let tls = tls::server_config(&keys.server, ClientAuth::None, &[b"http/1.1"])
        .map_err(|e| CoreError::Startup(e.to_string()))?;
    ScimListener::bind(settings, tls, provisioner)
        .await
        .map(Some)
}

/// A started core. Dropping it does not stop it: call [`RunningCore::stop`].
pub struct RunningCore {
    shared: Arc<Shared>,
    listener: Arc<CoreListener>,
    tunnel_addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
    writer: JoinHandle<()>,
    signer: Arc<HeadSigner>,
    login: Option<LoginListener>,
    web: Option<WebListener>,
    scim: Option<ScimListener>,
    federation: Option<crate::federation::start::Running>,
    /// The activation of this core: its lock, watched (ADR-0041).
    lease: crate::node::Lease,
}

impl std::fmt::Debug for RunningCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningCore")
            .field("tunnel_addr", &self.tunnel_addr)
            .finish_non_exhaustive()
    }
}

/// The metrics of a running core.
#[derive(Clone)]
pub struct CoreMetrics(std::sync::Weak<Shared>);

impl std::fmt::Debug for CoreMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreMetrics").finish_non_exhaustive()
    }
}

impl CoreMetrics {
    /// Adds them to `text`.
    pub async fn write(&self, text: &mut ostena_common::metrics::Text) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        let counted = crate::metrics::count(shared.store.pool(), unix_now()).await;
        crate::metrics::write(text, counted.as_ref(), shared.tunnels.open());
    }
}

/// What a new gateway needs to join this core (ADR-0053).
fn gateway_setup(config: &CoreConfig, keys: &Keys) -> GatewaySetup {
    let root = keys.root.certificate();
    GatewaySetup {
        version: env!("CARGO_PKG_VERSION").into(),
        root_certificate: ostena_crypto::pki::pem_certificate(root),
        root_fingerprint: hex(&tls::fingerprint(root)),
        names: ostena_crypto::pki::dns_names(keys.server.certificate()),
        core_port: config.tunnel_listen.port(),
        enrollment_port: config.enrollment_listen().port(),
    }
}

/// What the access decisions of the portal need: the grant key, the
/// access decision point and the connected agents.
fn web_access(shared: &Shared) -> WebAccess {
    WebAccess {
        grants: shared.grants.clone(),
        policies: shared.policies.clone(),
        agents: Arc::new(Directory {
            tunnels: shared.tunnels.clone(),
            cache: shared.cache.clone(),
        }),
        relays: shared.relays.clone(),
        probes: shared.probes.clone(),
        rdp_files: shared.rdp_files.clone(),
    }
}

impl RunningCore {
    /// Waits until this core is the active one of its database and records
    /// it (`core.node_activated`, ADR-0041), then loads the registry, checks the audit chain and signs a head, writes
    /// the start records, binds the tunnel listener, prepares the enrolment
    /// listener (opened if a token is valid) and starts the background
    /// tasks.
    ///
    /// # Errors
    ///
    /// [`CoreError`] if the registry cannot be read, a listener cannot be
    /// bound, the audit chain is inconsistent (`CORE-E011`) or a start
    /// record cannot be written (`CORE-E010`).
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[allow(clippy::too_many_lines, reason = "the start, in order")]
    pub async fn start(
        config: &CoreConfig,
        store: PgStore,
        keys: &Keys,
        info: &StartInfo,
    ) -> Result<Self, CoreError> {
        // Unreadable anchors, bundles or keys refuse the start before
        // anything is written.
        let exports = Exports::load(config, info)?;
        // Before anything else is read or written: what is in the database
        // is final only from there on.
        let (lease, activated) = crate::node::activate(store.pool(), info.pair.clone()).await?;
        let cache = store.cache();
        store.reload().await?;
        let recorder = store.recorder();
        recorder.critical(&[activated]);
        let chain = audit::ensure_genesis(store.pool()).await?;
        let signer = Arc::new(HeadSigner::new(
            store.pool().clone(),
            keys.audit.clone(),
            Cadence::from(&config.audit),
            Arc::new(SystemClock),
            recorder.clone(),
        ));
        if !keys.audit.is_hybrid() {
            tracing::warn!(
                event = "audit.signing_classical",
                "têtes de la chaîne d'audit signées par ECDSA P-256 seul : passer à une clé \
                 hybride (« ostena ca key new --hybrid ») pour qu'elles restent probantes à long \
                 terme"
            );
        }
        // A broken segment refuses the start (CORE-E011).
        signer.sign_now().await?;
        write_granting(&store, start_events(&signer, info)).await?;
        let recovered = recover_transcripts(keys, &store, &recorder).await?;
        let (grants, policies) = load_authorities(&store, keys, &recorder).await?;
        let startup = |e: TunnelError| CoreError::Startup(e.to_string());
        let limits = Limits::default();
        let (listener, tunnel_addr) = bind_tunnel(config, keys, &cache, limits)?;
        let certificate_lifetime = u64::from(config.agent_certificate_days) * DAY;
        let enrollment = enrollment(config, keys, &store, certificate_lifetime)?;
        let shared = Arc::new(Shared {
            store,
            cache,
            issuer: keys.issuing.clone(),
            enrollment,
            tunnels: Arc::default(),
            relays: Arc::default(),
            probes: Arc::default(),
            certificate_lifetime,
            limits,
            recorder: recorder.clone(),
            grants: Arc::new(grants),
            ssh: keys.ssh.clone(),
            listener: keys.listener.clone(),
            rdp_files: keys.rdp_files.clone(),
            transcripts: keys.transcripts.clone(),
            observations: Arc::default(),
            policies,
            resync: tokio::sync::Notify::new(),
            grant_requests: rate::Limiter::new(rate::GRANT_REQUESTS),
            host_keys: rate::Limiter::new(rate::HOST_KEYS),
            stream_refusals: rate::Limiter::new(rate::STREAM_REFUSALS),
            vault_requests: rate::Limiter::new(rate::VAULT_REQUESTS),
            assertions: rate::Limiter::new(rate::ASSERTIONS),
            federation: std::sync::OnceLock::new(),
            asserting: config
                .federation
                .as_ref()
                .and(config.web.as_ref())
                .map(|web| web.origin.clone()),
            vault: vault_link::Relay::new(config).map(Arc::new),
            apps: apps_site(config),
            banner: info.notice.banner(),
            term: lease.term(),
            stalled: lease.stalled(),
        });
        write_started(&shared.store, tunnel_addr).await?;
        let identity = identity_of(keys, &shared.store, &recorder);
        let federation = start_federation(config, keys, &shared, &recorder).await?;
        if let Some(running) = &federation {
            let _ = shared.federation.set(running.federation.clone());
        }
        let alerts = alerts(config, keys, &shared);
        let (login, web) = start_login(
            config,
            keys,
            &shared,
            identity.clone(),
            federation.as_ref().map(|f| f.federation.clone()),
            alerts.clone(),
            &info.notice,
        )
        .await?;
        let scim = start_scim(config, keys, &shared, &recorder).await?;
        // Tokens issued while the core was stopped.
        shared.enrollment.wake().await.map_err(startup)?;
        let notices = listen(shared.store.pool()).await?;
        let stamping = exports.timestamper.clone();
        let exporting = exports.spawn(shared.store.pool(), &recorder);
        let writer = tokio::spawn(audit::run_writer(shared.store.pool().clone(), recorder));
        let mut copying = copy_recordings(keys, info, &shared.store, &lease)?;
        // Once their copy is set up, before the first agent.
        copying.extend(recovered.into_iter().flat_map(|r| r.spawn(unix_now)));
        let mut tasks = background(&listener, notices, &shared, &signer, identity.as_ref());
        tasks.extend(copying);
        tasks.extend([retention(&shared, config), reviews(&shared, config)]);
        tasks.extend(indexer(&shared, config));
        tasks.extend(alerts.iter().map(crate::alerts::Alerts::spawn));
        tasks.push(epoch_keeper(&shared, &signer, stamping, config));
        tasks.extend(exporting);
        tasks.extend(vault_link::spawn(config, &shared.store, &shared.recorder));
        tracing::info!(
            event = "core.started",
            tunnel = %tunnel_addr,
            tunnel_tcp = %listener.tcp_local_addr(),
            enrollment = %shared.enrollment.addr(),
            chain = %chain,
            kid = %signer.kid(),
            grant_kid = %shared.grants.kid(),
            ssh = shared.ssh.is_some(),
            login = ?login.as_ref().map(LoginListener::local_addr),
            web = ?web.as_ref().map(WebListener::local_addr),
            scim = ?scim.as_ref().map(ScimListener::local_addr),
            federation = ?federation.as_ref().map(crate::federation::start::Running::local_addr),
            "core démarré"
        );
        Ok(Self {
            shared,
            listener,
            tunnel_addr,
            tasks,
            writer,
            signer,
            login,
            web,
            scim,
            federation,
            lease,
        })
    }

    /// What this core says to the metrics (ADR-0051); nothing once it is
    /// stopped.
    pub fn metrics(&self) -> CoreMetrics {
        CoreMetrics(Arc::downgrade(&self.shared))
    }

    /// The term of this activation (ADR-0041).
    pub fn term(&self) -> u64 {
        self.shared.term
    }

    /// Returns, with the reason, once this core must not be active any
    /// more: then call [`Self::halt`], at once.
    pub fn lost(&self) -> impl Future<Output = String> + Send + use<> {
        let mut lost = self.lease.watch();
        async move {
            // Nobody watches any more: as unsafe as a lock lost.
            lost.wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|reason| reason.clone())
                .unwrap_or_else(|| "surveillance de PostgreSQL arrêtée".into())
        }
    }

    /// Stops at once, writing nothing (ADR-0041, section 4): another node
    /// may become active. The process must end right after: tasks of open
    /// sessions remain, without a database nor a tunnel.
    pub async fn halt(self) {
        // From here on, no task gets a connection: nothing more is written.
        let closing = self.shared.store.pool().close();
        for task in &self.tasks {
            task.abort();
        }
        self.writer.abort();
        self.close_listeners("core devenu passif");
        // The time for the closes to leave; the connections end with the
        // process anyway.
        tokio::join!(tokio::time::sleep(HALT_TIMEOUT), async {
            let _ = tokio::time::timeout(HALT_TIMEOUT, closing).await;
        });
        tracing::warn!(
            event = "core.halted",
            pending = self.shared.recorder.pending(),
            "core arrêté sans rien écrire de plus"
        );
    }

    /// Closes every listener and every tunnel.
    fn close_listeners(&self, reason: &str) {
        if let Some(login) = &self.login {
            login.close();
        }
        if let Some(web) = &self.web {
            web.close();
        }
        if let Some(scim) = &self.scim {
            scim.close();
        }
        if let Some(federation) = &self.federation {
            federation.close();
        }
        self.listener.close();
        self.shared.enrollment.close();
        self.shared
            .tunnels
            .close_all(&TunnelError::ConnectionLost(reason.into()));
    }

    /// The bound address of the web listener, if `[core.web]` is set.
    pub fn web_addr(&self) -> Option<SocketAddr> {
        self.web.as_ref().map(WebListener::local_addr)
    }

    /// The bound address of the listener for the servers of the applications
    /// that trust Ostena, if `core.federation.listen` is set.
    pub fn federation_addr(&self) -> Option<SocketAddr> {
        self.federation.as_ref()?.local_addr()
    }

    /// The bound address of the SCIM listener, if `[core.scim]` is set.
    pub fn scim_addr(&self) -> Option<SocketAddr> {
        self.scim.as_ref().map(ScimListener::local_addr)
    }

    /// The bound address of the login listener, if `[core.login]` is set.
    pub fn login_addr(&self) -> Option<SocketAddr> {
        self.login.as_ref().map(LoginListener::local_addr)
    }

    /// The bound tunnel address.
    pub fn tunnel_addr(&self) -> SocketAddr {
        self.tunnel_addr
    }

    /// The enrolment address.
    pub fn enrollment_addr(&self) -> SocketAddr {
        self.shared.enrollment.addr()
    }

    /// Whether the enrolment listener is bound.
    pub fn enrollment_open(&self) -> bool {
        self.shared.enrollment.is_open()
    }

    /// Open tunnels.
    pub fn open_tunnels(&self) -> usize {
        self.shared.tunnels.open()
    }

    /// Whether the copy of the registry can be used.
    pub fn registry_available(&self) -> bool {
        self.shared.cache.is_available()
    }

    /// The head signer.
    pub fn signer(&self) -> &Arc<HeadSigner> {
        &self.signer
    }

    /// Stops: closes both listeners and every tunnel, writes the queued
    /// audit events and `core.stopped`, then signs a last head; each step
    /// gets at most two seconds.
    pub async fn stop(self) {
        for task in &self.tasks {
            task.abort();
        }
        self.close_listeners("arrêt du core");
        let flushed = self.shared.recorder.flush(STOP_TIMEOUT).await;
        if !flushed {
            tracing::warn!(
                event = "audit.append_failed",
                pending = self.shared.recorder.pending(),
                "file d'audit non vidée à l'arrêt"
            );
        }
        let stopped = tokio::time::timeout(
            STOP_TIMEOUT,
            write_stopped(&self.shared.store, flushed.then_some(self.shared.term)),
        )
        .await;
        match stopped {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(event = "audit.append_failed", code = e.code(), "{e}"),
            Err(_) => tracing::warn!(
                event = "audit.append_failed",
                code = "CORE-E010",
                "core.stopped non écrit en 2 s"
            ),
        }
        match tokio::time::timeout(STOP_TIMEOUT, self.signer.sign_now()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(event = "audit.head_failed", code = e.code(), "{e}"),
            Err(_) => tracing::warn!(
                event = "audit.head_failed",
                "dernière tête non signée en 2 s"
            ),
        }
        self.writer.abort();
        // Last: the next core starts once this one has written everything.
        self.lease.release().await;
        tracing::info!(event = "core.stopped", "core arrêté");
    }
}

async fn accept(listener: Arc<CoreListener>, shared: Arc<Shared>) {
    while let Some(accepted) = listener.accept().await {
        let accepted = match accepted {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(event = "tunnel.refused", code = e.code(), "{e}");
                continue;
            }
        };
        let fingerprint = accepted.fingerprint;
        let Some(entry) = shared.cache.active(&fingerprint) else {
            accepted.tunnel.close(TunnelError::UnknownAgent);
            continue;
        };
        if entry.group != accepted.hello.gateway_group {
            let e = TunnelError::Protocol("groupe annoncé différent du certificat".into());
            tracing::warn!(
                event = "tunnel.refused",
                agent = %entry.agent,
                code = e.code(),
                "{e}"
            );
            shared.recorder.emit(
                agent_event(EventKind::TunnelRefused, Outcome::Refused, entry.agent)
                    .uuid(field::GROUP_ID, entry.group.to_bytes())
                    .text(field::CODE, e.code()),
            );
            accepted.tunnel.close(e);
            continue;
        }
        // An agent that knows a higher term has seen a later core: this one
        // is not the active node any more, or its database went back.
        if let Some(known) = accepted.term.filter(|known| *known > shared.term) {
            let e = TunnelError::StaleTerm {
                own: shared.term,
                known,
            };
            tracing::error!(
                event = "tunnel.refused",
                agent = %entry.agent,
                code = e.code(),
                "{e}"
            );
            shared.recorder.emit(
                agent_event(EventKind::TunnelRefused, Outcome::Refused, entry.agent)
                    .uuid(field::GROUP_ID, entry.group.to_bytes())
                    .text(field::CODE, e.code()),
            );
            accepted.tunnel.close(e);
            continue;
        }
        let heartbeat_secs =
            u16::try_from(shared.limits.heartbeat_interval.as_secs().clamp(1, 60)).unwrap_or(10);
        let ack = CoreMessage::HelloAck {
            protocol: PROTOCOL_VERSION,
            core_version: env!("CARGO_PKG_VERSION").into(),
            heartbeat_secs,
            // An older agent refuses a field it does not know.
            term: accepted.term.map(|_| shared.term),
            messages: accepted
                .messages
                .map(|_| ostena_tunnel::control::MESSAGES_VERSION),
        };
        if accepted.tunnel.send(&ack).await.is_err() {
            continue;
        }
        let tunnel = Arc::new(accepted.tunnel);
        shared.tunnels.add(fingerprint, tunnel.clone());
        // A revocation committed during the handshake: the notice may have
        // been handled before the tunnel was listed.
        if shared.cache.active(&fingerprint).is_none() {
            shared.tunnels.close(&[fingerprint], &TunnelError::Revoked);
            continue;
        }
        tracing::info!(
            event = "tunnel.agent_connected",
            agent = %entry.agent,
            group = %entry.group,
            agent_version = %accepted.hello.agent_version,
        );
        shared.recorder.emit(
            agent_event(
                EventKind::TunnelAgentConnected,
                Outcome::Success,
                entry.agent,
            )
            .uuid(field::GROUP_ID, entry.group.to_bytes())
            .text(
                field::AGENT_VERSION,
                truncate(&accepted.hello.agent_version),
            ),
        );
        let version = accepted.hello.agent_version;
        note_connected(&shared, entry.agent, version, accepted.address);
        tokio::spawn(streams(tunnel.clone(), entry.agent, shared.clone()));
        tokio::spawn(control(
            tunnel,
            fingerprint,
            entry.agent,
            entry.group,
            shared.clone(),
        ));
    }
}

/// With a pair, copies the recordings to the other node (ADR-0041), from
/// before the first agent; returns the tasks to stop with the core.
#[cfg(target_os = "linux")]
fn copy_recordings(
    keys: &Keys,
    info: &StartInfo,
    store: &PgStore,
    lease: &crate::node::Lease,
) -> Result<Vec<JoinHandle<()>>, CoreError> {
    let (Some(pair), Some(sockets), Some(transcripts)) =
        (&info.pair, &info.pair_sockets, &keys.transcripts)
    else {
        return Ok(Vec::new());
    };
    let (copies, tasks) = crate::copies::Copies::start(
        sockets,
        &pair.peer_node,
        transcripts,
        store.pool(),
        lease.alone(),
    )?;
    transcripts.copy_to(copies);
    Ok(tasks)
}

/// No pair outside Linux.
#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "as on Linux")]
fn copy_recordings(
    _: &Keys,
    _: &StartInfo,
    _: &PgStore,
    _: &crate::node::Lease,
) -> Result<Vec<JoinHandle<()>>, CoreError> {
    Ok(Vec::new())
}

/// Refuses SSH without its transcripts (ADR-0016), then finds those left
/// unsealed by the previous stop, of this core or of the one of the other
/// node.
async fn recover_transcripts(
    keys: &Keys,
    store: &PgStore,
    recorder: &Arc<Recorder>,
) -> Result<Option<transcripts::Recovered>, CoreError> {
    if keys.ssh.is_some() && keys.transcripts.is_none() {
        return Err(CoreError::Startup(format!(
            "[{}] [core.ssh] sans répertoire de transcripts ni clé d'empreinte des commandes",
            transcripts::REFUSED
        )));
    }
    let Some(transcripts) = &keys.transcripts else {
        return Ok(None);
    };
    let recovered = transcripts::recover(store.pool(), recorder, transcripts, unix_now()).await?;
    if recovered.sealed > 0 || recovered.waiting() > 0 {
        tracing::warn!(
            event = "transcript.recovered",
            sealed = recovered.sealed,
            waiting = recovered.waiting(),
            code = transcripts::INCOMPLETE,
            "transcripts interrompus par l'arrêt précédent : scellés incomplets, ou reprise par \
             leur agent attendue"
        );
    }
    Ok(Some(recovered))
}

/// Counts a refused session stream of `agent`: `true` if it is within the
/// limit and is reported on its own. Beyond it, the tunnel of the agent is
/// closed, and one aggregated line is logged per minute at most
/// (`tunnel.streams_limited`) instead of one event per refusal.
fn refusal_allowed(shared: &Shared, tunnel: &CoreTunnel, agent: Uuid) -> bool {
    match shared
        .stream_refusals
        .check(agent, std::time::Instant::now())
    {
        rate::Decision::Allowed => true,
        rate::Decision::Refused { log } => {
            if let Some(refused) = log {
                tracing::warn!(
                    event = "tunnel.streams_limited",
                    agent = %agent,
                    refused,
                    code = transcripts::REFUSED,
                    "flux de session refusés au-delà de la limite : tunnel de l'agent fermé"
                );
            }
            tunnel.close(TunnelError::Protocol(
                "trop de flux de session refusés".into(),
            ));
            false
        }
    }
}

/// The session streams an agent opens: transcripts (ADR-0016) are received
/// and sealed; any other class is refused, the core relays no session data
/// yet.
async fn streams(tunnel: Arc<CoreTunnel>, agent: Uuid, shared: Arc<Shared>) {
    loop {
        let (session, class, mut channel) = match tunnel.accept_channel().await {
            Ok(accepted) => accepted,
            // A bad stream header: the stream is refused, the tunnel stays
            // up. Once the tunnel is closed, nothing more comes.
            Err(TunnelError::Protocol(e)) if !tunnel.is_closed() => {
                tracing::warn!(event = "tunnel.channel_refused", agent = %agent, "{e}");
                continue;
            }
            Err(TunnelError::Version(v)) if !tunnel.is_closed() => {
                tracing::warn!(event = "tunnel.channel_refused", agent = %agent, version = v);
                continue;
            }
            Err(_) => return,
        };
        if let (Some(store), ostena_tunnel::StreamClass::Recording) = (&shared.transcripts, class) {
            let shared = shared.clone();
            let store = store.clone();
            let tunnel = tunnel.clone();
            tokio::spawn(async move {
                transcripts::receive(
                    shared.store.pool(),
                    &shared.recorder,
                    &store,
                    agent,
                    session,
                    channel,
                    unix_now,
                    || refusal_allowed(&shared, &tunnel, agent),
                )
                .await;
            });
        } else {
            if refusal_allowed(&shared, &tunnel, agent) {
                tracing::warn!(
                    event = "tunnel.channel_refused",
                    agent = %agent,
                    session = %session,
                    class = ?class,
                    "flux de session refusé par le core"
                );
            }
            ostena_tunnel::recording::refuse(&mut channel);
        }
    }
}

/// Sends `message` on `tunnel`; a failure is logged (the tunnel is closing).
async fn send(tunnel: &CoreTunnel, agent: Uuid, message: &CoreMessage) -> bool {
    match tunnel.send(message).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
            false
        }
    }
}

/// What the core pushes to an agent that connects: the grant key set, the
/// policy of its group, its SSH trust, and the revoked login sessions it
/// received grants for (it may have missed their revocation while
/// disconnected; it applies them again without harm).
async fn push_on_connect(tunnel: &CoreTunnel, agent: Uuid, group: Uuid, shared: &Shared) {
    let pool = shared.store.pool();
    if !send(
        tunnel,
        agent,
        &shared.grants.key_set_message(tunnel.peer_messages()),
    )
    .await
    {
        return;
    }
    match pushes::policy_message(pool, group).await {
        Ok(Some(policy)) => {
            send(tunnel, agent, &policy.message(tunnel.peer_messages())).await;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
        }
    }
    // Before the SSH trust: the agent applies the pushes in order, so its
    // SSH server has the banner once it has an identity.
    let notice = CoreMessage::Notice {
        banner: shared.banner.clone(),
    };
    send(tunnel, agent, &notice).await;
    push_ssh_trust(tunnel, agent, group, shared).await;
    send_pending_deadlines(Some((agent, tunnel)), shared).await;
    if !repeat_revocations(tunnel, agent, shared).await {
        // Not lost: the replay retries until it can read them.
        shared.resync.notify_one();
    }
}

/// Sends `agent` the revoked login sessions, not yet expired, it received
/// grants for or opened sessions with; it applies them again without harm.
/// `false` if they cannot be read.
async fn repeat_revocations(tunnel: &CoreTunnel, agent: Uuid, shared: &Shared) -> bool {
    match login::revoked_for_agent(shared.store.pool(), agent).await {
        Ok(sessions) => {
            for login_session in sessions {
                let message = CoreMessage::LoginRevoked {
                    login_session: login_session.to_string(),
                };
                send(tunnel, agent, &message).await;
            }
            true
        }
        Err(e) => {
            tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
            false
        }
    }
}

async fn push_ssh_trust(tunnel: &CoreTunnel, agent: Uuid, group: Uuid, shared: &Shared) {
    let Some(ssh) = &shared.ssh else {
        return;
    };
    match pushes::ssh_trust_message(shared.store.pool(), ssh, agent, group, unix_now()).await {
        Ok(trust) => {
            send(tunnel, agent, &trust).await;
        }
        Err(e) => {
            tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
        }
    }
}

/// Certifies the host key of `agent` (unless current: same key, current
/// host names of the group, not due), then pushes its SSH trust if the
/// certificate changed.
async fn certify_host(
    tunnel: &CoreTunnel,
    agent: Uuid,
    group: Uuid,
    key: &ostena_crypto::p256::VerifyingKey,
    shared: &Shared,
) {
    let Some(ssh) = &shared.ssh else {
        let refusal = Refusal {
            pdp_version: None,
            code: access::SSH_DISABLED,
            reason: "clé d'hôte SSH reçue, mais [core.ssh] n'est pas configuré".into(),
        };
        shared
            .recorder
            .emit(pushes::host_key_refused_event(agent, &refusal));
        return;
    };
    match pushes::certify_host(shared.store.pool(), ssh, agent, group, key, unix_now()).await {
        Ok(Some(appended)) => {
            shared.recorder.critical(&[appended]);
            push_ssh_trust(tunnel, agent, group, shared).await;
        }
        Ok(None) => {}
        Err(refusal) => {
            tracing::warn!(
                event = "ssh.host_key_refused",
                agent = %agent,
                code = refusal.code,
                "{}",
                refusal.reason
            );
            shared
                .recorder
                .emit(pushes::host_key_refused_event(agent, &refusal));
        }
    }
}

/// The core refused to certify a listener key (ADR-0028).
const LISTENER_REFUSED: &str = "RDP-E035";

fn listener_refused(agent: Uuid, code: &str, reason: &str, shared: &Shared) {
    tracing::warn!(event = "rdp.listener_refused", agent = %agent, code, "{reason}");
    shared.recorder.emit(
        agent_event(EventKind::RdpListenerRefused, Outcome::Refused, agent)
            .text(field::CODE, code)
            .text(field::REASON, truncate(reason)),
    );
}

/// Certifies the listener key of `agent` of `group` for `names`, which
/// must all be DNS names of the group (`ssh_host_names`, the names its
/// agents answer to), then sends the certificate and the authority. The
/// granting `rdp.listener_certified` record is written first.
async fn certify_listener(
    tunnel: &CoreTunnel,
    agent: Uuid,
    group: Uuid,
    key: &ostena_crypto::p256::VerifyingKey,
    names: &[String],
    shared: &Shared,
) {
    let refuse = |reason: String| listener_refused(agent, LISTENER_REFUSED, &reason, shared);
    let Some((authority, days)) = &shared.listener else {
        refuse("clé d'écoute RDP reçue, mais [core.rdp_native] n'est pas configuré".into());
        return;
    };
    let known = match pushes::group_host_names(shared.store.pool(), group).await {
        Ok(known) => known,
        Err(e) => {
            tracing::warn!(event = "rdp.listener_refused", agent = %agent, "{e}");
            return;
        }
    };
    if let Some(name) = names
        .iter()
        .find(|n| !known.iter().any(|k| k.eq_ignore_ascii_case(n)))
    {
        refuse(format!(
            "nom {name} hors des noms du groupe {group} (gateway_group.ssh_host_names)"
        ));
        return;
    }
    let now = unix_now();
    let validity = Validity {
        not_before: now.saturating_sub(SKEW),
        not_after: now + u64::from(*days) * 86_400,
    };
    let borrowed: Vec<&str> = names.iter().map(String::as_str).collect();
    let cert = match authority.issue_listener(key, &borrowed, validity) {
        Ok(cert) => cert,
        Err(e) => {
            refuse(e.to_string());
            return;
        }
    };
    let event = agent_event(EventKind::RdpListenerCertified, Outcome::Success, agent)
        .uuid(field::GROUP_ID, group.to_bytes())
        .bytes(field::P256_PUBLIC, key.to_bytes())
        .text(field::HOST_NAMES, truncate(&names.join(",")))
        .bytes(field::FINGERPRINT, tls::fingerprint(&cert))
        .u64(field::NOT_AFTER, validity.not_after);
    if let Err(e) = write_granting(&shared.store, vec![event]).await {
        tracing::warn!(event = "rdp.listener_certified", agent = %agent, "{e}");
        return;
    }
    tracing::info!(
        event = "rdp.listener_certified",
        agent = %agent,
        not_after = validity.not_after,
        "certificat d'écoute RDP émis"
    );
    let chain = format!(
        "{}{}",
        ostena_crypto::pki::pem_certificate(&cert),
        authority.certificate_pem()
    );
    send(
        tunnel,
        agent,
        &CoreMessage::RdpListenerCertificate {
            certificate: chain,
            not_after: validity.not_after,
        },
    )
    .await;
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        let digit = |c: u8| char::from(c).to_digit(16);
        let value = digit(pair[0])? * 16 + digit(pair[1])?;
        out[i] = u8::try_from(value).ok()?;
    }
    Some(out)
}

/// An `ssh_grant_request` (already validated by the tunnel).
fn ssh_request(message: &AgentMessage) -> Option<(u64, SshRequest)> {
    let AgentMessage::SshGrantRequest {
        request_id,
        subject,
        login_session,
        certificate_sha256,
        account,
        resource,
        client_address,
    } = message
    else {
        return None;
    };
    Some((
        *request_id,
        SshRequest {
            subject: Uuid::parse(subject)?,
            login_session: Uuid::parse(login_session)?,
            certificate_sha256: parse_hex32(certificate_sha256)?,
            account: account.clone(),
            resource: resource.clone(),
            client_address: client_address.clone(),
        },
    ))
}

async fn answer_ssh_grant(
    tunnel: &CoreTunnel,
    agent: Uuid,
    group: Uuid,
    message: &AgentMessage,
    shared: &Shared,
) {
    let Some((request_id, request)) = ssh_request(message) else {
        return;
    };
    let decided = if shared.ssh.is_none() {
        Err(Refusal {
            pdp_version: None,
            code: access::SSH_DISABLED,
            reason: "[core.ssh] n'est pas configuré".into(),
        })
    } else {
        access::ssh_grant(
            shared.store.pool(),
            &shared.policies,
            &shared.grants,
            agent,
            group,
            tunnel.peer_messages() >= HYBRID_GRANTS_SINCE,
            &request,
            unix_now(),
        )
        .await
    };
    let reply = match decided {
        Ok(issued) => {
            shared.recorder.critical(&[issued.appended]);
            tracing::info!(
                event = "access.ssh_granted",
                agent = %agent,
                jti = %issued.content.jti,
                user = %request.subject,
            );
            CoreMessage::SshGrant {
                request_id,
                grant: issued.grant,
            }
        }
        Err(refusal) => {
            tracing::warn!(
                event = "access.ssh_refused",
                agent = %agent,
                code = refusal.code,
                "{}",
                refusal.reason
            );
            shared
                .recorder
                .emit(access::ssh_refused_event(agent, &request, &refusal));
            refusal.to_message(request_id)
        }
    };
    send(tunnel, agent, &reply).await;
}

/// Carries a request of the agent to the vault and its answer back, aside:
/// a slow vault holds nothing else of the tunnel. The rate of the agent
/// bounds how many wait at once.
async fn carry_to_vault(
    tunnel: &Arc<CoreTunnel>,
    agent: Uuid,
    request_id: u64,
    request: String,
    shared: &Shared,
) {
    let refused = if within_limit(&shared.vault_requests, agent, "vault_request") {
        match &shared.vault {
            Some(relay) => {
                let (relay, tunnel) = (Arc::clone(relay), Arc::clone(tunnel));
                tokio::spawn(async move {
                    let (answer, refused) = relay.carry(&request).await;
                    tracing::info!(
                        event = "vault_link.carried",
                        agent = %agent,
                        code = refused.as_deref().unwrap_or("-"),
                    );
                    send(
                        &tunnel,
                        agent,
                        &CoreMessage::VaultAnswer { request_id, answer },
                    )
                    .await;
                });
                return;
            }
            None => "ce core n'a pas de coffre ([core.vault])",
        }
    } else {
        "trop de demandes de cet agent"
    };
    let answer = vault_link::Relay::refusal(refused);
    send(
        tunnel,
        agent,
        &CoreMessage::VaultAnswer { request_id, answer },
    )
    .await;
}

/// Answers, aside, the request that a web application made to Ostena
/// through the agent that opened it (ADR-0047).
async fn answer_assertion(
    tunnel: &Arc<CoreTunnel>,
    agent: Uuid,
    message: AgentMessage,
    shared: &Shared,
) {
    let AgentMessage::AssertionRequest {
        request_id,
        session_id,
        post,
        parameters,
    } = message
    else {
        return;
    };
    let refused = move |code: &str, message: &str| CoreMessage::SessionRefused {
        request_id,
        code: code.to_owned(),
        message: truncate(message),
    };
    if !within_limit(&shared.assertions, agent, "assertion_request") {
        send(tunnel, agent, &refused(access::RATE_LIMITED, "")).await;
        return;
    }
    let (Some(federation), Some(session)) = (shared.federation.get(), Uuid::parse(&session_id))
    else {
        let code = FedCode::UnknownClient;
        send(tunnel, agent, &refused(code.as_str(), code.label())).await;
        return;
    };
    let (federation, tunnel) = (Arc::clone(federation), Arc::clone(tunnel));
    tokio::spawn(async move {
        let reply = match federation.carry(agent, session, post, &parameters).await {
            Ok(carried) => CoreMessage::AssertionAnswer {
                request_id,
                url: carried.url,
                form: carried.form,
            },
            Err(e) => {
                let (code, reason) = e.told();
                tracing::warn!(
                    event = "federation.carry_refused",
                    agent = %agent,
                    session = %session,
                    code,
                    "{e:?}"
                );
                refused(code, reason)
            }
        };
        send(&tunnel, agent, &reply).await;
    });
}

async fn answer_session(
    tunnel: &CoreTunnel,
    agent: Uuid,
    group: Uuid,
    request_id: u64,
    grant: &str,
    shared: &Shared,
) {
    let opened = access::open_session(
        shared.store.pool(),
        &shared.policies,
        &shared.grants,
        agent,
        group,
        tunnel.peer_messages() >= HYBRID_GRANTS_SINCE,
        request_id,
        grant,
        access::Public {
            apps: shared.apps.as_ref(),
            assertions: shared
                .asserting
                .as_deref()
                .filter(|_| tunnel.peer_messages() >= ASSERTIONS_SINCE),
        },
        unix_now(),
    )
    .await;
    let reply = match opened {
        Ok(opened) => {
            shared.recorder.critical(&[opened.appended]);
            tracing::info!(event = "access.session_opened", agent = %agent, session = %opened.session);
            opened.params
        }
        Err(refusal) => {
            tracing::warn!(
                event = "access.session_refused",
                agent = %agent,
                code = refusal.code,
                "{}",
                refusal.reason
            );
            shared.recorder.emit(access::session_refused_event(
                agent,
                access::jti_of(grant),
                &refusal,
            ));
            refusal.to_message(request_id)
        }
    };
    send(tunnel, agent, &reply).await;
}

/// Records a session report of the agent, then acknowledges it so that
/// the agent drops it from its queue (ADR-0012). A report already applied
/// (sent again after a lost link) is acknowledged without a second record;
/// one that cannot be written is not acknowledged, and comes back.
async fn close_session(tunnel: &CoreTunnel, agent: Uuid, message: AgentMessage, shared: &Shared) {
    let AgentMessage::SessionClosed {
        report_id,
        session_id,
        reason,
        bytes_to_target,
        bytes_from_target,
        closed_at,
        redirected_to,
    } = message
    else {
        return;
    };
    let Some(session) = Uuid::parse(&session_id) else {
        return;
    };
    match access::close_session(
        shared.store.pool(),
        agent,
        session,
        access::Closing {
            reason: &reason,
            bytes_to_target,
            bytes_from_target,
            closed_at: closed_at.min(unix_now()),
            redirected_to: redirected_to.as_deref(),
        },
    )
    .await
    {
        Ok(appended) => {
            if let Some(appended) = appended {
                shared.recorder.critical(&[appended]);
            }
            send(tunnel, agent, &CoreMessage::ReportAck { report_id }).await;
        }
        Err(e) => tracing::warn!(
            event = "access.session_close_failed",
            agent = %agent,
            code = e.code(),
            "{e}"
        ),
    }
}

/// Records the reports an agent dropped (full or unreadable queue), then
/// acknowledges the notice.
async fn reports_lost(tunnel: &CoreTunnel, agent: Uuid, message: &AgentMessage, shared: &Shared) {
    let &AgentMessage::ReportsLost {
        report_id,
        count,
        first_at,
        last_at,
        unreadable,
    } = message
    else {
        return;
    };
    tracing::error!(
        event = "agent.reports_lost",
        agent = %agent,
        count,
        unreadable,
        "bilans de session perdus par l'agent (file pleine ou illisible)"
    );
    let event = Event::new(
        EventKind::AgentReportsLost,
        Outcome::Failure,
        ActorKind::Agent,
        agent.to_string(),
    )
    .uuid(field::AGENT_ID, agent.to_bytes())
    .u64(field::LOST_COUNT, count)
    .u64(field::FIRST_MS, first_at.saturating_mul(1000))
    .u64(field::LAST_MS, last_at.saturating_mul(1000))
    .bool(field::COMPLETE, !unreadable);
    let mut tx = match shared.store.pool().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(event = "agent.reports_lost", agent = %agent, "{e}");
            return;
        }
    };
    // Written before the acknowledgement: a notice is never dropped unseen.
    let appended = match audit::append(&mut tx, event).await {
        Ok(appended) => appended,
        Err(e) => {
            tracing::warn!(event = "agent.reports_lost", agent = %agent, code = e.code(), "{e}");
            return;
        }
    };
    if let Err(e) = tx.commit().await {
        tracing::warn!(event = "agent.reports_lost", agent = %agent, "{e}");
        return;
    }
    shared.recorder.critical(&[appended]);
    send(tunnel, agent, &CoreMessage::ReportAck { report_id }).await;
}

/// The enrolment of the agents, certificates of `lifetime` seconds.
fn enrollment(
    config: &CoreConfig,
    keys: &Keys,
    store: &PgStore,
    lifetime: u64,
) -> Result<EnrollmentService, CoreError> {
    EnrollmentService::new(
        config.enrollment_listen(),
        &keys.server,
        keys.issuing.clone(),
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Duration::from_secs(lifetime),
        ENROLL_TIMEOUT,
    )
    .map_err(|e| CoreError::Startup(e.to_string()))
}

/// Binds the tunnel listener: agents authenticated by a certificate of the
/// issuing CA, checked against the registry cache.
fn bind_tunnel(
    config: &CoreConfig,
    keys: &Keys,
    cache: &Arc<AgentCache>,
    limits: Limits,
) -> Result<(Arc<CoreListener>, SocketAddr), CoreError> {
    let startup = |e: TunnelError| CoreError::Startup(e.to_string());
    let tls = tls::server_config(
        &keys.server,
        ClientAuth::Required {
            issuing_cas: vec![keys.issuing.trust_anchor()],
            authorizer: cache.clone(),
        },
        &[ALPN],
    )
    .map_err(|e| CoreError::Startup(e.to_string()))?;
    let listener =
        Arc::new(CoreListener::bind(config.tunnel_listen, tls, limits).map_err(startup)?);
    let tunnel_addr = listener.local_addr().map_err(startup)?;
    Ok((listener, tunnel_addr))
}

/// Control messages of one agent: the pushes when it connects, then
/// certificate renewal, SSH host key, grant and session requests.
async fn control(
    tunnel: Arc<CoreTunnel>,
    fingerprint: [u8; 32],
    agent: Uuid,
    group: Uuid,
    shared: Arc<Shared>,
) {
    push_on_connect(&tunnel, agent, group, &shared).await;
    while let Some(message) = tunnel.recv().await {
        match message {
            AgentMessage::Renew { request } => {
                if !answer_renewal(&tunnel, &fingerprint, agent, &request, &shared).await {
                    break;
                }
            }
            AgentMessage::SshHostKey { .. }
                if !within_limit(&shared.host_keys, agent, "ssh_host_key") =>
            {
                // Ignored: the agent keeps its certificate, if any.
            }
            AgentMessage::RdpListenerKey { .. }
                if !within_limit(&shared.host_keys, agent, "rdp_listener_key") => {}
            AgentMessage::RdpListenerKey {
                p256_public,
                proof,
                names,
            } => match ostena_tunnel::rdp::verify_listener_key(
                &p256_public,
                &proof,
                &names,
                &fingerprint,
            ) {
                Ok(key) => certify_listener(&tunnel, agent, group, &key, &names, &shared).await,
                Err(e) => {
                    listener_refused(agent, e.code(), &e.to_string(), &shared);
                    tunnel.close(e);
                    break;
                }
            },
            AgentMessage::SshGrantRequest { request_id, .. }
                if !within_limit(&shared.grant_requests, agent, "ssh_grant_request") =>
            {
                let refusal = Refusal {
                    pdp_version: None,
                    code: access::RATE_LIMITED,
                    reason: String::new(),
                };
                send(&tunnel, agent, &refusal.to_message(request_id)).await;
            }
            AgentMessage::SshHostKey { p256_public, proof } => {
                match ostena_tunnel::ssh::verify_host_key(&p256_public, &proof, &fingerprint) {
                    Ok(key) => certify_host(&tunnel, agent, group, &key, &shared).await,
                    Err(e) => {
                        let refusal = Refusal {
                            pdp_version: None,
                            code: e.code(),
                            reason: e.to_string(),
                        };
                        shared
                            .recorder
                            .emit(pushes::host_key_refused_event(agent, &refusal));
                        tunnel.close(e);
                        break;
                    }
                }
            }
            message @ AgentMessage::SshGrantRequest { .. } => {
                answer_ssh_grant(&tunnel, agent, group, &message, &shared).await;
            }
            AgentMessage::VaultRequest {
                request_id,
                request,
            } => carry_to_vault(&tunnel, agent, request_id, request, &shared).await,
            message @ AgentMessage::AssertionRequest { .. } => {
                answer_assertion(&tunnel, agent, message, &shared).await;
            }
            AgentMessage::SessionRequest { request_id, grant } => {
                answer_session(&tunnel, agent, group, request_id, &grant, &shared).await;
            }
            message @ AgentMessage::SessionClosed { .. } => {
                close_session(&tunnel, agent, message, &shared).await;
            }
            AgentMessage::ProbeReport { request_id, report } => {
                shared.probes.answered(agent, request_id, report);
            }
            message @ (AgentMessage::UpdateStatus { .. }
            | AgentMessage::UpdateProgress { .. }
            | AgentMessage::UpdateFetch { .. }) => {
                answer_update(&tunnel, agent, message, &shared).await;
            }
            message @ AgentMessage::ReportsLost { .. } => {
                reports_lost(&tunnel, agent, &message, &shared).await;
            }
            _ => {}
        }
    }
    note_seen(&shared, &[agent]).await;
}

fn update_untold(agent: Uuid, e: &CoreError) {
    tracing::warn!(event = "agent.update_unrecorded", agent = %agent, code = e.code(), "{e}");
}

/// Renews the certificate of `agent`; `false` when refused, its link closed.
async fn answer_renewal(
    tunnel: &CoreTunnel,
    fingerprint: &[u8; 32],
    agent: Uuid,
    request: &str,
    shared: &Shared,
) -> bool {
    match renew(shared, fingerprint, request).await {
        Ok(reply) => {
            let _ = tunnel.send(&reply).await;
            true
        }
        Err(e) => {
            tracing::warn!(
                event = "agent.renewal_refused",
                agent = %agent,
                code = e.code(),
                "{e}"
            );
            shared.recorder.emit(
                agent_event(EventKind::AgentRenewalRefused, Outcome::Refused, agent)
                    .text(field::CODE, e.code()),
            );
            tunnel.close(e);
            false
        }
    }
}

/// What `agent` says of its update, or asks for it (ADR-0063).
async fn answer_update(tunnel: &CoreTunnel, agent: Uuid, message: AgentMessage, shared: &Shared) {
    match message {
        AgentMessage::UpdateStatus { status } => {
            let told = agent_updates::told(shared.store.pool(), agent, &status).await;
            follow_update(tunnel, agent, told, shared).await;
        }
        AgentMessage::UpdateProgress {
            serial,
            step,
            code,
            detail,
        } => {
            let refusal = code.as_deref().map(|c| (c, detail.as_str()));
            let pool = shared.store.pool();
            let told = agent_updates::progress(pool, agent, serial, step, refusal).await;
            let told = told.map(|events| Followed {
                events,
                offer: None,
            });
            follow_update(tunnel, agent, told, shared).await;
        }
        AgentMessage::UpdateFetch {
            serial,
            name,
            offset,
        } => {
            let pool = shared.store.pool();
            match agent_updates::chunk(pool, agent, serial, &name, offset).await {
                Ok(chunk) => {
                    send(tunnel, agent, &chunk).await;
                }
                // The machine asks again.
                Err(e) => update_untold(agent, &e),
            }
        }
        _ => {}
    }
}

/// What follows from what `agent` says of its update.
async fn follow_update(
    tunnel: &CoreTunnel,
    agent: Uuid,
    told: Result<Followed, CoreError>,
    shared: &Shared,
) {
    match told {
        Ok(followed) => {
            for event in followed.events {
                shared.recorder.emit(event);
            }
            if let Some(offer) = followed.offer {
                send(tunnel, agent, &offer).await;
            }
        }
        // It tells its state again at its next connection, and an order
        // without news ends by itself.
        Err(e) => update_untold(agent, &e),
    }
}

/// Sends the updates ordered, each when its turn comes (ADR-0063).
async fn order_updates(shared: Arc<Shared>) {
    let agents = Directory {
        tunnels: shared.tunnels.clone(),
        cache: shared.cache.clone(),
    };
    loop {
        tokio::time::sleep(agent_updates::PERIOD).await;
        let busy = |agent| {
            let tunnel = agents.tunnel(agent)?;
            (tunnel.peer_messages() >= UPDATES_SINCE).then(|| tunnel.open_channels())
        };
        match agent_updates::pass(shared.store.pool(), busy).await {
            Ok((events, offers)) => {
                for event in events {
                    shared.recorder.emit(event);
                }
                for (agent, offer) in offers {
                    if let Some(tunnel) = agents.tunnel(agent) {
                        send(&tunnel, agent, &offer).await;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(event = "agent.updates_unread", code = e.code(), "{e}");
            }
        }
    }
}

/// Notes the version of `agent` and where it connects from, for the portal.
fn note_connected(shared: &Arc<Shared>, agent: Uuid, version: String, address: IpAddr) {
    let shared = shared.clone();
    tokio::spawn(async move {
        let noted = crate::gateways::connected(shared.store.pool(), agent, &version, address).await;
        if let Err(e) = noted {
            tracing::warn!(event = "agent.link_unrecorded", agent = %agent, code = e.code(), "{e}");
        }
    });
}

/// Notes when `agents` were last connected, for the portal.
async fn note_seen(shared: &Shared, agents: &[Uuid]) {
    if let Err(e) = crate::gateways::seen(shared.store.pool(), agents).await {
        tracing::warn!(event = "agent.link_unrecorded", code = e.code(), "{e}");
    }
}

/// Whether a request `kind` of `agent` is within `limiter`; the refusals
/// are logged in aggregate (no audit record each: they would flood it).
fn within_limit(limiter: &rate::Limiter, agent: Uuid, kind: &str) -> bool {
    match limiter.check(agent, std::time::Instant::now()) {
        rate::Decision::Allowed => true,
        rate::Decision::Refused { log } => {
            if let Some(refused) = log {
                tracing::warn!(
                    event = "access.rate_limited",
                    agent = %agent,
                    request = kind,
                    refused,
                    code = access::RATE_LIMITED,
                    "demandes de l'agent au-delà de la limite, refusées"
                );
            }
            false
        }
    }
}

async fn renew(
    shared: &Shared,
    fingerprint: &[u8; 32],
    request: &str,
) -> Result<CoreMessage, TunnelError> {
    let key = renewal::verify(request, fingerprint)?;
    let entry = shared
        .cache
        .active(fingerprint)
        .ok_or(TunnelError::UnknownAgent)?;
    let now = unix_now();
    let validity = Validity {
        not_before: now.saturating_sub(SKEW),
        not_after: now + shared.certificate_lifetime,
    };
    let cert = shared
        .issuer
        .issue_agent(
            &key,
            &entry.group.to_string(),
            &entry.agent.to_string(),
            validity,
        )
        .map_err(|e| TunnelError::Io(e.to_string()))?;
    let new_fingerprint = tls::fingerprint(&cert);
    shared
        .store
        .register(new_fingerprint, entry.group, entry.agent)
        .await?;
    tracing::info!(
        event = "agent.certificate_renewed",
        agent = %entry.agent,
        fingerprint = %hex(&new_fingerprint),
        not_after = validity.not_after,
    );
    Ok(CoreMessage::Certificate {
        certificate: ostena_crypto::pki::pem_certificate(&cert),
        not_before: validity.not_before,
        not_after: validity.not_after,
    })
}

/// Opens a connection that listens to [`CHANNEL`].
async fn listen(pool: &sqlx::PgPool) -> Result<PgListener, sqlx::Error> {
    let mut notices = PgListener::connect_with(pool).await?;
    notices.listen(CHANNEL).await?;
    Ok(notices)
}

/// Applies the notices. A notice sent while the connection is lost is lost:
/// once it listens again, the core replays what such notices would have
/// applied ([`replay`]).
async fn follow_notices(mut notices: PgListener, shared: Arc<Shared>) {
    let mut last_error: Option<tokio::time::Instant> = None;
    loop {
        match notices.try_recv().await {
            Ok(Some(notice)) => apply_notice(&shared, notice.payload()).await,
            Ok(None) => {
                // Lost, then opened again and listening (sqlx reconnects).
                tracing::warn!(
                    event = "core.notices_interrupted",
                    "connexion de notification perdue, puis rouverte"
                );
                shared.resync.notify_one();
            }
            Err(e) => {
                tracing::warn!(event = "core.notices_interrupted", "{e}");
                // An error that comes back at once does not spin the loop.
                if last_error.is_some_and(|t| t.elapsed() < RETRY_INTERVAL) {
                    tokio::time::sleep(RETRY_INTERVAL).await;
                }
                last_error = Some(tokio::time::Instant::now());
                notices = listen_again(&shared).await;
                shared.resync.notify_one();
            }
        }
    }
}

/// A new listening connection, attempted every [`RETRY_INTERVAL`]; the copy
/// of the registry is reloaded meanwhile (a lost agent revocation).
async fn listen_again(shared: &Shared) -> PgListener {
    loop {
        match listen(shared.store.pool()).await {
            Ok(notices) => return notices,
            Err(e) => {
                tracing::warn!(event = "core.notices_interrupted", "{e}");
                reload(shared).await;
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
        }
    }
}

async fn apply_notice(shared: &Arc<Shared>, payload: &str) {
    // Any change may have appended to the chain (administration commands
    // notify in the transaction of their record).
    shared.recorder.wake();
    match Notice::parse(payload) {
        Some(Notice::Token) => {
            if let Err(e) = shared.enrollment.wake().await {
                tracing::warn!(event = "enroll.wake_failed", code = e.code(), "{e}");
            }
        }
        Some(Notice::Revoked(agent)) => {
            let fingerprints = shared.cache.revoke_agent(agent);
            let closed = shared.tunnels.close(&fingerprints, &TunnelError::Revoked);
            tracing::warn!(
                event = "agent.revocation_applied",
                agent = %agent,
                tunnels_closed = closed,
            );
            shared.recorder.emit(
                agent_event(EventKind::AgentRevocationApplied, Outcome::Success, agent)
                    .u64(field::CLOSED_TUNNELS, closed as u64),
            );
        }
        Some(Notice::LoginRevoked(session)) => {
            tokio::spawn(apply_login_revocation(shared.clone(), session));
        }
        Some(Notice::Group(group)) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                if !apply_group_change(&shared, group).await {
                    shared.resync.notify_one();
                }
            });
        }
        Some(Notice::Policy) => {
            let shared = shared.clone();
            tokio::spawn(async move {
                if !reload_policy(&shared).await {
                    shared.resync.notify_one();
                }
            });
        }
        Some(Notice::Registered | Notice::Audit) | None => {}
    }
}

/// Replays, each time it is asked, until it succeeds (every
/// [`RETRY_INTERVAL`]). A request made during a replay starts another.
async fn resync_on_request(shared: Arc<Shared>) {
    loop {
        shared.resync.notified().await;
        while !replay(&shared).await {
            tokio::time::sleep(RETRY_INTERVAL).await;
        }
    }
}

/// What lost notices would have applied, from the database: the copy of the
/// registry reloaded (revoked agents), the enrolment listener woken (tokens),
/// the policy and host certificates of the groups of the connected agents,
/// and the revoked login sessions repeated to them. `false` if any part
/// failed: the whole is replayed again, each part being idempotent.
async fn replay(shared: &Shared) -> bool {
    let mut done = reload(shared).await;
    done &= reload_policy(shared).await;
    if let Err(e) = shared.enrollment.wake().await {
        tracing::warn!(event = "enroll.wake_failed", code = e.code(), "{e}");
        done = false;
    }
    let agents = connected(shared);
    let groups: std::collections::HashSet<Uuid> = agents.iter().map(|(_, g, _)| *g).collect();
    for group in groups {
        done &= apply_group_change(shared, group).await;
    }
    for (agent, _, tunnel) in &agents {
        done &= repeat_revocations(tunnel, *agent, shared).await;
    }
    tracing::info!(
        event = "core.notices_replayed",
        agents = agents.len(),
        complete = done,
    );
    done
}

/// Reloads the copy; then closes the tunnels it no longer accepts (a lost
/// revocation notice). While the copy is unavailable, open tunnels are kept
/// and new agents refused.
async fn reload(shared: &Shared) -> bool {
    if shared.store.reload().await.is_err() {
        return false;
    }
    let closed = shared.tunnels.sweep(|fp| shared.cache.active(fp).is_some());
    if closed > 0 {
        tracing::warn!(event = "agent.revocation_applied", tunnels_closed = closed);
        shared.recorder.emit(
            Event::new(
                EventKind::AgentRevocationApplied,
                Outcome::Success,
                ActorKind::Core,
                audit::CORE_ACTOR,
            )
            .u64(field::CLOSED_TUNNELS, closed as u64),
        );
    }
    true
}

/// Reloads the access policy (ADR-0022); `false` if it failed, the policy
/// then refusing every access until a reload succeeds (the replay retries).
async fn reload_policy(shared: &Shared) -> bool {
    shared
        .policies
        .reload(shared.store.pool(), unix_now())
        .await
        .is_ok()
}

async fn reload_periodically(shared: Arc<Shared>) {
    let mut wait = RELOAD_INTERVAL;
    loop {
        tokio::time::sleep(wait).await;
        let agents: Vec<Uuid> = connected(&shared).into_iter().map(|(a, _, _)| a).collect();
        note_seen(&shared, &agents).await;
        wait = if reload(&shared).await {
            RELOAD_INTERVAL
        } else {
            RETRY_INTERVAL
        };
    }
}

/// The connected agents, by tunnel, with their group.
fn connected(shared: &Shared) -> Vec<(Uuid, Uuid, Arc<CoreTunnel>)> {
    shared
        .tunnels
        .live()
        .into_iter()
        .filter_map(|(fp, tunnel)| {
            let entry = shared.cache.active(&fp)?;
            Some((entry.agent, entry.group, tunnel))
        })
        .collect()
}

/// Tells the connected agents that received a grant for `session` that it
/// is revoked; those not connected are told when they connect.
async fn apply_login_revocation(shared: Arc<Shared>, session: Uuid) {
    // The gateway sessions of the portal end at once (ADR-0020).
    let cut = shared.relays.cut(session);
    if cut > 0 {
        tracing::warn!(event = "gateway.cut", login_session = %session, sessions = cut);
    }
    let agents = match login::agents_to_notify(shared.store.pool(), session).await {
        Ok(agents) => agents,
        Err(e) => {
            // Not dropped: the replay repeats every revoked login session to
            // the connected agents concerned, until it can read them.
            tracing::warn!(
                event = "login_session.revocation_failed",
                login_session = %session,
                code = e.code(),
                "{e}"
            );
            shared.resync.notify_one();
            return;
        }
    };
    let message = CoreMessage::LoginRevoked {
        login_session: session.to_string(),
    };
    let mut notified = std::collections::HashSet::new();
    for (agent, _, tunnel) in connected(&shared) {
        if agents.contains(&agent) && send(&tunnel, agent, &message).await {
            notified.insert(agent);
        }
    }
    tracing::warn!(
        event = "login_session.revocation_applied",
        login_session = %session,
        notified_agents = notified.len(),
    );
    shared.recorder.emit(
        Event::new(
            EventKind::LoginSessionRevocationApplied,
            Outcome::Success,
            ActorKind::Core,
            audit::CORE_ACTOR,
        )
        .uuid(field::LOGIN_SESSION, session.to_bytes())
        .u64(field::NOTIFIED_AGENTS, notified.len() as u64),
    );
}

/// Pushes the policy of `group` again to its connected agents and
/// certifies their host keys again if the SSH host names changed. `false`
/// if the policy or a host key could not be read (a replay retries).
async fn apply_group_change(shared: &Shared, group: Uuid) -> bool {
    let pool = shared.store.pool();
    let mut done = true;
    let policy = match pushes::policy_message(pool, group).await {
        Ok(policy) => policy,
        Err(e) => {
            tracing::warn!(event = "core.push_failed", group = %group, code = e.code(), "{e}");
            done = false;
            None
        }
    };
    for (agent, agent_group, tunnel) in connected(shared) {
        if agent_group != group {
            continue;
        }
        if let Some(policy) = &policy {
            send(&tunnel, agent, &policy.message(tunnel.peer_messages())).await;
        }
        if shared.ssh.is_none() {
            continue;
        }
        match pushes::stored_host_key(pool, agent).await {
            Ok(Some(key)) => certify_host(&tunnel, agent, group, &key, shared).await,
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
                done = false;
            }
        }
    }
    done
}

/// Decides again the open sessions after every installation or
/// invalidation of the policy, the first one included (ADR-0031): the
/// deadlines brought forward are written, audited and sent to the
/// connected agents. A pass that fails is tried again every
/// [`RETRY_INTERVAL`] until one succeeds; changes meanwhile are merged.
async fn follow_policy_changes(shared: Arc<Shared>) {
    let mut changes = shared.policies.subscribe_changes();
    // An installation before this task started is not missed.
    changes.mark_changed();
    while changes.changed().await.is_ok() {
        loop {
            match reevaluate_sessions(&shared).await {
                Ok(()) => break,
                Err(e) => {
                    tracing::warn!(
                        event = "access.session_reevaluation_failed",
                        code = e.code(),
                        "{e}"
                    );
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    // A newer change is merged into the next pass.
                    changes.borrow_and_update();
                }
            }
        }
    }
}

async fn reevaluate_sessions(shared: &Shared) -> Result<(), CoreError> {
    let tunnels = connected(shared);
    let now = unix_now();
    let changed = crate::deadlines::reevaluate(shared.store.pool(), &shared.policies, now, |a| {
        tunnels.iter().any(|(agent, _, _)| *agent == a)
    })
    .await?;
    let appended: Vec<_> = changed.iter().filter_map(|c| c.appended).collect();
    if !appended.is_empty() {
        shared.recorder.critical(&appended);
    }
    for change in changed {
        if let Some((agent, _, tunnel)) = tunnels.iter().find(|(a, _, _)| Some(*a) == change.agent)
        {
            send(tunnel, *agent, &change.message).await;
        }
    }
    Ok(())
}

/// Sends again the deadlines and the cuts not yet followed by a report of
/// the end (ADR-0031, ADR-0045), to `only` or to every connected agent.
async fn send_pending_deadlines(only: Option<(Uuid, &CoreTunnel)>, shared: &Shared) {
    let tunnels = connected(shared);
    let version = |agent| match only {
        Some((_, tunnel)) => tunnel.peer_messages(),
        None => tunnels
            .iter()
            .find(|(a, _, _)| *a == agent)
            .map_or(0, |(_, _, tunnel)| tunnel.peer_messages()),
    };
    let pending = match crate::deadlines::pending(
        shared.store.pool(),
        only.map(|(a, _)| a),
        unix_now(),
        version,
    )
    .await
    {
        Ok(pending) => pending,
        Err(e) => {
            tracing::warn!(event = "core.push_failed", code = e.code(), "{e}");
            return;
        }
    };
    if let Some((agent, tunnel)) = only {
        for (_, message) in &pending {
            send(tunnel, agent, message).await;
        }
        return;
    }
    for (agent, _, tunnel) in &tunnels {
        for (_, message) in pending.iter().filter(|(a, _)| a == agent) {
            send(tunnel, *agent, message).await;
        }
    }
}

/// Every [`crate::deadlines::REPEAT_INTERVAL`], the deadlines not yet
/// followed by a report of the end, to the connected agents (ADR-0031).
async fn repeat_deadlines(shared: Arc<Shared>) {
    loop {
        tokio::time::sleep(crate::deadlines::REPEAT_INTERVAL).await;
        send_pending_deadlines(None, &shared).await;
    }
}

/// Every [`crate::observation::SWEEP`], ends the observations left by their
/// page; every [`crate::deadlines::REPEAT_INTERVAL`], tells the agents again
/// who still watches (ADR-0045).
async fn follow_observations(shared: Arc<Shared>) {
    let mut repeated = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(crate::observation::SWEEP).await;
        let over = shared.observations.expired();
        let mut told = if repeated.elapsed() >= crate::deadlines::REPEAT_INTERVAL {
            repeated = tokio::time::Instant::now();
            shared.observations.watched()
        } else {
            Vec::new()
        };
        for over in over {
            shared.recorder.emit(over.event());
            told.push((over.observation.agent, over.key.1));
        }
        if told.is_empty() {
            continue;
        }
        for (agent, _, tunnel) in connected(&shared) {
            for (_, session) in told.iter().filter(|(a, _)| *a == agent) {
                // Counted now: a supervisor who left meanwhile must not
                // open a supervised session again.
                let observers = shared.observations.observers(*session);
                let message = crate::observation::message(*session, observers);
                if tunnel.peer_messages() >= OBSERVATION_SINCE {
                    send(&tunnel, agent, &message).await;
                }
            }
        }
    }
}

/// Renews the host certificates due (two thirds of their life) of the
/// connected agents, every [`HOST_RENEWAL_INTERVAL`].
async fn renew_host_certificates(shared: Arc<Shared>) {
    if shared.ssh.is_none() {
        return;
    }
    loop {
        tokio::time::sleep(HOST_RENEWAL_INTERVAL).await;
        let due = match pushes::renewals_due(shared.store.pool(), unix_now()).await {
            Ok(due) => due,
            Err(e) => {
                tracing::warn!(event = "ssh.host_renewal_failed", code = e.code(), "{e}");
                continue;
            }
        };
        for (agent, group, tunnel) in connected(&shared) {
            if let Some((_, key)) = due.iter().find(|(a, _)| *a == agent) {
                certify_host(&tunnel, agent, group, key, &shared).await;
            }
        }
    }
}
