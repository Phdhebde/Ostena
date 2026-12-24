//! The machines whose passwords the vault changes (ADR-0038, section 12):
//! domain controllers over LDAPS, Linux machines over SSH.
//!
//! Every connection goes through the scope control of `[vault.scope]`, with
//! the address resolved once and pinned. The server proves the identity
//! that the sheet names before it receives anything.
//!
//! The proof of a password is an authentication on the **same** server: a
//! simple bind, or a password authentication, and nothing done with it.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::{DirectoryTlsVersion, Mode, VaultConfig, VaultRotationConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::directory::{DirectoryTls, anchors_from_pem, directory_client_config};
use ostena_crypto::tls::{ClientConfig, ServerName};
use ostena_ldap::{Connection, LdapError, Limits};
use ostena_scope::{
    CompiledPolicy, LocalAddresses, PinnedTarget, PolicySpec, Scope, SharedLocalAddresses,
    SystemResolver,
};
use ostena_vault::VaultError;
use ostena_vault::rotation::{Access, Job, Means, Step, TargetError, Targets};
use ostena_vault::sheet::{Destination, Identity};
use ostena_vault::ssh::replacement::Probe;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

/// Longest resolution of a name.
const RESOLUTION: Duration = Duration::from_secs(5);
/// Largest answer of a directory to a bind or a reset.
const MAX_LDAP_ANSWER: usize = 64 * 1024;

/// What the vault may join.
pub(crate) struct VaultTargets {
    scope: Scope<SystemResolver>,
    local: SharedLocalAddresses,
    directory: Option<Arc<ClientConfig>>,
    timeout: Duration,
}

fn target(text: impl Into<String>) -> TargetError {
    VaultError::Target(text.into()).into()
}

fn ldap(e: &LdapError) -> TargetError {
    // The answer of the directory helps: `0000052D` is its password policy.
    let diagnostic = match e {
        LdapError::Refused { diagnostic, .. } if !diagnostic.is_empty() => {
            format!(" ; {diagnostic}")
        }
        _ => String::new(),
    };
    TargetError {
        code: e.code().into(),
        text: format!("{e}{diagnostic}"),
    }
}

/// Whether a refused bind says that the password is wrong. The account
/// exists: 49 without more says it too; with another sub-code (locked out,
/// expired, disabled, logon hours), the password was not judged.
fn is_wrong_password(e: &LdapError) -> bool {
    match e {
        LdapError::Refused {
            code: 49,
            diagnostic,
        } => diagnostic
            .split_once("data ")
            .is_none_or(|(_, rest)| rest.split(',').next().is_some_and(|c| c.trim() == "52e")),
        _ => false,
    }
}

/// The value of `unicodePwd` that sets `password`: in quotes, in UTF-16LE.
fn unicode_pwd(password: &SecretString) -> SecretBytes {
    // SECRET-EXPOSURE: encoded for the directory, in a buffer sized at once.
    #[expect(clippy::disallowed_methods)]
    let text = password.expose_secret();
    let mut out = Zeroizing::new(Vec::with_capacity(2 * text.len() + 4));
    for part in ["\"", text, "\""] {
        for unit in part.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    SecretBytes::from(std::mem::take(&mut *out))
}

type Directory = Connection<TlsStream<TcpStream>>;

impl VaultTargets {
    /// The targets of `vault`; none without `[vault.rotation]`.
    ///
    /// # Errors
    ///
    /// The scope or the authorities of the directories cannot be read.
    pub(crate) fn load(mode: Mode, vault: &VaultConfig) -> Result<Option<Self>, String> {
        let Some(rotation) = &vault.rotation else {
            return Ok(None);
        };
        // The events of the scope control name who asks; no gateway here.
        let spec = PolicySpec {
            gateway_group: "vault".into(),
            ..vault.scope.clone()
        };
        let policy =
            CompiledPolicy::compile(&spec, mode).map_err(|e| format!("[vault.scope] : {e}"))?;
        policy.log_weakenings();
        let local = LocalAddresses::system().map_err(|e| format!("adresses locales : {e}"))?;
        let local = SharedLocalAddresses::new(local);
        let scope = Scope::new(
            Arc::new(policy),
            local.clone(),
            SystemResolver::new(RESOLUTION, 4),
        );
        let directory = rotation
            .directory_ca
            .as_deref()
            .map(|ca| directory_config(ca, rotation))
            .transpose()?;
        Ok(Some(Self {
            scope,
            local,
            directory,
            timeout: Duration::from_secs(rotation.timeout_secs.into()),
        }))
    }

    /// The addresses of `server`, all allowed.
    async fn pin(&self, server: &Destination) -> Result<PinnedTarget, TargetError> {
        // Its own ones may have changed since the start.
        let local = LocalAddresses::system()
            .map_err(|e| target(format!("adresses locales du coffre illisibles : {e}")))?;
        self.local.replace(local);
        self.scope
            .pin(&server.host, server.port)
            .await
            .map_err(|e| TargetError {
                code: e.code().to_string(),
                text: e.to_string(),
            })
    }

    /// `operation`, within the time given.
    async fn within<T>(
        &self,
        operation: impl Future<Output = Result<T, TargetError>>,
    ) -> Result<T, TargetError> {
        tokio::time::timeout(self.timeout, operation)
            .await
            .unwrap_or_else(|_| {
                Err(target(format!(
                    "pas de réponse en {} s",
                    self.timeout.as_secs()
                )))
            })
    }

    /// An LDAPS connection to `server`, which proved its name.
    async fn directory(&self, server: &Destination) -> Result<Directory, TargetError> {
        let config = self.directory.as_ref().ok_or_else(|| {
            target("vault.rotation.directory_ca absent : aucun contrôleur de domaine n'est joint")
        })?;
        let Identity::PkiName(name) = &server.identity else {
            return Err(target(
                "identité du contrôleur de domaine : pki-name attendu",
            ));
        };
        let name = ServerName::try_from(name.clone())
            .map_err(|_| target(format!("nom « {name} » inutilisable en TLS")))?;
        let pinned = self.pin(server).await?;
        let mut last = target("aucune adresse");
        for address in pinned.addrs() {
            match TcpStream::connect(address).await {
                Ok(tcp) => {
                    let tls = TlsConnector::from(Arc::clone(config))
                        .connect(name, tcp)
                        .await
                        .map_err(|e| target(format!("TLS avec {address} : {e}")))?;
                    let limits = Limits {
                        max_message: MAX_LDAP_ANSWER,
                        ..Limits::default()
                    };
                    return Ok(Connection::new(tls, limits));
                }
                Err(e) => last = target(format!("{address} : {e}")),
            }
        }
        Err(last)
    }
}

fn directory_config(
    ca: &Path,
    rotation: &VaultRotationConfig,
) -> Result<Arc<ClientConfig>, String> {
    let shown = |e: &dyn std::fmt::Display| format!("{} : {e}", ca.display());
    let pem = std::fs::read(ca).map_err(|e| shown(&e))?;
    let anchors = anchors_from_pem(&pem).map_err(|e| shown(&e))?;
    let tls = match rotation.directory_tls_min_version {
        DirectoryTlsVersion::Tls13 => DirectoryTls::Tls13,
        DirectoryTlsVersion::Tls12 => DirectoryTls::AllowTls12,
    };
    directory_client_config(&anchors, tls).map_err(|e| shown(&e))
}

/// A directory open with the rotation account.
struct Reset<'a> {
    targets: &'a VaultTargets,
    directory: Directory,
    dn: &'a str,
}

impl Access for Reset<'_> {
    fn set<'a>(&'a mut self, password: &'a SecretString) -> Step<'a, ()> {
        Box::pin(async move {
            let value = unicode_pwd(password);
            self.targets
                .within(async {
                    self.directory
                        .replace(self.dn, "unicodePwd", &value)
                        .await
                        .map_err(|e| ldap(&e))
                })
                .await
        })
    }
}

impl Targets for VaultTargets {
    fn open<'a>(&'a self, job: &'a Job) -> Step<'a, Box<dyn Access + 'a>> {
        Box::pin(async move {
            match &job.means {
                Means::ActiveDirectory {
                    server,
                    dn,
                    bind,
                    password,
                } => {
                    let directory = self
                        .within(async {
                            let mut directory = self.directory(server).await?;
                            directory.bind(bind, password).await.map_err(|e| {
                                let mut e = ldap(&e);
                                e.text = format!("compte de rotation « {bind} » : {}", e.text);
                                e
                            })?;
                            Ok(directory)
                        })
                        .await?;
                    Ok(Box::new(Reset {
                        targets: self,
                        directory,
                        dn,
                    }) as Box<dyn Access>)
                }
                Means::Linux {
                    server,
                    user,
                    key,
                    certificate,
                } => linux::open(self, server, &job.account, (user, key, certificate)).await,
            }
        })
    }

    fn verify<'a>(&'a self, job: &'a Job, password: &'a SecretString) -> Step<'a, bool> {
        Box::pin(async move {
            match &job.means {
                Means::ActiveDirectory { server, dn, .. } => {
                    self.within(async {
                        let mut directory = self.directory(server).await?;
                        let answer = directory.bind(dn, password).await;
                        let _ = directory.unbind().await;
                        match answer {
                            Ok(()) => Ok(true),
                            Err(e) if is_wrong_password(&e) => Ok(false),
                            Err(e) => Err(ldap(&e)),
                        }
                    })
                    .await
                }
                Means::Linux { server, .. } => {
                    linux::verify(self, server, &job.account, password).await
                }
            }
        })
    }

    fn admits<'a>(&'a self, probe: &'a Probe) -> Step<'a, bool> {
        Box::pin(linux::admits(self, probe))
    }
}

#[cfg(feature = "ssh")]
mod linux {
    //! `chpasswd` over SSH.

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use ostena_ssh::SshError;
    use ostena_ssh::driver::{SessionCredential, TargetSession};
    use ostena_ssh::target_password::Machine;

    use super::{
        Access, Destination, Identity, PinnedTarget, Probe, SecretBytes, SecretString, Step,
        TargetError, VaultTargets, Zeroizing, target,
    };

    fn ssh(e: &SshError) -> TargetError {
        TargetError {
            code: e.code().into(),
            text: e.to_string(),
        }
    }

    /// The machine of `server`, at `pinned`.
    fn machine<'a>(
        targets: &VaultTargets,
        server: &'a Destination,
        pinned: &'a PinnedTarget,
    ) -> Result<Machine<'a>, TargetError> {
        let host_key = match &server.identity {
            Identity::SshHostKey(key) => key
                .strip_prefix("SHA256:")
                .and_then(|digest| STANDARD_NO_PAD.decode(digest).ok())
                .and_then(|digest| digest.try_into().ok()),
            _ => None,
        };
        Ok(Machine {
            target: pinned,
            host_key: host_key.ok_or_else(|| target("clé d'hôte SSH illisible"))?,
            label: &server.host,
            timeout: targets.timeout,
        })
    }

    /// A machine open with the rotation account.
    struct Chpasswd<'a> {
        targets: &'a VaultTargets,
        server: &'a Destination,
        pinned: PinnedTarget,
        session: TargetSession,
        account: &'a str,
    }

    impl Access for Chpasswd<'_> {
        fn set<'a>(&'a mut self, password: &'a SecretString) -> Step<'a, ()> {
            Box::pin(async move {
                // SECRET-EXPOSURE: one line for `chpasswd`, in a buffer
                // sized at once and wiped.
                #[expect(clippy::disallowed_methods)]
                let text = password.expose_secret();
                let mut line =
                    Zeroizing::new(Vec::with_capacity(self.account.len() + text.len() + 2));
                line.extend_from_slice(self.account.as_bytes());
                line.push(b':');
                line.extend_from_slice(text.as_bytes());
                line.push(b'\n');
                let line = SecretBytes::from(std::mem::take(&mut *line));
                machine(self.targets, self.server, &self.pinned)?
                    .change(&self.session, &line)
                    .await
                    .map_err(|e| ssh(&e))
            })
        }
    }

    pub(super) async fn open<'a>(
        targets: &'a VaultTargets,
        server: &'a Destination,
        account: &'a str,
        (user, key, certificate): (&'a str, &'a SecretBytes, &'a [u8]),
    ) -> Result<Box<dyn Access + 'a>, TargetError> {
        let pinned = targets.pin(server).await?;
        let session = {
            let machine = machine(targets, server, &pinned)?;
            if !machine
                .takes_passwords(account)
                .await
                .map_err(|e| ssh(&e))?
            {
                return Err(target(format!(
                    "{} ne prend pas de mot de passe en SSH pour « {account} » : la rotation ne \
                     pourrait pas être prouvée (PasswordAuthentication, depuis l'adresse du \
                     coffre)",
                    server.host
                )));
            }
            let credential = SessionCredential::new(key, certificate).map_err(|e| ssh(&e))?;
            machine.open(user, credential).await.map_err(|e| ssh(&e))?
        };
        Ok(Box::new(Chpasswd {
            targets,
            server,
            pinned,
            session,
            account,
        }))
    }

    /// A login with the certificate of `probe`, closed at once.
    pub(super) async fn admits(targets: &VaultTargets, probe: &Probe) -> Result<bool, TargetError> {
        let server = &probe.access.server;
        let pinned = targets.pin(server).await?;
        let credential =
            SessionCredential::new(&probe.key, &probe.certificate).map_err(|e| ssh(&e))?;
        match machine(targets, server, &pinned)?
            .open(&probe.access.account, credential)
            .await
        {
            Ok(_session) => Ok(true),
            Err(SshError::TargetAuth) => Ok(false),
            Err(e) => Err(ssh(&e)),
        }
    }

    pub(super) async fn verify(
        targets: &VaultTargets,
        server: &Destination,
        account: &str,
        password: &SecretString,
    ) -> Result<bool, TargetError> {
        let pinned = targets.pin(server).await?;
        machine(targets, server, &pinned)?
            .accepts(account, password)
            .await
            .map_err(|e| ssh(&e))
    }
}

#[cfg(not(feature = "ssh"))]
mod linux {
    //! A binary without SSH (measures of footprint only).

    use super::{
        Access, Destination, Probe, SecretBytes, SecretString, TargetError, VaultTargets, target,
    };

    pub(super) async fn admits(_: &VaultTargets, _: &Probe) -> Result<bool, TargetError> {
        Err(target("binaire sans SSH"))
    }

    pub(super) async fn open<'a>(
        _: &'a VaultTargets,
        _: &'a Destination,
        _: &'a str,
        _: (&'a str, &'a SecretBytes, &'a [u8]),
    ) -> Result<Box<dyn Access + 'a>, TargetError> {
        Err(target("binaire sans SSH"))
    }

    pub(super) async fn verify(
        _: &VaultTargets,
        _: &Destination,
        _: &str,
        _: &SecretString,
    ) -> Result<bool, TargetError> {
        Err(target("binaire sans SSH"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_wrong_password_counts_as_one() {
        let refused = |code, diagnostic: &str| LdapError::Refused {
            code,
            diagnostic: diagnostic.into(),
        };
        let ad = |data: &str| {
            format!(
                "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {data}, v4563"
            )
        };
        assert!(is_wrong_password(&refused(49, &ad("52e"))));
        assert!(is_wrong_password(&refused(49, "")));
        for data in ["525", "530", "531", "532", "533", "701", "773", "775"] {
            assert!(!is_wrong_password(&refused(49, &ad(data))), "{data}");
        }
        assert!(!is_wrong_password(&refused(51, "")));
        assert!(!is_wrong_password(&LdapError::Disconnected));
    }

    #[test]
    // SECRET-EXPOSURE: throwaway test value.
    #[expect(clippy::disallowed_methods)]
    fn the_password_of_a_directory_is_quoted_in_utf16() {
        let value = unicode_pwd(&SecretString::from("aé€".to_owned()));
        assert_eq!(
            value.expose_secret(),
            [0x22, 0, 0x61, 0, 0xe9, 0, 0xac, 0x20, 0x22, 0]
        );
    }
}
