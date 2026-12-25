//! The agent as a client of the vault (ADR-0038, sections 3, 5 and 6):
//! enrolment, renewal of its certificate, and the secret of a session.
//!
//! The agent draws two keys, which never leave it: the one of its
//! certificate, renewed with it, and the hybrid key that the secrets
//! released to it will be encrypted to. The vault takes the public half of
//! the second one with the token only, never from the core.
//!
//! **A secret is asked once per session and never kept for another.** It
//! is used only for a target that the vault itself named ([`AgentVault`]):
//! a core that lies on the target gets nothing. With `via = "core"`, every
//! request goes through the tunnel, signed here, and the answer comes back
//! encrypted to this agent. There is no fallback to a local secret, nor
//! from one way to the other.
//!
//! **SSH.** There is no secret: the agent makes a key for the session, and
//! the vault certifies it ([`SshCredentials`], section 11).

use std::io::{self, Write};
#[cfg(feature = "ssh")]
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
#[cfg(feature = "ssh")]
use std::time::Instant;

#[cfg(feature = "vnc")]
use ostena_common::api::portal::VncSecurity;
use ostena_common::config::{self, AgentConfig, VaultPath};
use ostena_common::secret::SecretBytes;
#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
use ostena_common::secret::SecretString;
use ostena_crypto::hybrid::envelope::RecipientKey;
#[cfg(feature = "ssh")]
use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_crypto::tls::TrustAnchor;
#[cfg(feature = "ssh")]
use ostena_grant::{Grant, SignedGrant};
use ostena_platform::control::ExpectedServer;
use ostena_platform::private_file::Reader;
#[cfg(feature = "ssh")]
use ostena_ssh::driver::{Credentials, SessionCredential};
#[cfg(feature = "ssh")]
use ostena_ssh::{SshError, keys, target_cert};
#[cfg(any(all(test, feature = "vnc"), all(windows, feature = "rdp")))]
use ostena_tunnel::control::RdpTargetParams;
#[cfg(feature = "vnc")]
use ostena_tunnel::control::VncTargetParams;
#[cfg(feature = "web")]
use ostena_tunnel::control::WebTargetParams;
use ostena_tunnel::gateway::Gateway;
#[cfg(feature = "ssh")]
use ostena_tunnel::{Uuid, gateway::Session};
use ostena_vault_proto::client::{self, DEFAULT_TIMEOUT, Endpoint};
#[cfg(feature = "ssh")]
use ostena_vault_proto::destination::{Demanded, Target};
#[cfg(feature = "ssh")]
use ostena_vault_proto::line::Line;
#[cfg(feature = "ssh")]
use ostena_vault_proto::message::PeerRequest;
use ostena_vault_proto::message::{Answer, Claim, EnvelopeKey, Message, decode, encode};
use ostena_vault_proto::release::Carried;
#[cfg(feature = "ssh")]
use ostena_vault_proto::release::{self, ReleaseRequest, Released};
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use ostena_vault_proto::upkeep::{self, Client, Duties, Report};
use ostena_vault_proto::{Id, LinkError};

/// How often the agent looks at its certificate.
const PERIOD: Duration = Duration::from_hours(1);

/// A pairing token, from the terminal or one line of the standard input:
/// never an argument.
pub(crate) fn read_token(stdin: bool) -> Result<SecretBytes, String> {
    let text = if stdin {
        ostena_platform::tty::read_stdin_line()
    } else {
        ostena_platform::tty::read_hidden("Jeton d'appairage : ")
    }
    .map_err(|e| format!("jeton non lu : {e}"))?;
    // SECRET-EXPOSURE: from text to bytes, parsed by the caller.
    #[expect(clippy::disallowed_methods)]
    Ok(SecretBytes::from(text.expose_secret().as_bytes().to_vec()))
}

/// The identity at the vault is in the state directory, next to the journal
/// of the grants.
fn store(agent: &AgentConfig, reader: Reader) -> IdentityStore {
    let path = agent.replay_journal.with_file_name("vault-identity.pem");
    IdentityStore::new(path, reader)
}

fn endpoint(agent: &AgentConfig) -> Result<Option<Endpoint>, String> {
    let Some(vault) = &agent.vault else {
        return Ok(None);
    };
    let authority = vault
        .authority()
        .ok_or("agent.vault.authority_fingerprint invalide")?;
    Ok(Some(Endpoint {
        address: vault.address.clone(),
        authority,
        timeout: DEFAULT_TIMEOUT,
    }))
}

/// The identifier the core gave this agent, in its certificate.
fn agent_id(agent: &AgentConfig) -> Result<Id, String> {
    const URI: &[u8] = b"urn:ostena:agent:";
    let path = &agent.tls_certificate;
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let pem = std::fs::read(path)
        .map_err(|e| failed(&format!("{e} ; enrôlez d'abord l'agent auprès du core")))?;
    let anchor = TrustAnchor::from_pem(&pem).map_err(|e| failed(&e))?;
    let der = anchor.certificate().as_ref();
    der.windows(URI.len())
        .position(|w| w == URI)
        .and_then(|at| der.get(at + URI.len()..at + URI.len() + 36))
        .and_then(|id| Id::parse(std::str::from_utf8(id).ok()?))
        .ok_or_else(|| failed(&"n'est pas le certificat d'un agent"))
}

/// `ostena agent vault-enroll`. `pid`: the agent in the foreground that
/// carries the request with `via = "core"`, instead of the service.
pub(crate) fn enroll(config: &Path, stdin: bool, replace: bool, pid: Option<u32>) -> ExitCode {
    match enroll_with(config, stdin, replace, pid) {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "{e}");
            ExitCode::FAILURE
        }
    }
}

fn enroll_with(
    config: &Path,
    stdin: bool,
    replace: bool,
    pid: Option<u32>,
) -> Result<String, String> {
    let config = config::load_for_enrollment(config).map_err(|e| e.to_string())?;
    let agent = config
        .agent
        .ok_or("la configuration n'a pas de section [agent]")?;
    let endpoint = endpoint(&agent)?
        .ok_or("section [agent.vault] absente : adresse et empreinte du coffre")?;
    let store = store(&agent, Reader::Service);
    if store.exists() && !replace {
        return Err(format!(
            "{} existe déjà : cet agent est enrôlé auprès du coffre (--replace pour recommencer)",
            store.path().display()
        ));
    }
    let id = agent_id(&agent)?;
    let group = Id::parse(&agent.gateway_group).ok_or("agent.gateway_group invalide")?;
    let text = |e: LinkError| e.to_string();
    let token = PairingToken::parse(&read_token(stdin)?).map_err(text)?;
    // Before the token is spent for nothing.
    store.check_writable().map_err(text)?;
    let (key, pkcs8) = client::new_key().map_err(text)?;
    let (envelope, envelope_bytes) = RecipientKey::generate().map_err(|e| e.to_string())?;
    let envelope_key = EnvelopeKey(envelope.public_key().clone());
    let fingerprint = envelope_key.sha256().map(|b| format!("{b:02x}")).concat();
    let claim = Claim::Agent {
        agent: id,
        group,
        envelope_key,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime Tokio : {e}"))?;
    let (_, issued) = if through_core(&agent) {
        let carried = Carried::pair(&endpoint.authority, &token, claim, &key).map_err(text)?;
        let answer = runtime.block_on(ask_service(&agent, pid, &carried))?;
        client::paired(answer, Some(id), &key).map_err(text)?
    } else {
        runtime
            .block_on(client::pair(&endpoint, &token, claim, &key))
            .map_err(text)?
    };
    store
        .save(&issued.certificate, &pkcs8, Some(&envelope_bytes))
        .map_err(text)?;
    Ok(format!(
        "agent {id} enrôlé auprès du coffre, certificat valable jusqu'au {}, renouvelé par \
         l'agent\nclé d'enveloppe : {fingerprint}",
        ostena_common::logging::utc_text(issued.not_after)
    ))
}

fn through_core(agent: &AgentConfig) -> bool {
    agent
        .vault
        .as_ref()
        .is_some_and(|v| v.via == VaultPath::Core)
}

/// Has the running agent carry a pairing: it holds the only link to the
/// core.
async fn ask_service(
    agent: &AgentConfig,
    pid: Option<u32>,
    carried: &Carried,
) -> Result<Answer, String> {
    let failed = |e: &dyn std::fmt::Display| {
        format!(
            "{e}\navec via = \"core\", l'enrôlement passe par l'agent en service et son lien avec \
             le core : démarrez-le d'abord"
        )
    };
    let request = text_of(carried).map_err(|e| e.to_string())?;
    let endpoint = agent
        .control_endpoint
        .as_deref()
        .unwrap_or(ostena_platform::control::DEFAULT_ENDPOINT);
    let expected = pid.map_or(ExpectedServer::Service, ExpectedServer::Process);
    let answer = crate::control::carry(endpoint, expected, &request)
        .await
        .map_err(|e| failed(&e))?;
    match (answer["answer"].as_str(), answer["error"].as_str()) {
        (Some(answer), _) => decode(answer.as_bytes()).map_err(|e| format!("[VLT-E012] {e}")),
        (None, error) => Err(failed(&error.unwrap_or("réponse illisible"))),
    }
}

fn text_of<M: Message>(message: &M) -> Result<String, LinkError> {
    encode(message)
        .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
        .map_err(LinkError::Unreachable)
}

/// Has the core carry `carried` to the vault, by the tunnel.
async fn carry(gateway: &OnceLock<Gateway>, carried: &Carried) -> Result<Answer, LinkError> {
    let gateway = gateway
        .get()
        .ok_or_else(|| LinkError::Unreachable("pas de lien avec le core".into()))?;
    let answer = gateway
        .carry_to_vault(text_of(carried)?)
        .await
        .map_err(|e| LinkError::Unreachable(format!("par le core : {e}")))?;
    decode(answer.as_bytes()).map_err(LinkError::Unreachable)
}

/// What the control plane carries for `vault-enroll`: a pairing, which
/// proves its own origin by its token, and nothing else.
pub(crate) async fn carry_pairing(
    gateway: &OnceLock<Gateway>,
    request: &str,
) -> Result<String, String> {
    match decode::<Carried>(request.as_bytes()) {
        Ok(carried @ Carried::Pair { .. }) => carry(gateway, &carried)
            .await
            .and_then(|answer| text_of(&answer))
            .map_err(|e| e.to_string()),
        _ => Err("requête invalide".into()),
    }
}

struct Upkeep;

impl Client for Upkeep {
    fn duties(&self) -> impl Future<Output = Result<Duties, LinkError>> + Send {
        std::future::ready(Ok(Duties::default()))
    }

    fn passed(&self, _: &Duties, report: &Report) {
        if let Some(not_after) = report.renewed {
            tracing::info!(event = "vault_link.renewed", not_after);
        }
    }
}

/// Keeps the certificate of the agent at its vault, until aborted. Nothing
/// without `[agent.vault]`; a vault out of reach never stops the agent.
pub(crate) fn keep(
    agent: &AgentConfig,
    gateway: &Arc<OnceLock<Gateway>>,
) -> Option<tokio::task::JoinHandle<()>> {
    // An invalid fingerprint was refused by CFG-V028.
    let endpoint = endpoint(agent).ok().flatten()?;
    let store = store(agent, Reader::CurrentProcess);
    Some(if through_core(agent) {
        let gateway = Arc::clone(gateway);
        tokio::spawn(keep_through_core(endpoint.authority, store, gateway))
    } else {
        tokio::spawn(upkeep::run(endpoint, store, PERIOD, Upkeep))
    })
}

/// The renewal of an agent that does not reach the vault. The vault forgets
/// the former certificate at the first use of the new one.
async fn keep_through_core(
    authority: [u8; 32],
    store: IdentityStore,
    gateway: Arc<OnceLock<Gateway>>,
) {
    /// After a failure: the core may only be restarting.
    const RETRY: Duration = Duration::from_mins(1);
    let mut last = String::new();
    loop {
        let result = renew_through_core(&authority, &store, &gateway).await;
        let state = result.as_ref().map_or_else(LinkError::code, |()| "ok");
        if last != state {
            state.clone_into(&mut last);
            if let Err(e) = &result {
                tracing::warn!(event = "vault_link.down", code = e.code(), "{e}");
            }
        }
        tokio::time::sleep(if result.is_ok() { PERIOD } else { RETRY }).await;
    }
}

async fn renew_through_core(
    authority: &[u8; 32],
    store: &IdentityStore,
    gateway: &OnceLock<Gateway>,
) -> Result<(), LinkError> {
    let stored = store.load()?;
    if ostena_grant::unix_now() < upkeep::due_at(stored.not_before, stored.not_after) {
        return Ok(());
    }
    let (key, pkcs8) = client::new_key()?;
    let carried = Carried::renew(authority, &stored.identity, &key)?;
    let issued = client::renewed(carry(gateway, &carried).await?, &key)?;
    store.save_renewed(&issued.certificate, &pkcs8, &stored)?;
    tracing::info!(event = "vault_link.renewed", not_after = issued.not_after);
    Ok(())
}

/// The secrets still in files of this agent: once an account is moved to
/// the vault, its file is to be deleted (ADR-0038, section 10).
pub(crate) fn local_secrets(agent: &AgentConfig) -> Vec<PathBuf> {
    let rdp = agent.rdp.as_ref().map(|r| &r.accounts_dir);
    let vnc = agent.vnc.as_ref().and_then(|v| v.accounts_dir.as_ref());
    let web = agent.web.as_ref().and_then(|w| w.accounts_dir.as_ref());
    let mut directories: Vec<_> = rdp.into_iter().chain(vnc).chain(web).collect();
    directories.sort();
    directories.dedup();
    let mut files: Vec<PathBuf> = directories
        .into_iter()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "cred"))
        .collect();
    files.sort();
    files
}

/// Why a session did not get its secret. The user is told the code only;
/// the reason is in the journal of the agent.
#[cfg(feature = "ssh")]
#[derive(Debug)]
pub(crate) struct NoSecret {
    pub code: String,
    reason: String,
}

#[cfg(feature = "ssh")]
impl std::fmt::Display for NoSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] accès au secret impossible", self.code)
    }
}

#[cfg(feature = "ssh")]
impl NoSecret {
    fn new(code: &str, reason: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            reason: reason.into(),
        }
    }

    /// The vault serves the account, and this agent has none.
    pub(crate) fn no_vault() -> Self {
        Self::new(
            "VLT-E012",
            "le compte est au coffre et [agent.vault] est absent",
        )
    }

    fn elsewhere() -> Self {
        Self::new(
            "VLT-E008",
            "la cible de la session n'est pas une destination du secret au coffre",
        )
    }

    /// Writes the reason down, once.
    pub(crate) fn logged(self, session: Uuid) -> Self {
        tracing::warn!(
            event = "vault_link.no_secret",
            code = %self.code,
            session = %session,
            "{}",
            self.reason
        );
        self
    }
}

#[cfg(feature = "ssh")]
impl From<LinkError> for NoSecret {
    fn from(e: LinkError) -> Self {
        Self::new(e.code(), e.to_string())
    }
}

/// The vault, for the sessions.
#[cfg(feature = "ssh")]
pub(crate) struct AgentVault {
    id: Id,
    way: Way,
}

#[cfg(feature = "ssh")]
enum Way {
    Direct(Box<Line>),
    Core(IdentityStore, Arc<OnceLock<Gateway>>),
}

#[cfg(feature = "ssh")]
impl AgentVault {
    /// The vault of `[agent.vault]`, if any. Nothing is opened: an agent
    /// not enrolled there yet starts, and serves its other accounts.
    ///
    /// # Errors
    ///
    /// The certificate of the agent does not name it.
    pub(crate) fn new(
        agent: &AgentConfig,
        gateway: &Arc<OnceLock<Gateway>>,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(endpoint) = endpoint(agent)? else {
            return Ok(None);
        };
        let store = store(agent, Reader::CurrentProcess);
        Ok(Some(Arc::new(Self {
            id: agent_id(agent)?,
            way: if through_core(agent) {
                Way::Core(store, Arc::clone(gateway))
            } else {
                Way::Direct(Box::new(Line::new(endpoint, store)))
            },
        })))
    }

    /// The secret of `account` for `session`, which may present it to every
    /// one of `targets`.
    ///
    /// # Errors
    ///
    /// [`NoSecret`]: the session must not open.
    #[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
    pub(crate) async fn secret(
        &self,
        session: &Session,
        account: &str,
        targets: &[Target<'_>],
    ) -> Result<SecretString, NoSecret> {
        let released = self
            .released(&Shown::from(session), account, targets, None)
            .await?;
        // SECRET-EXPOSURE: from bytes to text, both erased when dropped.
        #[expect(clippy::disallowed_methods)]
        let text = std::str::from_utf8(released.value.expose_secret())
            .map_err(|_| NoSecret::new("VLT-E009", "secret qui n'est pas un texte"))?;
        Ok(SecretString::from(text.to_owned()))
    }

    /// What the vault releases for `session`: a certificate for `key` if
    /// there is one, a password otherwise.
    ///
    /// The targets are compared with the destinations of the vault before
    /// the secret is given back: whoever chose the targets did not choose
    /// those (`VLT-E008`).
    ///
    /// # Errors
    ///
    /// [`NoSecret`]: the session must not open.
    async fn released(
        &self,
        session: &Shown,
        account: &str,
        targets: &[Target<'_>],
        key: Option<&SigningKey>,
    ) -> Result<Released, NoSecret> {
        let started = Instant::now();
        // No sheet can cover it: the grant is not spent for nothing.
        if targets.is_empty() || targets.iter().any(|t| t.identity == Demanded::Nothing) {
            return Err(NoSecret::elsewhere());
        }
        let login = session
            .login_session
            .ok_or_else(|| NoSecret::new("VLT-E004", "session de connexion absente"))?;
        let login = Id::from_bytes(login.to_bytes());
        let grant = session.signed.as_bytes();
        let request = |identity: &ostena_crypto::tls::Identity| match key {
            None => ReleaseRequest::new(identity, grant, login, account),
            Some(key) => ReleaseRequest::for_ssh(identity, grant, login, account, key),
        };
        let (answer, request, identity) = match &self.way {
            Way::Direct(line) => {
                line.ask(|identity| {
                    let request = request(&identity.identity)?;
                    let sent = PeerRequest::Release {
                        request: request.clone(),
                    };
                    Ok((sent, request))
                })
                .await?
            }
            Way::Core(store, gateway) => {
                let identity = Arc::new(store.load()?);
                let request = request(&identity.identity)?;
                let carried = Carried::Release {
                    request: request.clone(),
                };
                (carry(gateway, &carried).await?, request, identity)
            }
        };
        let key = identity
            .envelope
            .as_ref()
            .ok_or_else(|| NoSecret::new("VLT-E030", "clé d'enveloppe absente"))?;
        let jti = session.grant.jti.to_bytes();
        let released = release::open(answer, key, self.id, jti, &request)?;
        if !targets
            .iter()
            .all(|t| released.destinations.iter().any(|d| d.covers(t)))
        {
            // Erased here, never used.
            return Err(NoSecret::elsewhere());
        }
        tracing::info!(
            event = "vault_link.secret_received",
            session = %session.session_id,
            secret = %released.secret,
            version = released.version,
            duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        );
        Ok(released)
    }
}

/// What a session shows to the vault.
#[cfg(feature = "ssh")]
#[derive(Debug)]
struct Shown {
    session_id: Uuid,
    login_session: Option<Uuid>,
    grant: Grant,
    signed: SignedGrant,
}

#[cfg(feature = "ssh")]
impl From<&Session> for Shown {
    fn from(session: &Session) -> Self {
        Self {
            session_id: session.session_id,
            login_session: session.login_session,
            grant: session.grant,
            signed: session.signed.clone(),
        }
    }
}

/// The certificate of one SSH session, asked when its target is about to be
/// joined.
#[cfg(feature = "ssh")]
pub(crate) struct SshCredentials {
    vault: Option<Arc<AgentVault>>,
    session: Shown,
    account: String,
    name: Option<String>,
    addresses: Vec<IpAddr>,
    port: u16,
    host_key: String,
    /// What the user is told of a failure.
    failure: OnceLock<String>,
}

#[cfg(feature = "ssh")]
impl std::fmt::Debug for SshCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshCredentials")
            .field("session", &self.session.session_id)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "ssh")]
impl SshCredentials {
    /// Those of `session`, if the vault serves its account; none, the key of
    /// the agent serves. An agent without vault gets no certificate, and
    /// opens nothing.
    pub(crate) fn of(
        vault: Option<&Arc<AgentVault>>,
        session: &Session,
        account: &str,
        host_key: &VerifyingKey,
    ) -> Option<Arc<Self>> {
        if !session.vault {
            return None;
        }
        let (addresses, port) = place(session);
        Some(Arc::new(Self {
            vault: vault.cloned(),
            session: Shown::from(session),
            account: account.to_owned(),
            name: session.target.name().map(ToString::to_string),
            addresses,
            port,
            host_key: keys::fingerprint(host_key),
            failure: OnceLock::new(),
        }))
    }

    /// Why there was no certificate, as the user is told.
    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.get().map(String::as_str)
    }

    async fn ask(&self) -> Result<SessionCredential, NoSecret> {
        let vault = self.vault.as_ref().ok_or_else(NoSecret::no_vault)?;
        let started = Instant::now();
        let failed = |e: &dyn std::fmt::Display| NoSecret::new("VLT-E027", e.to_string());
        // Never written, gone with the session.
        let file = keys::generate("").map_err(|e| failed(&e))?.private;
        let (key, _) = keys::decode(&file).map_err(|e| failed(&e))?;
        let target = Target {
            name: self.name.as_deref(),
            addresses: &self.addresses,
            port: self.port,
            identity: Demanded::SshHostKey(&self.host_key),
        };
        let released = vault
            .released(&self.session, &self.account, &[target], Some(&key))
            .await?;
        // SECRET-EXPOSURE: a certificate, which the target reads in clear.
        #[expect(clippy::disallowed_methods)]
        let blob = released.value.expose_secret();
        let expected = target_cert::Session {
            key: &key.verifying_key(),
            account: &self.account,
            jti: self.session.grant.jti.to_bytes(),
            rights: self.session.grant.claims.rights,
            now: ostena_grant::unix_now(),
        };
        let certificate = target_cert::check(blob, &expected)
            .map_err(|e| NoSecret::new("VLT-E012", e.to_string()))?;
        let own = SessionCredential::new(&file, blob)
            .map_err(|e| NoSecret::new("VLT-E012", e.to_string()))?;
        tracing::info!(
            event = "vault_link.certificate_received",
            session = %self.session.session_id,
            jti = certificate.key_id,
            serial = certificate.serial,
            valid_before = certificate.valid_before,
            // The key and the checks included: what the session waits for.
            duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        );
        Ok(own)
    }
}

#[cfg(feature = "ssh")]
impl Credentials for SshCredentials {
    fn obtain(
        &self,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<SessionCredential, SshError>> + Send + '_>>
    {
        Box::pin(async {
            self.ask().await.map_err(|e| {
                let e = e.logged(self.session.session_id);
                let _ = self.failure.set(e.to_string());
                SshError::NoCredential(e.code)
            })
        })
    }
}

/// A host a session may present its secret to.
#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
struct Host {
    name: Option<String>,
    /// The certificate the gateway demands; none, it asks the PKI for
    /// `name`.
    pin: Option<[u8; 32]>,
}

#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
impl Host {
    fn target<'a>(&'a self, addresses: &'a [IpAddr], port: u16, pinned: bool) -> Target<'a> {
        Target {
            name: self.name.as_deref(),
            addresses,
            port,
            identity: match (pinned, &self.pin, &self.name) {
                (true, Some(pin), _) => Demanded::CertificateSha256(pin),
                (false, _, Some(name)) => Demanded::PkiName(name),
                _ => Demanded::Nothing,
            },
        }
    }
}

/// The addresses a session may connect to, and its port.
#[cfg(feature = "ssh")]
fn place(session: &Session) -> (Vec<IpAddr>, u16) {
    let addrs = session.target.addrs();
    (
        addrs.iter().map(SocketAddr::ip).collect(),
        addrs.first().map_or(0, SocketAddr::port),
    )
}

/// The secret of a VNC session, presented to a target whose certificate is
/// checked: a legacy security type proves nothing of the target, so its
/// password stays in a file of the agent.
///
/// # Errors
///
/// [`NoSecret`].
#[cfg(feature = "vnc")]
pub(crate) async fn vnc_secret(
    vault: Option<&AgentVault>,
    session: &Session,
    params: &VncTargetParams,
) -> Result<SecretString, NoSecret> {
    let vault = vault.ok_or_else(NoSecret::no_vault)?;
    let host = Host {
        // The name the driver checks, never `target_name` of the core.
        name: session.target.name().map(ToString::to_string),
        pin: params.certificate_sha256.as_deref().and_then(digest_of),
    };
    let (addresses, port) = place(session);
    let mut target = host.target(&addresses, port, params.certificate_sha256.is_some());
    if params.security == VncSecurity::Legacy {
        target.identity = Demanded::Nothing;
    }
    vault.secret(session, &params.account, &[target]).await
}

#[cfg(any(feature = "vnc", feature = "web", all(windows, feature = "rdp")))]
fn digest_of(hex: &str) -> Option<[u8; 32]> {
    let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let digits = |pair: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    let bytes: Option<Vec<u8>> = pairs.iter().map(digits).collect();
    bytes?.try_into().ok()
}

/// The origins of a web application, as the vault may name them: each by the
/// host of its address, with the proof the proxy demands (its pinned key, or
/// its name under the PKI). `None`: an origin no sheet can name.
///
/// The addresses of a name are left out: the proxy resolves each origin at
/// its first use, so only a destination by the same name covers it.
#[cfg(feature = "web")]
fn web_hosts(params: &WebTargetParams) -> Option<Vec<WebHost>> {
    let pins = &params.spki_sha256;
    if params.origins.is_empty() || !(pins.is_empty() || pins.len() == params.origins.len()) {
        return None;
    }
    params
        .origins
        .iter()
        .enumerate()
        .map(|(rank, text)| {
            let origin = ostena_webproxy::AppOrigin::parse(text).ok()?;
            let (name, addresses) = match origin.host() {
                ostena_scope::Host::Name(name) => (Some(name.as_str().to_owned()), Vec::new()),
                ostena_scope::Host::Ip(ip) => (None, vec![*ip]),
            };
            let pin = match pins.get(rank) {
                Some(hex) => Some(digest_of(hex)?),
                None => None,
            };
            Some(WebHost {
                name,
                addresses,
                port: origin.port(),
                pin,
            })
        })
        .collect()
}

/// One origin of a web application.
#[cfg(feature = "web")]
struct WebHost {
    name: Option<String>,
    addresses: Vec<IpAddr>,
    port: u16,
    pin: Option<[u8; 32]>,
}

#[cfg(feature = "web")]
impl WebHost {
    fn target(&self) -> Target<'_> {
        Target {
            name: self.name.as_deref(),
            addresses: &self.addresses,
            port: self.port,
            identity: match (&self.pin, &self.name) {
                (Some(pin), _) => Demanded::SpkiSha256(pin),
                (None, Some(name)) => Demanded::PkiName(name),
                (None, None) => Demanded::Nothing,
            },
        }
    }
}

/// The secret of a web application, which the proxy presents to its origins:
/// every one of them must be a destination of the secret.
///
/// # Errors
///
/// [`NoSecret`].
#[cfg(feature = "web")]
pub(crate) async fn web_secret(
    vault: Option<&AgentVault>,
    session: &Session,
    params: &WebTargetParams,
) -> Result<SecretString, NoSecret> {
    let vault = vault.ok_or_else(NoSecret::no_vault)?;
    let hosts = web_hosts(params).ok_or_else(NoSecret::elsewhere)?;
    let targets: Vec<Target<'_>> = hosts.iter().map(WebHost::target).collect();
    vault.secret(session, &params.account, &targets).await
}

/// The hosts of an RDP session: the one the core gave, then every member of
/// its farm, which a broker may send the session to. `name`: the one the
/// address was resolved from.
#[cfg(any(all(test, feature = "vnc"), all(windows, feature = "rdp")))]
fn rdp_hosts(params: &RdpTargetParams, name: Option<String>) -> Vec<Host> {
    let pin = |hex: &Option<String>| hex.as_deref().and_then(digest_of);
    let first = Host {
        name: params.target_name.clone().or(name),
        pin: pin(&params.certificate_sha256),
    };
    let members = params.farm.iter().flat_map(|farm| &farm.members);
    std::iter::once(first)
        .chain(members.map(|m| Host {
            name: Some(m.name.clone()),
            pin: pin(&m.certificate_sha256),
        }))
        .collect()
}

/// The account and the secret of an RDP session. `pinned`: as
/// `rdp.certificate_validation` says.
///
/// # Errors
///
/// [`NoSecret`].
#[cfg(all(windows, feature = "rdp"))]
pub(crate) async fn rdp_secret(
    vault: Option<&AgentVault>,
    session: &Session,
    pinned: bool,
) -> Result<(String, SecretString), NoSecret> {
    let vault = vault.ok_or_else(NoSecret::no_vault)?;
    let params: RdpTargetParams = session
        .rdp
        .clone()
        .and_then(|rdp| serde_json::from_value(rdp).ok())
        .ok_or_else(|| NoSecret::new("VLT-E008", "paramètres RDP absents ou invalides"))?;
    let (addresses, port) = place(session);
    let hosts = rdp_hosts(&params, session.target.name().map(ToString::to_string));
    let targets: Vec<Target<'_>> = hosts
        .iter()
        .enumerate()
        // The addresses of a member are known when it is joined: the vault
        // names it by its name.
        .map(|(rank, host)| host.target(if rank == 0 { &addresses } else { &[] }, port, pinned))
        .collect();
    let secret = vault.secret(session, &params.account, &targets).await?;
    Ok((params.account, secret))
}

#[cfg(test)]
#[cfg(feature = "vnc")]
mod tests {
    use ostena_vault_proto::destination::Destination;

    use super::*;

    fn params(farm: &str, pin: &str) -> RdpTargetParams {
        serde_json::from_str(&format!(
            r#"{{"account":"CORP\\svc","target_name":"ts.corp.example",{pin}
                "mode":"delegation","width":1280,"height":720{farm}}}"#
        ))
        .unwrap()
    }

    fn covered(params: &RdpTargetParams, pinned: bool, sheet: &[&str]) -> bool {
        let addresses = ["10.0.0.7".parse().unwrap()];
        let sheet: Vec<_> = sheet
            .iter()
            .map(|d| Destination::parse(d).unwrap())
            .collect();
        rdp_hosts(params, None)
            .iter()
            .map(|h| h.target(&addresses, 3389, pinned))
            .all(|t| sheet.iter().any(|d| d.covers(&t)))
    }

    #[test]
    fn every_member_of_a_farm_is_a_destination() {
        let farm =
            r#","farm":{"members":[{"name":"ts1.corp.example"},{"name":"ts2.corp.example"}]}"#;
        let ts = "ts.corp.example:3389,pki-name=ts.corp.example";
        let ts1 = "ts1.corp.example:3389,pki-name=ts1.corp.example";
        let ts2 = "ts2.corp.example:3389,pki-name=ts2.corp.example";
        assert!(covered(&params("", ""), false, &[ts]));
        assert!(covered(&params(farm, ""), false, &[ts, ts1, ts2]));
        // A core that adds a member of its own gets nothing.
        assert!(!covered(&params(farm, ""), false, &[ts, ts1]));
        assert!(!covered(&params("", ""), false, &[ts1]));
    }

    #[test]
    fn the_proof_is_the_one_the_gateway_demands() {
        let hex = "ab".repeat(32);
        let pin = format!(r#""certificate_sha256":"{hex}","#);
        let pinned = format!("ts.corp.example:3389,certificate-sha256={hex}");
        let pki = "ts.corp.example:3389,pki-name=ts.corp.example";
        assert!(covered(&params("", &pin), true, &[&pinned]));
        assert!(!covered(&params("", &pin), true, &[pki]));
        // The gateway asks the PKI: the fingerprint is not what it checks.
        assert!(!covered(&params("", &pin), false, &[&pinned]));
        assert!(covered(&params("", &pin), false, &[pki]));
        // Pinned without a fingerprint: nothing is demanded.
        assert!(!covered(&params("", ""), true, &[&pinned, pki]));
        assert_eq!(digest_of(&hex), Some([0xab; 32]));
        for bad in ["", "ab", "zz", &hex[1..], &format!("{hex}ab")] {
            assert_eq!(digest_of(bad), None);
        }
    }

    #[test]
    fn the_user_is_told_the_code_only() {
        let e = NoSecret::from(LinkError::Unreachable("10.1.2.3:8443".into()));
        assert_eq!(e.to_string(), "[VLT-E012] accès au secret impossible");
        assert_eq!(e.code, "VLT-E012");
    }
}

#[cfg(test)]
#[cfg(feature = "web")]
mod web_tests {
    use ostena_vault_proto::destination::Destination;

    use super::*;

    fn covered(origins: &[&str], pins: &[&str], sheet: &[&str]) -> bool {
        let params = WebTargetParams {
            account: "admin".into(),
            site: "abcdefghijklmnopqrstuvwxyz".into(),
            apps_domain: "apps.example".into(),
            public_port: 443,
            origins: origins.iter().map(ToString::to_string).collect(),
            spki_sha256: pins.iter().map(ToString::to_string).collect(),
            tls12: false,
            paths: vec![],
            auth: ostena_common::api::portal::WebAuth::Basic {},
            isolated: false,
            assertion_url: None,
        };
        let sheet: Vec<_> = sheet
            .iter()
            .map(|d| Destination::parse(d).unwrap())
            .collect();
        web_hosts(&params).is_some_and(|hosts| {
            hosts
                .iter()
                .all(|h| sheet.iter().any(|d| d.covers(&h.target())))
        })
    }

    #[test]
    fn every_origin_of_an_application_is_a_destination() {
        let fw = "https://fw.example";
        let api = "https://api.fw.example:8443";
        let fw_ok = "fw.example:443,pki-name=fw.example";
        let api_ok = "api.fw.example:8443,pki-name=api.fw.example";
        assert!(covered(&[fw], &[], &[fw_ok]));
        assert!(covered(&[fw, api], &[], &[fw_ok, api_ok]));
        // A core that adds an origin of its own gets nothing.
        assert!(!covered(&[fw, "https://evil.example"], &[], &[fw_ok]));
        assert!(!covered(&["https://fw.example:444"], &[], &[fw_ok]));
        assert!(!covered(&[], &[], &[fw_ok]));
    }

    #[test]
    fn the_proof_of_an_origin_is_its_pinned_key_or_its_name() {
        let (pin, other) = ("ab".repeat(32), "cd".repeat(32));
        let by_address = "https://10.0.0.7";
        let pinned = format!("10.0.0.7:443,spki-sha256={pin}");
        assert!(covered(&[by_address], &[&pin], &[&pinned]));
        assert!(!covered(&[by_address], &[&other], &[&pinned]));
        assert!(!covered(&[by_address], &["zz"], &[&pinned]));
        // The key is not the certificate, and a pin is not a name.
        let certificate = format!("10.0.0.7:443,certificate-sha256={pin}");
        assert!(!covered(&[by_address], &[&pin], &[&certificate]));
        let name = "fw.example:443,pki-name=fw.example";
        assert!(!covered(&["https://fw.example"], &[&pin], &[name]));
        // An address without a pinned key: no sheet can name its proof.
        assert!(!covered(&[by_address], &[], &[&pinned, name]));
        // A name may be resolved again: its address is not enough.
        assert!(!covered(&["https://fw.example"], &[&pin], &[&pinned]));
        // One key for two origins: not a description.
        assert!(!covered(
            &[by_address, "https://10.0.0.8"],
            &[&pin],
            &[&pinned]
        ));
    }
}
