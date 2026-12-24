//! The agent as a client of the vault (ADR-0038, sections 3 and 6):
//! enrolment, then renewal of its certificate.
//!
//! The agent draws two keys, which never leave it: the one of its
//! certificate, renewed with it, and the hybrid key that the secrets
//! released to it will be encrypted to. The vault takes the public half of
//! the second one with the token only, never from the core.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use ostena_common::config::{self, AgentConfig};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::tls::TrustAnchor;
use ostena_platform::private_file::Reader;
use ostena_vault_proto::client::{self, DEFAULT_TIMEOUT, Endpoint};
use ostena_vault_proto::message::{Claim, EnvelopeKey};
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

/// `ostena agent vault-enroll`.
pub(crate) fn enroll(config: &Path, stdin: bool, replace: bool) -> ExitCode {
    match enroll_with(config, stdin, replace) {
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

fn enroll_with(config: &Path, stdin: bool, replace: bool) -> Result<String, String> {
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
    let (_, issued) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime Tokio : {e}"))?
        .block_on(client::pair(&endpoint, &token, claim, &key))
        .map_err(text)?;
    store
        .save(&issued.certificate, &pkcs8, Some(&envelope_bytes))
        .map_err(text)?;
    Ok(format!(
        "agent {id} enrôlé auprès du coffre, certificat valable jusqu'au {}, renouvelé par \
         l'agent\nclé d'enveloppe : {fingerprint}",
        ostena_common::logging::utc_text(issued.not_after)
    ))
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
pub(crate) fn keep(agent: &AgentConfig) -> Option<tokio::task::JoinHandle<()>> {
    // An invalid fingerprint was refused by CFG-V028.
    let endpoint = endpoint(agent).ok().flatten()?;
    let store = store(agent, Reader::CurrentProcess);
    Some(tokio::spawn(upkeep::run(endpoint, store, PERIOD, Upkeep)))
}
