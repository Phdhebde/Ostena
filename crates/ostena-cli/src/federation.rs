//! `ostena core federation add|list|secret|remove`: the web applications
//! that trust Ostena as their identity provider (ADR-0047).

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use ostena_common::config::CoreConfig;
use ostena_common::secret::SecretString;
use ostena_core::CoreError;
use ostena_core::federation::DISCOVERY_PATH;
use ostena_core::federation::clients::{self, ClientRow, NewClient, NewSamlClient, Reached};
use ostena_core::federation::saml::{SAML_METADATA_PATH, SAML_METADATA_RSA_PATH, SAML_SSO_PATH};
use ostena_crypto::assertion::PublicKey;
use ostena_crypto::p256::VerifyingKey;
use ostena_platform::private_file::{self, Reader};

use crate::core::{admin, admin_core, fail, init_admin_logging};

/// What every command takes.
#[derive(Debug, Args)]
pub(crate) struct Common {
    /// Configuration file.
    #[arg(long, default_value_os_t = crate::core_config())]
    config: PathBuf,
}

/// How the application proves who it is.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub(crate) struct Proof {
    /// File to create for its secret (mode 0600, never overwritten), or `-`
    /// for standard output. It is shown nowhere else, nor again.
    #[arg(long)]
    secret_out: Option<PathBuf>,
    /// Its public key (PEM, ECDSA P-256) instead of a secret: it signs
    /// `private_key_jwt`.
    #[arg(long)]
    client_key: Option<PathBuf>,
}

/// How the persons reach the application.
#[derive(Debug, Args)]
pub(crate) struct ReachedArgs {
    /// Its gateway group.
    #[arg(long, required_unless_present = "through_agent")]
    group: Option<String>,
    /// Where the portal sends the person (`https://wiki.example.org/`).
    #[arg(long, required_unless_present = "through_agent")]
    start_url: Option<String>,
    /// The application is already a web application of the inventory,
    /// opened by an agent: the agent takes the assertion to it, and nobody
    /// enters it directly.
    #[arg(long, conflicts_with_all = ["group", "start_url"])]
    through_agent: bool,
}

impl ReachedArgs {
    fn reached(&self) -> Reached<'_> {
        match (&self.group, &self.start_url) {
            (Some(group), Some(start_url)) => Reached::Directly { group, start_url },
            _ => Reached::ByAgent,
        }
    }
}

/// An application to declare.
#[derive(Debug, Args)]
pub(crate) struct Add {
    #[command(flatten)]
    common: Common,
    /// Name of the resource it becomes in the inventory; with
    /// `--through-agent`, of the web application already there.
    resource: String,
    #[command(flatten)]
    reached: ReachedArgs,
    /// Address it gets its codes at, compared character by character;
    /// repeated.
    #[arg(long = "redirect-uri", required = true)]
    redirect_uris: Vec<String>,
    /// Where it is told of the end of a session (OpenID Connect
    /// Back-Channel Logout). Needs `core.federation.logout_ca_bundle`.
    #[arg(long)]
    logout_url: Option<String>,
    #[command(flatten)]
    proof: Proof,
    /// The application does not know PKCE: a deviation, logged at every
    /// start and written in the audit chain.
    #[arg(long)]
    no_pkce: bool,
    /// The application only verifies RSA: a deviation, logged and audited
    /// likewise. Needs `core.federation.rsa_key`.
    #[arg(long)]
    rsa: bool,
    /// Attribute of the assertion, `name=value`; the value may hold
    /// `{account}`, `{user.name}` and `{user.display_name}`. Repeated.
    #[arg(long = "attribute")]
    attributes: Vec<String>,
}

/// An application of SAML 2.0 to declare.
#[derive(Debug, Args)]
pub(crate) struct AddSaml {
    #[command(flatten)]
    common: Common,
    /// Name of the resource it becomes in the inventory; with
    /// `--through-agent`, of the web application already there.
    resource: String,
    #[command(flatten)]
    reached: ReachedArgs,
    /// What it calls itself: the `entityID` of its metadata.
    #[arg(long)]
    entity_id: String,
    /// Where it gets its assertions: the `AssertionConsumerService` of its
    /// metadata, HTTP-POST binding.
    #[arg(long)]
    acs_url: String,
    /// The certificate or public key (PEM) that signs its requests: an
    /// unsigned one is then refused.
    #[arg(long)]
    request_certificate: Option<PathBuf>,
    /// The application only knows RSA: a deviation, logged at every start
    /// and audited. Needs `core.federation.rsa_key`.
    #[arg(long)]
    rsa: bool,
    /// Attribute of the assertion, `name=value`; the value may hold
    /// `{account}`, `{user.name}` and `{user.display_name}`. Repeated.
    #[arg(long = "attribute")]
    attributes: Vec<String>,
}

/// `ostena core federation`.
#[derive(Debug, Subcommand)]
pub(crate) enum FederationCommand {
    /// Declare an application: its resource, its `client_id` and how it
    /// proves who it is. Its accounts and rules are those of any resource.
    Add(Box<Add>),
    /// Declare an application that speaks SAML 2.0.
    AddSaml(Box<AddSaml>),
    /// List the applications.
    List {
        #[command(flatten)]
        common: Common,
    },
    /// Give an application a new secret, or a new key; the former one stops
    /// at once.
    Secret {
        #[command(flatten)]
        common: Common,
        /// Name of its resource.
        resource: String,
        #[command(flatten)]
        proof: Proof,
    },
    /// Replace the certificate that signs the requests of a SAML
    /// application.
    #[command(group = clap::ArgGroup::new("certificate").required(true))]
    RequestCertificate {
        #[command(flatten)]
        common: Common,
        /// Name of its resource.
        resource: String,
        /// The new certificate or public key (PEM).
        #[arg(long, group = "certificate")]
        file: Option<PathBuf>,
        /// Its requests are no longer signed.
        #[arg(long, group = "certificate")]
        none: bool,
    },
    /// Trust an application no more: its open sessions end. Its resource
    /// stays, with its history.
    Remove {
        #[command(flatten)]
        common: Common,
        /// Name of its resource.
        resource: String,
    },
}

fn read_key(path: &Path) -> Result<VerifyingKey, String> {
    let at = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let pem = std::fs::read(path).map_err(|e| at(&e))?;
    let keys = PublicKey::all_from_pem(&pem).map_err(|e| at(&e))?;
    match keys.as_slice() {
        [PublicKey::P256(point)] => VerifyingKey::from_bytes(point).map_err(|e| at(&e)),
        _ => Err(at(&"une seule clé publique ECDSA P-256 attendue (PEM)")),
    }
}

impl Proof {
    /// The key, if any; refuses a file that exists before anything is
    /// written.
    fn check(&self) -> Result<Option<VerifyingKey>, String> {
        if let Some(out) = &self.secret_out
            && out != Path::new("-")
            && out.exists()
        {
            return Err(format!("{} existe déjà : jamais écrasé", out.display()));
        }
        self.client_key.as_deref().map(read_key).transpose()
    }

    fn write(&self, secret: Option<&SecretString>) -> Result<(), String> {
        let (Some(out), Some(secret)) = (&self.secret_out, secret) else {
            return Ok(());
        };
        // SECRET-EXPOSURE: the secret is handed to the operator once, to a private file or a pipe.
        #[expect(clippy::disallowed_methods)]
        let bytes = secret.expose_secret().as_bytes();
        if out == Path::new("-") {
            let mut stdout = io::stdout();
            return stdout
                .write_all(bytes)
                .and_then(|()| stdout.write_all(b"\n"))
                .map_err(|e| e.to_string());
        }
        private_file::create(out, bytes, Reader::CurrentProcess)
            .map_err(|e| format!("{} : {e}", out.display()))
    }
}

const NO_PROVIDER: &str = "[core.federation] absent : Ostena n'est pas fournisseur d'identité";
const NO_RSA_KEY: &str = "--rsa exige core.federation.rsa_key";

/// What the configuration must hold for `add`; the issuer.
fn issuer(core: &CoreConfig, add: &Add) -> Result<String, CoreError> {
    let refuse = |message: &str| Err(CoreError::Invalid(message.into()));
    let (Some(settings), Some(web)) = (&core.federation, &core.web) else {
        return refuse(NO_PROVIDER);
    };
    if add.rsa && settings.rsa_key.is_none() {
        return refuse(NO_RSA_KEY);
    }
    if add.logout_url.is_some() && settings.logout_ca_bundle.is_none() {
        return refuse("--logout-url exige core.federation.logout_ca_bundle");
    }
    Ok(settings.issuer.as_ref().unwrap_or(&web.origin).clone())
}

fn add(add: &Add) -> Result<(), String> {
    let key = add.proof.check()?;
    let (issuer, id, secret) = admin_core(&add.common.config, async |pool, core| {
        let issuer = issuer(&core, add)?;
        let client = NewClient {
            resource: &add.resource,
            reached: add.reached.reached(),
            redirect_uris: &add.redirect_uris,
            logout_url: add.logout_url.as_deref(),
            key: key.as_ref(),
            pkce_required: !add.no_pkce,
            rsa: add.rsa,
            attributes: &add.attributes,
        };
        let (id, secret) = clients::add(&pool, &client).await?;
        Ok((issuer, id, secret))
    })?;
    // The secret first: the rest can be read again.
    add.proof.write(secret.as_ref())?;
    let text = format!("client_id\t{id}\nissuer\t{issuer}\ndiscovery\t{issuer}{DISCOVERY_PATH}\n");
    // Apart from a secret on standard output.
    let written = if add.proof.secret_out.as_deref() == Some(Path::new("-")) {
        io::stderr().write_all(text.as_bytes())
    } else {
        io::stdout().write_all(text.as_bytes())
    };
    written.map_err(|e| e.to_string())
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{} : {e}", path.display()))
}

fn add_saml(add: &AddSaml) -> Result<(), String> {
    let request_key = add
        .request_certificate
        .as_deref()
        .map(read_text)
        .transpose()?;
    let origin = admin_core(&add.common.config, async |pool, core| {
        let refuse = |message: &str| Err(CoreError::Invalid(message.into()));
        let (Some(settings), Some(web)) = (&core.federation, &core.web) else {
            return refuse(NO_PROVIDER);
        };
        if add.rsa && settings.rsa_key.is_none() {
            return refuse(NO_RSA_KEY);
        }
        let client = NewSamlClient {
            resource: &add.resource,
            reached: add.reached.reached(),
            entity_id: &add.entity_id,
            acs_url: &add.acs_url,
            request_key: request_key.as_deref(),
            rsa: add.rsa,
            attributes: &add.attributes,
        };
        clients::add_saml(&pool, &client).await?;
        Ok(web.origin.clone())
    })?;
    let metadata = if add.rsa {
        SAML_METADATA_RSA_PATH
    } else {
        SAML_METADATA_PATH
    };
    let text = format!(
        "entityID\t{origin}{SAML_METADATA_PATH}\nsso\t{origin}{SAML_SSO_PATH}\n\
         metadata\t{origin}{metadata}\n"
    );
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())
}

fn listing(rows: &[ClientRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let reached = if r.by_agent {
            "par l'agent"
        } else {
            "accès direct"
        };
        if let Some(entity_id) = &r.entity_id {
            let _ = writeln!(
                out,
                "{}\tSAML {entity_id}\t{}\t{}\tnon prévenue de la fin des sessions\t{}\t{}",
                r.resource,
                r.algorithm,
                if r.key {
                    "demandes signées exigées"
                } else {
                    "demandes non signées"
                },
                reached,
                r.redirect_uris.join(" "),
            );
            continue;
        }
        let _ = writeln!(
            out,
            "{}\tclient_id {}\t{}\tPKCE {}\t{}\t{}\t{}\t{}",
            r.resource,
            r.id,
            r.algorithm,
            if r.pkce_required {
                "exigé"
            } else {
                "non exigé"
            },
            if r.key { "clé" } else { "secret" },
            if r.logout {
                "prévenue de la fin des sessions"
            } else {
                "non prévenue de la fin des sessions"
            },
            reached,
            r.redirect_uris.join(" "),
        );
    }
    out
}

fn execute(command: &FederationCommand) -> Result<(), String> {
    match command {
        FederationCommand::Add(options) => add(options),
        FederationCommand::AddSaml(options) => add_saml(options),
        FederationCommand::RequestCertificate {
            common,
            resource,
            file,
            none: _,
        } => {
            let pem = file.as_deref().map(read_text).transpose()?;
            admin(&common.config, async |pool| {
                clients::renew_request_key(&pool, resource, pem.as_deref()).await
            })
        }
        FederationCommand::List { common } => {
            let rows = admin(&common.config, async |pool| clients::list(&pool).await)?;
            io::stdout()
                .write_all(listing(&rows).as_bytes())
                .map_err(|e| e.to_string())
        }
        FederationCommand::Secret {
            common,
            resource,
            proof,
        } => {
            let key = proof.check()?;
            let secret = admin(&common.config, async |pool| {
                clients::renew(&pool, resource, key.as_ref()).await
            })?;
            proof.write(secret.as_ref())
        }
        FederationCommand::Remove { common, resource } => admin(&common.config, async |pool| {
            clients::remove(&pool, resource).await
        }),
    }
}

/// Runs `command`.
pub(crate) fn run(command: &FederationCommand) -> ExitCode {
    let common = match command {
        FederationCommand::Add(add) => &add.common,
        FederationCommand::AddSaml(add) => &add.common,
        FederationCommand::List { common }
        | FederationCommand::Secret { common, .. }
        | FederationCommand::RequestCertificate { common, .. }
        | FederationCommand::Remove { common, .. } => common,
    };
    init_admin_logging(&common.config);
    match execute(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_tells_the_deviations() {
        let row = ClientRow {
            id: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
            entity_id: None,
            resource: "wiki".into(),
            redirect_uris: vec!["https://wiki.example/cb".into()],
            key: false,
            pkce_required: false,
            algorithm: "RS256",
            logout: true,
            by_agent: false,
        };
        let saml = ClientRow {
            entity_id: Some("urn:forge".into()),
            resource: "forge".into(),
            logout: false,
            by_agent: true,
            ..row.clone()
        };
        let out = listing(&[saml]);
        assert!(out.starts_with("forge\tSAML urn:forge\tRS256\tdemandes non signées"));
        assert!(out.contains("\tpar l'agent\t"), "{out}");
        let out = listing(&[row]);
        assert!(out.starts_with("wiki\tclient_id 0b8f4c1e"), "{out}");
        assert!(out.contains("RS256\tPKCE non exigé\tsecret"), "{out}");
    }

    #[test]
    fn a_secret_never_overwrites_a_file() {
        let dir = std::env::temp_dir().join(format!("ostena-federation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret");
        std::fs::write(&file, "kept").unwrap();
        let proof = Proof {
            secret_out: Some(file.clone()),
            client_key: None,
        };
        assert!(proof.check().unwrap_err().contains("jamais écrasé"));
        // Not a key.
        assert!(read_key(&file).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
