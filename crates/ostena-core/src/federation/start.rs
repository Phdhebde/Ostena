//! The identity provider at the start of the core (ADR-0047): its keys, its
//! listener, and the pass that closes what is over.

use std::path::Path;
use std::sync::Arc;

use ostena_common::config::{CoreConfig, KeySource};
use ostena_common::secret::SecretBytes;
use ostena_crypto::assertion_signer::AssertionSigner;
use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_crypto::pki::signing_key_from_pem;
use ostena_crypto::tls::Identity;
use ostena_crypto::tls::directory::anchors_from_pem;
use ostena_crypto::tls::native::federation_listener_config;
use ostena_crypto::tls::webapp::{WebTls, WebTrust, webapp_client_config};
use tokio::task::JoinHandle;

use super::listener::FederationListener;
use super::sessions::{LOGOUT_TIMEOUT, SWEEP_INTERVAL};
use super::{Federation, FederationKeys, Parts, clients};
use crate::error::CoreError;
use crate::identity::https;
use crate::store::unix_now;

/// The P-256 keys of `[core.federation]`, for the checks of the start: one
/// key, one use.
pub(crate) struct Loaded {
    pub(crate) keys: FederationKeys,
    pub(crate) publics: Vec<(&'static str, VerifyingKey)>,
    pub(crate) scalar: SecretBytes,
}

/// Reads the keys with `read` (a field and its source).
pub(crate) fn load_keys(
    config: &CoreConfig,
    read: impl Fn(&str, &KeySource) -> Result<SecretBytes, CoreError>,
) -> Result<Option<Loaded>, CoreError> {
    const SIGNING: &str = "core.federation.signing_key";
    const RSA: &str = "core.federation.rsa_key";
    const PUBLISHED: &str = "core.federation.published_keys";
    let Some(settings) = &config.federation else {
        return Ok(None);
    };
    let unusable =
        |field: &str, e: &dyn std::fmt::Display| CoreError::Keys(format!("{field} : {e}"));
    let signer = |field: &str, source: &KeySource| -> Result<AssertionSigner, CoreError> {
        AssertionSigner::from_pem(&read(field, source)?).map_err(|e| unusable(field, &e))
    };
    let key: SigningKey = signing_key_from_pem(&read(SIGNING, &settings.signing_key)?)
        .map_err(|e| unusable(SIGNING, &e))?;
    let scalar = key.scalar().map_err(|e| unusable(SIGNING, &e))?;
    let mut publics = vec![(SIGNING, key.verifying_key())];
    let rsa = settings
        .rsa_key
        .as_ref()
        .map(|source| signer(RSA, source))
        .transpose()?;
    if rsa.as_ref().is_some_and(|key| key.p256_public().is_some()) {
        return Err(unusable(RSA, &"clé RSA attendue"));
    }
    let published = settings
        .published_keys
        .iter()
        .map(|source| signer(PUBLISHED, source))
        .collect::<Result<Vec<_>, _>>()?;
    publics.extend(
        published
            .iter()
            .filter_map(|key| Some((PUBLISHED, key.p256_public()?))),
    );
    let signer = AssertionSigner::from_p256(key).map_err(|e| unusable(SIGNING, &e))?;
    Ok(Some(Loaded {
        keys: FederationKeys {
            signer,
            rsa,
            published,
        },
        publics,
        scalar,
    }))
}

/// The client that tells the applications of the end of a session: TLS 1.3
/// and the authorities of `core.federation.logout_ca_bundle`.
pub(crate) fn logout_client(config: &CoreConfig) -> Result<Option<https::Client>, CoreError> {
    const FIELD: &str = "core.federation.logout_ca_bundle";
    let Some(path) = config
        .federation
        .as_ref()
        .and_then(|f| f.logout_ca_bundle.as_deref())
    else {
        return Ok(None);
    };
    let bad = |e: &dyn std::fmt::Display| {
        CoreError::Startup(format!("{FIELD} {} : {e}", Path::display(path)))
    };
    let pem = std::fs::read(path).map_err(|e| bad(&e))?;
    let anchors = anchors_from_pem(&pem).map_err(|e| bad(&e))?;
    let (tls, _) =
        webapp_client_config(&WebTrust::Pki(anchors), WebTls::Tls13).map_err(|e| bad(&e))?;
    Ok(Some(https::Client::new(tls, LOGOUT_TIMEOUT)))
}

/// What runs with the core.
#[derive(Debug)]
pub(crate) struct Running {
    pub(crate) federation: Arc<Federation>,
    listener: Option<FederationListener>,
    sweeper: JoinHandle<()>,
}

impl Running {
    /// The address of the listener for the servers of the applications, if
    /// `core.federation.listen` is set.
    pub(crate) fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.listener.as_ref().map(FederationListener::local_addr)
    }

    /// Stops the listener and the pass.
    pub(crate) fn close(&self) {
        if let Some(listener) = &self.listener {
            listener.close();
        }
        self.sweeper.abort();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.close();
    }
}

/// Starts the provider of `config`, if there is one.
pub(crate) async fn start(
    config: &CoreConfig,
    server: &Identity,
    parts: Parts,
) -> Result<Option<Running>, CoreError> {
    let (Some(settings), Some(web)) = (&config.federation, &config.web) else {
        return Ok(None);
    };
    let pool = parts.pool.clone();
    let federation = Arc::new(Federation::new(settings, &web.origin, parts));
    clients::log_weakened(&pool).await?;
    let listener = match settings.listen {
        Some(listen) => {
            let tls = federation_listener_config(server)
                .map_err(|e| CoreError::Startup(e.to_string()))?;
            Some(FederationListener::bind(listen, tls, federation.clone()).await?)
        }
        None => None,
    };
    let sweeper = tokio::spawn(sweep(federation.clone()));
    Ok(Some(Running {
        federation,
        listener,
        sweeper,
    }))
}

async fn sweep(federation: Arc<Federation>) {
    let mut every = tokio::time::interval(SWEEP_INTERVAL);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if let Err(e) = federation.sweep(unix_now()).await {
            tracing::error!(
                event = "federation.sweep_failed",
                code = e.code(),
                "sessions des applications non suivies : {e}"
            );
        }
    }
}
