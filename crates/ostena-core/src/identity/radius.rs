//! The RADIUS sources of the second factor (ADR-0021, amendment of
//! 2026-11-30): the users of the directories a source serves give the
//! code of their RADIUS server (a one-time password token, a push
//! service) instead of a TOTP code enrolled in the core.
//!
//! RADIUS/1.1 over `RadSec` only ([`ostena_radius`]). The first factor is
//! unchanged (directory password or Kerberos ticket) and is checked
//! first: a code is sent only for a user whose first factor holds.

use std::path::Path;
use std::time::Duration;

use ostena_common::config::{RadiusSourceConfig, RadsecServer};
use ostena_crypto::tls::Identity as TlsIdentity;
use ostena_crypto::tls::directory::anchors_from_pem;
use ostena_crypto::tls::radius::radius_client_config;
use ostena_radius::{Client, ClientSettings, RadiusServer};

use crate::error::CoreError;

/// One RADIUS source and the directories it serves.
#[derive(Debug)]
pub struct RadiusFactor {
    /// Its name (`[[core.identity.radius]]`).
    pub name: String,
    /// The directories whose users it checks.
    pub directories: Vec<String>,
    client: Client,
}

impl RadiusFactor {
    /// A source named `name` asking `client` for the users of
    /// `directories`.
    pub fn new(name: String, directories: Vec<String>, client: Client) -> Self {
        Self {
            name,
            directories,
            client,
        }
    }

    /// The source of `config`: its CA bundle and certificate read from
    /// their files, its key from its file or from `credentials`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] for a file that cannot be read or used.
    pub fn load(
        field: &str,
        config: &RadiusSourceConfig,
        credentials: Option<&Path>,
    ) -> Result<Self, CoreError> {
        let bad = |what: &str, e: &dyn std::fmt::Display| {
            CoreError::Keys(format!("{field}.{what} : {e}"))
        };
        let pem = std::fs::read(&config.ca_bundle).map_err(|e| bad("ca_bundle", &e))?;
        let anchors = anchors_from_pem(&pem).map_err(|e| bad("ca_bundle", &e))?;
        let chain = std::fs::read(&config.certificate).map_err(|e| bad("certificate", &e))?;
        let key = crate::server::read_key(
            &format!("{field}.private_key"),
            &config.private_key,
            credentials,
        )?;
        let identity = TlsIdentity::from_pem(&chain, &key).map_err(|e| bad("certificate", &e))?;
        let tls = radius_client_config(&anchors, &identity).map_err(|e| bad("ca_bundle", &e))?;
        let servers = config
            .servers
            .iter()
            .map(|s| {
                RadsecServer::parse(s)
                    .map(|s| RadiusServer {
                        host: s.host,
                        port: s.port,
                    })
                    .map_err(|e| bad("servers", &e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let client = Client::new(
            tls,
            ClientSettings {
                servers,
                server_name: config.server_name.clone(),
                nas_identifier: config.nas_identifier.clone(),
                timeout: Duration::from_secs(u64::from(config.timeout_secs)),
            },
        )
        .map_err(|e| bad("servers", &e))?;
        Ok(Self::new(
            config.name.clone(),
            config.directories.clone(),
            client,
        ))
    }

    /// Its client.
    pub fn client(&self) -> &Client {
        &self.client
    }
}
