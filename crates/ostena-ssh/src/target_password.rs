//! The password of an account of an SSH target, changed and tried by the
//! vault (ADR-0038, section 12).
//!
//! The change goes through a rotation account that a certificate of the
//! vault opens, and that may run one command
//! ([`crate::target_cert::ROTATION_COMMAND`]). The proof is a password
//! authentication as the account itself, on the same machine: nothing is run
//! as it.

use std::time::Duration;

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_scope::PinnedTarget;
use russh::client::AuthResult;
use russh::{ChannelMsg, Disconnect, MethodKind};

use crate::driver::{HostKey, Proof, SessionCredential, TargetSession, join, negotiate};
use crate::error::SshError;
use crate::target_cert::ROTATION_COMMAND;

/// An SSH machine, as a sheet of the vault names it.
#[derive(Debug, Clone, Copy)]
pub struct Machine<'a> {
    /// Its addresses, checked by the scope control.
    pub target: &'a PinnedTarget,
    /// SHA-256 of its host key.
    pub host_key: [u8; 32],
    /// Its name in the events.
    pub label: &'a str,
    /// Longest time of each operation.
    pub timeout: Duration,
}

impl Machine<'_> {
    /// `operation`, within the time given.
    async fn within<T>(
        &self,
        operation: impl Future<Output = Result<T, SshError>>,
    ) -> Result<T, SshError> {
        tokio::time::timeout(self.timeout, operation)
            .await
            .unwrap_or_else(|_| {
                Err(SshError::TargetUnreachable(format!(
                    "pas de réponse en {} s",
                    self.timeout.as_secs()
                )))
            })
    }

    /// Opens the session of the rotation account `user`.
    ///
    /// # Errors
    ///
    /// As [`crate::driver::connect`]: nothing was changed.
    pub async fn open(
        &self,
        user: &str,
        credential: SessionCredential,
    ) -> Result<TargetSession, SshError> {
        let machine = (HostKey::Sha256(self.host_key), user, self.label);
        let proof = Proof::Session(Box::new(credential));
        join(self.target, machine, proof, self.timeout, None).await
    }

    /// Runs the command of the rotation, `line` (`account:password`, with
    /// its end of line) on its standard input.
    ///
    /// # Errors
    ///
    /// [`SshError`]: the password may have been changed or not.
    pub async fn change(
        &self,
        session: &TargetSession,
        line: &SecretBytes,
    ) -> Result<(), SshError> {
        let lost = |e: russh::Error| SshError::TargetUnreachable(format!("commande : {e}"));
        self.within(async {
            let mut channel = session.open_session().await?;
            channel.exec(true, ROTATION_COMMAND).await.map_err(lost)?;
            // SECRET-EXPOSURE: sent to the standard input of the command,
            // on the encrypted channel.
            #[expect(clippy::disallowed_methods)]
            let bytes = line.expose_secret();
            channel.data(bytes).await.map_err(lost)?;
            channel.eof().await.map_err(lost)?;
            // What it writes is not kept: it could quote its input.
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::ExitStatus { exit_status: 0 } => return Ok(()),
                    ChannelMsg::ExitStatus { .. } => {
                        return Err(SshError::Refused("la commande de rotation a échoué"));
                    }
                    ChannelMsg::Failure | ChannelMsg::ExitSignal { .. } => {
                        return Err(SshError::Refused("la commande de rotation est refusée"));
                    }
                    _ => {}
                }
            }
            Err(SshError::TargetUnreachable(
                "connexion perdue pendant la commande".into(),
            ))
        })
        .await
    }

    /// Whether the machine takes passwords for `account`: without one, a
    /// change could not be proved. Nothing is tried.
    ///
    /// # Errors
    ///
    /// [`SshError`].
    pub async fn takes_passwords(&self, account: &str) -> Result<bool, SshError> {
        self.within(async {
            let mut handle = negotiate(
                self.target,
                HostKey::Sha256(self.host_key),
                self.label,
                self.timeout,
                None,
            )
            .await?;
            let answer = handle.authenticate_none(account).await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "fr").await;
            match answer {
                Ok(AuthResult::Failure {
                    remaining_methods, ..
                }) => Ok(remaining_methods.contains(&MethodKind::Password)),
                // Opens without any proof: no password is ever asked.
                Ok(AuthResult::Success) => Ok(false),
                Err(e) => Err(SshError::TargetUnreachable(e.to_string())),
            }
        })
        .await
    }

    /// Whether `account` opens with `password`, tried once.
    ///
    /// # Errors
    ///
    /// [`SshError`]: the machine did not judge the password.
    pub async fn accepts(&self, account: &str, password: &SecretString) -> Result<bool, SshError> {
        self.within(async {
            let mut handle = negotiate(
                self.target,
                HostKey::Sha256(self.host_key),
                self.label,
                self.timeout,
                None,
            )
            .await?;
            // SECRET-EXPOSURE: sent on the encrypted connection, once the
            // host key is checked.
            #[expect(clippy::disallowed_methods)]
            let answer = handle
                .authenticate_password(account, password.expose_secret())
                .await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "fr").await;
            match answer {
                Ok(AuthResult::Success) => Ok(true),
                Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success: false,
                }) if remaining_methods.contains(&MethodKind::Password) => Ok(false),
                Ok(AuthResult::Failure {
                    partial_success, ..
                }) => Err(SshError::Refused(if partial_success {
                    "la cible demande une autre preuve après le mot de passe"
                } else {
                    "la cible n'accepte pas de mot de passe pour ce compte"
                })),
                Err(e) => Err(SshError::TargetUnreachable(e.to_string())),
            }
        })
        .await
    }
}
