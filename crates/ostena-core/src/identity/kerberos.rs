//! The Kerberos realms of the portal (ADR-0021, amendment of 2026-11-30):
//! a ticket presented by `Authorization: Negotiate` names a user of the
//! directory its realm is tied to.
//!
//! `jdupont@CORP.EXAMPLE`, accepted by the realm tied to the source
//! `corp`, is the user `corp/jdupont`: read and checked in that directory
//! as a password login would be, without a bind. The ticket replaces the
//! password only; the second factor is still asked.

use std::path::Path;

use ostena_common::api::login::is_username;
use ostena_common::config::KerberosRealmConfig;
use ostena_kerberos::{Accepted, Acceptor, AcceptorConfig, KerberosError, Keytab};

use crate::error::CoreError;

/// One realm and the directory of its users.
#[derive(Debug)]
pub struct KerberosRealm {
    acceptor: Acceptor,
    /// The source (`[[core.identity.ldap]]`) of its users.
    pub directory: String,
}

impl KerberosRealm {
    /// A realm served by `acceptor`, whose users are in `directory`.
    pub fn new(acceptor: Acceptor, directory: String) -> Self {
        Self {
            acceptor,
            directory,
        }
    }

    /// The realm of `config`, its keytab read from its file or from
    /// `credentials`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] for a keytab that cannot be read or holds no
    /// key of the service principal.
    pub fn load(
        field: &str,
        config: &KerberosRealmConfig,
        credentials: Option<&Path>,
    ) -> Result<Self, CoreError> {
        let file =
            crate::server::read_key(&format!("{field}.keytab"), &config.keytab, credentials)?;
        let keytab = Keytab::parse(&file).map_err(|e| CoreError::Keys(format!("{field} : {e}")))?;
        let acceptor = Acceptor::new(
            AcceptorConfig {
                realm: config.realm.clone(),
                service: config
                    .service_principal
                    .split('/')
                    .map(str::to_owned)
                    .collect(),
                client_realms: config.admitted_realms(),
                max_skew_secs: u64::from(config.max_skew_secs),
            },
            keytab,
        )
        .map_err(|e| CoreError::Keys(format!("{field} : {e}")))?;
        Ok(Self::new(acceptor, config.directory.clone()))
    }
}

/// An accepted ticket: who, and the answer to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The login name in the core, `source/identifier`.
    pub username: String,
    /// The client principal, `name@REALM`, for the records.
    pub principal: String,
    /// The answer token (`WWW-Authenticate: Negotiate …`), if any.
    pub response: Option<Vec<u8>>,
}

/// Accepts `token` with the realm of its ticket among `realms`.
///
/// # Errors
///
/// [`KerberosError`]; a client name that is not a valid login name is
/// [`KerberosError::Client`].
pub fn negotiate(
    realms: &[KerberosRealm],
    token: &[u8],
    now: u64,
) -> Result<Negotiated, KerberosError> {
    let initial = ostena_kerberos::parse_initial(token)?;
    let ap_req = ostena_kerberos::ApReq::parse(initial.ap_req)?;
    let realm = realms
        .iter()
        .find(|r| r.acceptor.serves(&ap_req))
        .ok_or(KerberosError::UnknownService)?;
    let Accepted {
        client,
        client_realm,
        response,
        ..
    } = realm.acceptor.accept(&initial, &ap_req, now)?;
    let login = client.to_ascii_lowercase();
    if login.contains(['/', '@']) || !is_username(&login) {
        return Err(KerberosError::Client(
            "nom de client hors de la syntaxe des identifiants",
        ));
    }
    Ok(Negotiated {
        username: format!("{}/{login}", realm.directory),
        principal: format!("{client}@{client_realm}"),
        response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ostena_kerberos::testing::{TestKdc, TokenRequest, ntlm_token};

    const NOW: u64 = 1_796_040_000;

    fn realm(kdc: &TestKdc, directory: &str) -> KerberosRealm {
        let acceptor = Acceptor::new(
            AcceptorConfig {
                realm: kdc.realm.clone(),
                service: kdc.service.clone(),
                client_realms: vec![kdc.realm.clone()],
                max_skew_secs: 300,
            },
            kdc.keytab(),
        )
        .unwrap();
        KerberosRealm::new(acceptor, directory.into())
    }

    #[test]
    fn a_ticket_names_a_user_of_its_directory() {
        let corp = TestKdc::new("CORP.EXAMPLE", &["HTTP", "bastion.corp.example"]);
        let lab = TestKdc::new("LAB.EXAMPLE", &["HTTP", "bastion.lab.example"]);
        let realms = [realm(&corp, "corp"), realm(&lab, "lab")];
        let (token, _) = lab.token(&TokenRequest::new("JDupont", "LAB.EXAMPLE", NOW));
        let n = negotiate(&realms, &token, NOW).unwrap();
        assert_eq!(n.username, "lab/jdupont");
        assert_eq!(n.principal, "JDupont@LAB.EXAMPLE");
        assert!(n.response.is_some());
        assert_eq!(
            negotiate(&realms, &ntlm_token(), NOW).unwrap_err(),
            KerberosError::Ntlm
        );
        let (token, _) = corp.token(&TokenRequest::new("pc01$", "CORP.EXAMPLE", NOW));
        assert!(matches!(
            negotiate(&realms, &token, NOW).unwrap_err(),
            KerberosError::Client(_)
        ));
        assert_eq!(
            negotiate(
                &[],
                &corp.token(&TokenRequest::new("a", "CORP.EXAMPLE", NOW)).0,
                NOW
            )
            .unwrap_err(),
            KerberosError::UnknownService
        );
    }
}
