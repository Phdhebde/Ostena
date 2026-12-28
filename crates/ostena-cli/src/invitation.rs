//! The invitation of a gateway machine (ADR-0061): one file, written by the
//! assistant of the portal, with all that `ostena agent setup` needs.
//!
//! It holds the enrolment token, so it is a secret for as long as the token
//! lives. Its content is untrusted: every value goes through the checks of
//! the option it stands for (`setup`), and the summary shown before the
//! machine is joined never has the token.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::{self, TrustAnchor};
use ostena_tunnel::enroll::EnrollmentToken;
use serde::{Deserialize, Deserializer};

use crate::setup::{SetupArgs, hex};

/// The only version of the format.
const VERSION: u32 = 1;
/// Most bytes read: a root certificate is about 1 KiB.
const MAX_BYTES: u64 = 64 * 1024;

fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
    String::deserialize(d).map(SecretString::from)
}

/// The file, as the portal writes it (JSON).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    ostena_invitation: u32,
    /// The gateway, as people call it: shown, never written.
    gateway: String,
    core_address: String,
    enrollment_address: String,
    gateway_group: String,
    serve: Vec<String>,
    reach: Vec<String>,
    /// This very machine can be a target (ADR-0062).
    own_host: bool,
    /// PEM.
    root_certificate: String,
    #[serde(deserialize_with = "secret")]
    token: SecretString,
    /// End of the token, Unix seconds.
    expires_at: u64,
}

/// An invitation read from its file.
pub(crate) struct Invitation {
    file: File,
    fingerprint: [u8; 32],
}

fn refused(path: &Path, why: &str) -> String {
    format!("[AGT-E020] {} : {why}", path.display())
}

impl Invitation {
    /// Reads `path`.
    ///
    /// # Errors
    ///
    /// `AGT-E020`: not an invitation, or not one of this version.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let mut bytes = Vec::new();
        fs::File::open(path)
            .and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|e| refused(path, &e.to_string()))?;
        let bytes = SecretBytes::from(bytes);
        // SECRET-EXPOSURE: decoded, the token goes into a new secret.
        #[expect(clippy::disallowed_methods)]
        Self::parse(bytes.expose_secret()).map_err(|why| refused(path, &why))
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err("trop gros pour une invitation d'Ostena".into());
        }
        // The error of serde_json gives a place and a field, never a value
        // of the token: it is only read as a string.
        let file: File = serde_json::from_slice(bytes).map_err(|e| {
            format!(
                "ce fichier n'est pas une invitation d'Ostena (ligne {}, colonne {})",
                e.line(),
                e.column()
            )
        })?;
        if file.ostena_invitation != VERSION {
            return Err(format!(
                "invitation de version {}, cet agent connaît la version {VERSION} : installez un \
                 agent de la même version qu'Ostena",
                file.ostena_invitation
            ));
        }
        let anchor =
            TrustAnchor::from_pem(file.root_certificate.as_bytes()).map_err(|e| e.to_string())?;
        Ok(Self {
            fingerprint: tls::fingerprint(anchor.certificate()),
            file,
        })
    }

    /// Fills the parameters of `setup` with those of the invitation.
    ///
    /// # Errors
    ///
    /// `AGT-E020`: a parameter is given twice, or the token is not one.
    pub(crate) fn apply(self, args: &mut SetupArgs) -> Result<Given, String> {
        if [
            &args.core_address,
            &args.gateway_group,
            &args.enrollment_address,
            &args.serve,
            &args.reach,
            &args.own_host,
        ]
        .iter()
        .any(|a| a.is_some())
            || args.root_ca.is_some()
            || args.token_file.is_some()
        {
            return Err(
                "[AGT-E020] l'invitation contient déjà tous les paramètres : donnez-la seule, ou \
                 avec --root-fingerprint pour vérifier sa racine"
                    .into(),
            );
        }
        let list = |items: &[String]| (!items.is_empty()).then(|| items.join(","));
        let file = self.file;
        args.serve = list(&file.serve);
        args.reach = list(&file.reach);
        args.own_host = file.own_host.then(|| "yes".to_owned());
        args.core_address = Some(file.core_address);
        args.enrollment_address = Some(file.enrollment_address);
        args.gateway_group = Some(file.gateway_group);
        args.root_fingerprint
            .get_or_insert_with(|| hex(&self.fingerprint));
        // SECRET-EXPOSURE: the token text is copied into a new secret.
        #[expect(clippy::disallowed_methods)]
        let token = SecretBytes::from(file.token.expose_secret().as_bytes().to_vec());
        Ok(Given {
            root: file.root_certificate.into_bytes(),
            token: EnrollmentToken::parse(&token).map_err(|e| format!("[AGT-E020] {e}"))?,
        })
    }

    /// What it says, without the token.
    fn summary(&self) -> serde_json::Value {
        let f = &self.file;
        serde_json::json!({
            "gateway": f.gateway,
            "core_address": f.core_address,
            "serve": f.serve,
            "reach": f.reach,
            "own_host": f.own_host,
            "root_fingerprint": hex(&self.fingerprint),
            "expires_at": f.expires_at,
        })
    }
}

/// What an invitation gives to `setup` besides its parameters.
pub(crate) struct Given {
    /// The root certificate (PEM).
    pub root: Vec<u8>,
    pub token: EnrollmentToken,
}

/// `ostena agent invitation`: what the file says, as JSON, without its
/// token (the window of the Windows agent shows it before joining).
pub(crate) fn show(path: &Path) -> ExitCode {
    match Invitation::read(path) {
        Ok(invitation) => {
            let _ = writeln!(io::stdout(), "{}", invitation.summary());
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use ostena_crypto::pki::{RootAuthority, Validity};
    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::*;

    fn valid() -> Value {
        let root = RootAuthority::generate(
            "Root",
            Validity {
                not_before: 1_700_000_000,
                not_after: 4_000_000_000,
            },
        )
        .unwrap();
        // SECRET-EXPOSURE: a token drawn for this test.
        #[expect(clippy::disallowed_methods)]
        let token = String::from_utf8(
            EnrollmentToken::generate()
                .unwrap()
                .to_text()
                .expose_secret()
                .to_vec(),
        )
        .unwrap();
        json!({
            "ostena_invitation": 1,
            "gateway": "Site de Lyon",
            "core_address": "ostena.example.test:8443",
            "enrollment_address": "ostena.example.test:8444",
            "gateway_group": "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6",
            "serve": ["ssh", "vnc"],
            "reach": ["10.0.0.0/8"],
            "own_host": true,
            "root_certificate": root.certificate_pem(),
            "token": token,
            "expires_at": 1_800_000_000_u64,
        })
    }

    fn parse(value: &Value) -> Result<Invitation, String> {
        Invitation::parse(value.to_string().as_bytes())
    }

    #[test]
    fn fills_the_parameters_and_never_shows_the_token() {
        let value = valid();
        let invitation = parse(&value).unwrap();
        let summary = invitation.summary().to_string();
        assert!(summary.contains("Site de Lyon") && !summary.contains("ostena-enroll"));
        let mut args = SetupArgs::default();
        let given = invitation.apply(&mut args).unwrap();
        assert!(given.root.starts_with(b"-----BEGIN CERTIFICATE-----"));
        assert_eq!(args.serve.as_deref(), Some("ssh,vnc"));
        assert_eq!(args.reach.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(args.own_host.as_deref(), Some("yes"));
        assert_eq!(
            args.enrollment_address.as_deref(),
            Some("ostena.example.test:8444")
        );
        assert_eq!(args.root_fingerprint.unwrap().len(), 64);
    }

    #[test]
    fn another_parameter_beside_it_is_refused_but_a_fingerprint() {
        let mut args = SetupArgs {
            reach: Some("0.0.0.0/0".into()),
            ..SetupArgs::default()
        };
        let refused = parse(&valid()).unwrap().apply(&mut args).err().unwrap();
        assert!(refused.contains("AGT-E020"), "{refused}");
        let mut args = SetupArgs {
            root_fingerprint: Some("ab".repeat(32)),
            ..SetupArgs::default()
        };
        parse(&valid()).unwrap().apply(&mut args).unwrap();
        // The one given is the one `setup` checks.
        assert_eq!(args.root_fingerprint, Some("ab".repeat(32)));
    }

    #[test]
    fn anything_else_is_refused() {
        let with = |key: &str, v: Value| {
            let mut value = valid();
            value[key] = v;
            parse(&value).err().unwrap()
        };
        assert!(with("ostena_invitation", json!(2)).contains("version 2"));
        assert!(with("extra", json!(1)).contains("n'est pas une invitation"));
        // No value of the file in an error.
        let error = with("token", json!(["ostena-enroll-v1.secret"]));
        assert!(!error.contains("enroll-v1"), "{error}");
        with("root_certificate", json!("no"));
        assert!(Invitation::parse(&vec![b' '; 70_000]).is_err());
        let mut value = valid();
        value["token"] = json!("no token");
        let mut args = SetupArgs::default();
        assert!(parse(&value).unwrap().apply(&mut args).is_err());
    }

    proptest! {
        #[test]
        fn never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Invitation::parse(&bytes);
        }
    }
}
