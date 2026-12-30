use ostena_common::api::history::{
    ACCESS_AT_FORMAT, AccessAt, AccessQuestion, EntryAt, RequestAt, RuleAt,
};

use super::*;

/// A fresh directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ostena-login-{}-{name}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn response() -> LoginResponse {
    LoginResponse {
        protocol: 1,
        login_session: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
        user: "5a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d".into(),
        certificate: "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA x".into(),
        valid_after: 1_800_000_000,
        valid_before: 1_800_028_800,
        host_ca: "ecdsa-sha2-nistp256 AAAAE2Vj ostena-host-ca".into(),
        ssh_hosts: vec!["bastion.example".into(), "*.bastion.example".into()],
        ssh_port: 2222,
    }
}

#[test]
fn addresses() {
    assert_eq!(
        split_address("core.example").unwrap(),
        ("core.example".into(), DEFAULT_PORT)
    );
    assert_eq!(
        split_address("core.example:9000").unwrap(),
        ("core.example".into(), 9000)
    );
    assert_eq!(
        split_address("[2001:db8::1]:9000").unwrap(),
        ("2001:db8::1".into(), 9000)
    );
    assert_eq!(
        split_address("[2001:db8::1]").unwrap(),
        ("2001:db8::1".into(), DEFAULT_PORT)
    );
    for bad in [
        "",
        ":9000",
        "core:0",
        "core:x",
        "core:70000",
        "2001:db8::1",
        "[2001:db8::1",
        "[::1]x",
        "co re:1",
        "core\n:1",
    ] {
        assert!(split_address(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn settings_round_trip_through_toml() {
    let settings = Settings {
        cores: vec!["core.example:8445".into()],
        user: Some("jdupont".into()),
    };
    let back: Settings = toml::from_str(&settings.to_toml()).unwrap();
    assert_eq!(back, settings);
    // Quotes and backslashes survive.
    let odd = Settings {
        cores: vec!["a\"b\\c".into()],
        user: Some("x".into()),
    };
    // After a device login without --user: the core only.
    let core_only = Settings {
        cores: vec!["c:1".into()],
        user: None,
    };
    assert_eq!(
        toml::from_str::<Settings>(&core_only.to_toml()).unwrap(),
        core_only
    );
    assert_eq!(toml::from_str::<Settings>(&odd.to_toml()).unwrap(), odd);
    assert!(toml::from_str::<Settings>("core = \"a\"\nuser = \"b\"\nother = 1\n").is_err());
}

#[test]
fn a_list_of_cores_is_kept_in_order() {
    let listed = Settings {
        cores: vec!["a.example:8445".into(), "b.example".into()],
        user: Some("jdupont".into()),
    };
    let text = listed.to_toml();
    assert!(text.contains("cores = [\"a.example:8445\", \"b.example\"]\n"));
    assert_eq!(toml::from_str::<Settings>(&text).unwrap(), listed);
    // One address keeps the form older versions read.
    let one = Settings {
        cores: vec!["a.example".into()],
        user: None,
    };
    assert!(one.to_toml().ends_with("core = \"a.example\"\n"));
    for bad in [
        "user = \"x\"\n",
        "cores = []\n",
        "core = \"a\"\ncores = [\"b\"]\n",
        "cores = [\"a\", \"A:8445\"]\n",
        "cores = [\"a\", \"b:0\"]\n",
        "cores = [\"a\", \"b\", \"c\", \"d\", \"e\"]\n",
    ] {
        assert!(toml::from_str::<Settings>(bad).is_err(), "{bad}");
    }
    assert_eq!(parse_cores("a, b:1").unwrap(), ["a", "b:1"]);
    for bad in ["", "a,", ",a", "a,,b", "a,a:8445"] {
        assert!(parse_cores(bad).is_err(), "{bad:?}");
    }
}

proptest::proptest! {
    /// Whatever is typed: from 1 to 4 valid addresses, each once, and the
    /// file written gives them back in the same order.
    #[test]
    fn lists_of_cores(text in "[ab.:,\\[\\] 0-9]{0,40}") {
        if let Ok(cores) = parse_cores(&text) {
            proptest::prop_assert!((1..=MAX_CORES).contains(&cores.len()));
            for core in &cores {
                proptest::prop_assert!(split_address(core).is_ok());
            }
            let settings = Settings { cores, user: None };
            let back = toml::from_str::<Settings>(&settings.to_toml()).unwrap();
            proptest::prop_assert_eq!(back, settings);
        }
    }

    #[test]
    fn distinct_hosts_make_a_list(hosts in proptest::collection::btree_set("[a-z]{1,12}", 1..7)) {
        let hosts: Vec<String> = hosts.into_iter().collect();
        let read = parse_cores(&hosts.join(","));
        if hosts.len() <= MAX_CORES {
            proptest::prop_assert_eq!(read.unwrap(), hosts);
        } else {
            proptest::prop_assert!(read.is_err());
        }
    }
}

#[test]
fn ssh_fragment_and_known_hosts() {
    let dir = Path::new("/home/jdupont/.ostena");
    let text = ssh_config(dir, &response()).unwrap();
    assert!(text.contains("Host bastion.example *.bastion.example\n"));
    assert!(text.contains("    Port 2222\n"));
    // The paths as the platform joins them (OpenSSH for Windows reads
    // both separators), each quoted, one per line.
    for (option, name) in [("IdentityFile", KEY), ("UserKnownHostsFile", KNOWN_HOSTS)] {
        let path = dir.join(name);
        let line = format!("    {option} \"{}\"\n", path.display());
        assert!(text.contains(&line), "{line:?} absent : {text}");
    }
    #[cfg(unix)]
    {
        assert!(text.contains("    IdentityFile \"/home/jdupont/.ostena/id_ecdsa\"\n"));
        assert!(text.contains("    UserKnownHostsFile \"/home/jdupont/.ostena/known_hosts\"\n"));
    }
    assert!(text.contains("    StrictHostKeyChecking yes\n"));
    assert!(text.contains("    ForwardAgent no\n"));
    // The certificate is found next to the key (`id_ecdsa-cert.pub`).
    assert!(!text.contains("CertificateFile"), "{text}");
    assert_eq!(CERTIFICATE, format!("{KEY}-cert.pub"));
    assert!(text.contains("2027-01-15 16:00:00 UTC"), "{text}");
    assert_eq!(
        known_hosts(&response()),
        "@cert-authority [bastion.example]:2222,[*.bastion.example]:2222 \
         ecdsa-sha2-nistp256 AAAAE2Vj ostena-host-ca\n"
    );
    let mut on_22 = response();
    on_22.ssh_port = 22;
    assert!(known_hosts(&on_22).starts_with("@cert-authority bastion.example,*.bastion.example "));
}

#[test]
fn include_is_added_once_at_the_top() {
    let scratch = Scratch::new("include");
    let ssh = scratch.0.join("ssh");
    let dir = scratch.0.join("ostena");
    install_include_in(&ssh, &dir).unwrap();
    let line = include_line(&dir).unwrap();
    assert_eq!(
        fs::read_to_string(ssh.join("config")).unwrap(),
        format!("{line}\n")
    );

    fs::write(ssh.join("config"), "Host other\n    User me\n").unwrap();
    install_include_in(&ssh, &dir).unwrap();
    install_include_in(&ssh, &dir).unwrap();
    assert_eq!(
        fs::read_to_string(ssh.join("config")).unwrap(),
        format!("{line}\nHost other\n    User me\n")
    );
}

#[cfg(unix)]
#[test]
fn include_refuses_a_linked_config() {
    let scratch = Scratch::new("include-link");
    let ssh = scratch.0.join("ssh");
    let dir = scratch.0.join("ostena");
    fs::create_dir_all(&ssh).unwrap();
    let real = scratch.0.join("dotfiles-config");
    fs::write(&real, "Host other\n").unwrap();
    std::os::unix::fs::symlink(&real, ssh.join("config")).unwrap();
    let refused = install_include_in(&ssh, &dir).unwrap_err().to_string();
    assert!(refused.contains("lien symbolique"), "{refused}");
    assert!(refused.contains("Include "), "{refused}");
    // Neither the link nor its target changed.
    assert!(
        fs::symlink_metadata(ssh.join("config"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&real).unwrap(), "Host other\n");
}

#[test]
fn quoting_refuses_what_ssh_config_would_misread() {
    assert_eq!(
        quoted(Path::new("/home/jdupont/.ostena/id_ecdsa")).unwrap(),
        "\"/home/jdupont/.ostena/id_ecdsa\""
    );
    // A Windows path keeps its single backslashes.
    assert_eq!(
        quoted(Path::new(r"C:\Users\jdupont\.ostena\id_ecdsa")).unwrap(),
        r#""C:\Users\jdupont\.ostena\id_ecdsa""#
    );
    for bad in [
        "/home/a\"b/id",
        "/home/a\nb/id",
        "/home/a\tb/id",
        "/home/a\u{7f}b/id",
        r"\\server\share\id",
        r"C:\Users\it's\'id",
        r"C:\Users\dir\",
    ] {
        assert!(quoted(Path::new(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn refusals_carry_the_core_code() {
    let body = br#"{"protocol":1,"code":"AUTH-E001","message":"identifiants invalides"}"#;
    assert_eq!(
        refusal(StatusCode::UNAUTHORIZED, body),
        LoginError::Refused {
            code: "AUTH-E001".into(),
            message: "identifiants invalides".into(),
        }
    );
    assert!(matches!(
        refusal(StatusCode::BAD_GATEWAY, b"<html>"),
        LoginError::Response(_)
    ));
}

#[test]
fn first_login_needs_core_user_and_root() {
    let scratch = Scratch::new("usage");
    let options = Options {
        dir: Some(scratch.0.clone()),
        ..Options::default()
    };
    assert!(matches!(
        resolve(&options, &scratch.0),
        Err(LoginError::Usage(_))
    ));
    let options = Options {
        core: Some("core.example".into()),
        user: Some("jdupont".into()),
        ..options
    };
    // No root given, none pinned.
    assert!(matches!(
        resolve(&options, &scratch.0),
        Err(LoginError::Usage(_))
    ));
    let options = Options {
        user: Some("J Dupont".into()),
        ..options
    };
    assert!(matches!(
        resolve(&options, &scratch.0),
        Err(LoginError::Usage(_))
    ));
}

/// Against the login listener of the core, with a stub that issues real
/// certificates. The core runs on Linux only (ADR-0011).
#[cfg(target_os = "linux")]
mod against_the_listener {
    #![allow(clippy::unused_async_trait_impl, reason = "the stub does not await")]

    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use ostena_common::api::device::{
        DeviceAuthorizeRequest, DeviceAuthorizeResponse, DeviceTokenRequest,
    };
    use ostena_common::api::history::{AccessAtRequest, access_at_message};
    use ostena_common::api::login::{
        NameHmacRequest, NameHmacResponse, SshAccess, SshHostsRequest, SshHostsResponse,
        UserExportRequest,
    };
    use ostena_core::api::{ApiCode, ApiError, Authenticator, Limits, LoginListener};
    use ostena_crypto::p256::{Signature, SigningKey, VerifyingKey};
    use ostena_crypto::pki::{pem_certificate, testing::TestPki};
    use ostena_crypto::tls::ClientAuth;
    use ostena_ssh::cert::{Kind, PERMIT_PTY, Template};

    use super::*;

    const SESSION: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";
    const USER: &str = "5a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Good,
        OtherKey,
        OtherDates,
    }

    struct Stub {
        user_ca: SigningKey,
        host_ca: String,
        mode: Mutex<Mode>,
        logged_out: Mutex<Vec<String>>,
        public: Mutex<Option<VerifyingKey>>,
        device: Mutex<Option<([u8; 65], u32)>>,
    }

    impl Stub {
        fn issue(&self, bytes: &[u8; 65], ttl_secs: Option<u64>) -> LoginResponse {
            let mode = *self.mode.lock().unwrap();
            let public = if mode == Mode::OtherKey {
                SigningKey::generate().unwrap().0.verifying_key()
            } else {
                VerifyingKey::from_bytes(bytes).unwrap()
            };
            *self.public.lock().unwrap() = Some(public);
            let valid_after = unix_now() - 60;
            let ttl = ttl_secs.unwrap_or(login::MAX_SESSION_SECS);
            let valid_before = valid_after + ttl;
            let blob = cert::issue(
                &Template {
                    kind: Kind::User,
                    public,
                    serial: 1,
                    key_id: SESSION.into(),
                    principals: vec![USER.into()],
                    valid_after,
                    valid_before,
                    critical_options: vec![],
                    extensions: vec![(PERMIT_PTY.into(), vec![])],
                },
                &self.user_ca,
            )
            .unwrap();
            LoginResponse {
                protocol: 1,
                login_session: SESSION.into(),
                user: USER.into(),
                certificate: format!(
                    "ecdsa-sha2-nistp256-cert-v01@openssh.com {} {SESSION}",
                    STANDARD.encode(blob)
                ),
                valid_after,
                // The answer and the certificate disagree.
                valid_before: if mode == Mode::OtherDates {
                    valid_before - 60
                } else {
                    valid_before
                },
                host_ca: self.host_ca.clone(),
                ssh_hosts: vec!["bastion.test".into()],
                ssh_port: 2222,
            }
        }
    }

    impl Authenticator for Stub {
        async fn login(
            &self,
            request: LoginRequest,
            _peer: SocketAddr,
        ) -> Result<LoginResponse, ApiError> {
            // SECRET-EXPOSURE: test stub compares the password and the code.
            #[expect(clippy::disallowed_methods)]
            let good = request.password.expose_secret() == "good"
                && request.totp.expose_secret() == "123456";
            if request.username != "jdupont" || !good {
                return Err(ApiError::invalid_credentials());
            }
            let bytes: [u8; 65] = URL_SAFE_NO_PAD
                .decode(&request.p256_public)
                .unwrap()
                .try_into()
                .unwrap();
            Ok(self.issue(&bytes, request.ttl_secs))
        }

        async fn device_authorize(
            &self,
            request: DeviceAuthorizeRequest,
            _peer: SocketAddr,
        ) -> Result<DeviceAuthorizeResponse, ApiError> {
            let bytes: [u8; 65] = URL_SAFE_NO_PAD
                .decode(&request.p256_public)
                .unwrap()
                .try_into()
                .unwrap();
            *self.device.lock().unwrap() = Some((bytes, 0));
            Ok(DeviceAuthorizeResponse {
                protocol: 1,
                device_code: secret(&"d".repeat(43)),
                user_code: "BCDF-GHJK".into(),
                verification_uri: "https://portal.test/".into(),
                expires_in: 60,
                interval: 1,
            })
        }

        async fn device_token(
            &self,
            request: DeviceTokenRequest,
            _peer: SocketAddr,
        ) -> Result<LoginResponse, ApiError> {
            // SECRET-EXPOSURE: test stub compares the device code.
            #[expect(clippy::disallowed_methods)]
            let known = request.device_code.expose_secret() == "d".repeat(43);
            let mut device = self.device.lock().unwrap();
            let Some((bytes, polls)) = device.as_mut().filter(|_| known) else {
                return Err(ApiError::new(ApiCode::DeviceExpired, "inconnu"));
            };
            *polls += 1;
            match *polls {
                1 => Err(ApiError::new(ApiCode::DevicePending, "en attente")),
                2 => Err(ApiError::new(ApiCode::DeviceSlowDown, "trop tôt")),
                3 => Ok(self.issue(bytes, None)),
                _ => Err(ApiError::new(ApiCode::DeviceExpired, "consommé")),
            }
        }

        async fn logout(&self, request: LogoutRequest, _peer: SocketAddr) -> Result<(), ApiError> {
            let public = self.public.lock().unwrap().unwrap();
            let signature: [u8; 64] = URL_SAFE_NO_PAD
                .decode(&request.signature)
                .unwrap()
                .try_into()
                .unwrap();
            public
                .verify(
                    &login::logout_message(&request.login_session, request.issued_at),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ApiError::invalid_credentials())?;
            self.logged_out.lock().unwrap().push(request.login_session);
            Ok(())
        }

        async fn ssh_hosts(
            &self,
            request: SshHostsRequest,
            _peer: SocketAddr,
        ) -> Result<SshHostsResponse, ApiError> {
            let public = self.public.lock().unwrap().unwrap();
            let signature: [u8; 64] = URL_SAFE_NO_PAD
                .decode(&request.signature)
                .unwrap()
                .try_into()
                .unwrap();
            // Signed for a listing, not for a logout.
            public
                .verify(
                    &login::ssh_hosts_message(&request.login_session, request.issued_at),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ApiError::invalid_credentials())?;
            let access = |resource: &str, account: &str| SshAccess {
                resource: resource.into(),
                account: account.into(),
                host: "bastion.test".into(),
                valid_until: 1_900_000_000,
            };
            Ok(SshHostsResponse {
                protocol: login::PROTOCOL,
                ssh_port: 2222,
                accesses: vec![
                    access("db01", "DOM\\svc ops"),
                    access("db01", "postgres"),
                    access("srv-lab01", "root"),
                ],
            })
        }

        async fn name_hmac(
            &self,
            request: NameHmacRequest,
            _peer: SocketAddr,
        ) -> Result<NameHmacResponse, ApiError> {
            let public = self.public.lock().unwrap().unwrap();
            let signature: [u8; 64] = URL_SAFE_NO_PAD
                .decode(&request.signature)
                .unwrap()
                .try_into()
                .unwrap();
            // The name is signed, under its own domain.
            public
                .verify(
                    &login::name_hmac_message(
                        &request.login_session,
                        request.issued_at,
                        &request.name,
                    ),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ApiError::invalid_credentials())?;
            Ok(NameHmacResponse {
                protocol: login::PROTOCOL,
                name_hmac: "ab".repeat(32),
                kid: "cd".repeat(8),
                length: request.name.len() as u64,
            })
        }

        async fn access_at(
            &self,
            request: AccessAtRequest,
            _peer: SocketAddr,
        ) -> Result<Vec<u8>, ApiError> {
            let public = self.public.lock().unwrap().unwrap();
            let signature: [u8; 64] = URL_SAFE_NO_PAD
                .decode(&request.signature)
                .unwrap()
                .try_into()
                .unwrap();
            // Every field of the question is signed, under its own domain.
            public
                .verify(
                    &access_at_message(
                        &request.login_session,
                        request.issued_at,
                        &request.question,
                    ),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ApiError::invalid_credentials())?;
            let mut question = request.question;
            if question.user.as_deref() == Some("nobody") {
                return Err(ApiError::new(ApiCode::UnknownPerson, "personne"));
            }
            // The answer of another question.
            if question.user.as_deref() == Some("other") {
                question.at += 1;
            }
            Ok(serde_json::to_vec(&answer_at(question)).unwrap())
        }

        async fn user_export(
            &self,
            request: UserExportRequest,
            _peer: SocketAddr,
        ) -> Result<Vec<u8>, ApiError> {
            let public = self.public.lock().unwrap().unwrap();
            let signature: [u8; 64] = URL_SAFE_NO_PAD
                .decode(&request.signature)
                .unwrap()
                .try_into()
                .unwrap();
            // The name and the range are signed, under their own domain.
            public
                .verify(
                    &login::user_export_message(
                        &request.login_session,
                        request.issued_at,
                        request.since,
                        &request.name,
                    ),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ApiError::invalid_credentials())?;
            if request.name == "nobody" {
                return Err(ApiError::new(
                    ApiCode::UnknownPerson,
                    "aucun compte de ce nom",
                ));
            }
            if request.name == "other" {
                return Ok(b"{\"format\":\"other\"}".to_vec());
            }
            Ok(format!(
                "{{\"format\":\"ostena-user-export/1\",\"name\":\"{}\",\"since\":{}}}",
                request.name,
                request.since.unwrap_or(0)
            )
            .into_bytes())
        }
    }

    struct Fixture {
        scratch: Scratch,
        pki: TestPki,
        listener: LoginListener,
        stub: Arc<Stub>,
    }

    impl Fixture {
        async fn start(name: &str) -> Self {
            let scratch = Scratch::new(name);
            let pki = TestPki::new("login").unwrap();
            let server = pki.server(&["127.0.0.1"]).unwrap();
            let config = tls::server_config(&server, ClientAuth::None, &[b"http/1.1"]).unwrap();
            let host_ca = ostena_ssh::keys::generate("ostena-host-ca").unwrap().public;
            let stub = Arc::new(Stub {
                user_ca: SigningKey::generate().unwrap().0,
                host_ca,
                mode: Mutex::new(Mode::Good),
                logged_out: Mutex::new(Vec::new()),
                public: Mutex::new(None),
                device: Mutex::new(None),
            });
            let listener = LoginListener::bind(
                "127.0.0.1:0".parse().unwrap(),
                config,
                Limits::default(),
                stub.clone(),
            )
            .await
            .unwrap();
            fs::write(
                scratch.0.join("given-root.pem"),
                pem_certificate(pki.root_anchor().certificate()),
            )
            .unwrap();
            Self {
                scratch,
                pki,
                listener,
                stub,
            }
        }

        fn dir(&self) -> PathBuf {
            self.scratch.0.join("ostena")
        }

        fn options(&self) -> Options {
            Options {
                core: Some(self.listener.local_addr().to_string()),
                root: Some(self.scratch.0.join("given-root.pem")),
                user: Some("jdupont".into()),
                hours: None,
                dir: Some(self.dir()),
                replace_root: false,
                install_include: false,
                factors: Factors::Prompt,
            }
        }
    }

    fn secret(text: &str) -> SecretString {
        SecretString::from(text.to_owned())
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// An address that only counts who connects to it.
    async fn watched() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (address, seen)
    }

    /// An address nobody listens on.
    async fn closed() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().to_string()
    }

    fn with_cores(f: &Fixture, cores: &[&str]) -> Options {
        Options {
            core: Some(cores.join(",")),
            ..f.options()
        }
    }

    #[test]
    fn the_next_core_is_tried_when_the_first_is_away() {
        runtime().block_on(async {
            let f = Fixture::start("away").await;
            // Another product answers at the second address: its certificate
            // is refused before anything is sent.
            let stranger = Fixture::start("away-stranger").await;
            let own = f.listener.local_addr().to_string();
            let other = stranger.listener.local_addr().to_string();
            let away = closed().await;
            let options = with_cores(&f, &[&away, &other, &own]);
            login_with(&options, secret("good"), secret("123456"))
                .await
                .unwrap();
            assert!(stranger.stub.public.lock().unwrap().is_none());
            // The list is remembered: the logout follows it.
            let saved = read_settings(&f.dir()).unwrap().unwrap();
            assert_eq!(saved.cores, [away.as_str(), &other, &own]);
            logout_in(&f.dir()).await.unwrap();

            // Nobody answers: every address is named.
            let error = login_with(
                &with_cores(&f, &[&away, &other]),
                secret("good"),
                secret("123456"),
            )
            .await
            .unwrap_err();
            let text = error.to_string();
            assert!(text.contains("LOGIN-E001"), "{text}");
            assert!(text.contains(&away) && text.contains(&other), "{text}");
        });
    }

    #[test]
    fn a_refusal_is_never_replayed() {
        runtime().block_on(async {
            let f = Fixture::start("final").await;
            let (next, seen) = watched().await;
            let own = f.listener.local_addr().to_string();
            let options = with_cores(&f, &[&own, &next]);
            let error = login_with(&options, secret("bad"), secret("123456"))
                .await
                .unwrap_err();
            assert!(matches!(error, LoginError::Refused { code, .. } if code == "AUTH-E001"));

            // Nor is a request whose answer was lost: it may have been
            // carried out.
            let server = f.pki.server(&["127.0.0.1"]).unwrap();
            let config = tls::server_config(&server, ClientAuth::None, &[b"http/1.1"]).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let lossy = listener.local_addr().unwrap().to_string();
            let reads = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut start = [0u8; 16];
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut start)
                    .await
                    .unwrap();
                start
            });
            let options = with_cores(&f, &[&lossy, &next]);
            let error = login_with(&options, secret("good"), secret("123456"))
                .await
                .unwrap_err();
            assert!(matches!(error, LoginError::Unreachable(_)), "{error}");
            assert!(reads.await.unwrap().starts_with(b"POST "));
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn a_device_login_follows_the_core_that_answered() {
        runtime().block_on(async {
            let f = Fixture::start("device-pair").await;
            let own = f.listener.local_addr().to_string();
            let options = Options {
                factors: Factors::Device,
                ..with_cores(&f, &[&closed().await, &own])
            };
            device_with(&options, |_| {}).await.unwrap();
        });
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn login_writes_private_files_then_logout_deletes_the_key() {
        runtime().block_on(async {
            let f = Fixture::start("full").await;
            let summary = login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            assert_eq!(summary.login_session, SESSION);
            assert_eq!(summary.ssh_hosts, ["bastion.test"]);
            let dir = f.dir();
            assert_eq!(mode_of(&dir), 0o700);
            for name in [
                CONFIG,
                ROOT,
                KEY,
                PUBLIC,
                CERTIFICATE,
                KNOWN_HOSTS,
                SSH_CONFIG,
            ] {
                assert_eq!(mode_of(&dir.join(name)), 0o600, "{name}");
            }
            // No temporary file left behind.
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 7);

            // The key on disk is the certified one.
            let (key, _) =
                ostena_ssh::keys::decode(&SecretBytes::from(fs::read(dir.join(KEY)).unwrap()))
                    .unwrap();
            let line = fs::read_to_string(dir.join(CERTIFICATE)).unwrap();
            let blob = STANDARD.decode(line.split(' ').nth(1).unwrap()).unwrap();
            assert_eq!(cert::parse(&blob).unwrap().public, key.verifying_key());
            assert!(
                fs::read_to_string(dir.join(KNOWN_HOSTS))
                    .unwrap()
                    .starts_with("@cert-authority [bastion.test]:2222 ecdsa-sha2-nistp256 ")
            );
            let settings = read_settings(&dir).unwrap().unwrap();
            assert_eq!(settings.user.as_deref(), Some("jdupont"));

            // A second login reuses the settings and the pinned root.
            let again = Options {
                core: None,
                root: None,
                user: None,
                ..f.options()
            };
            login_with(&again, secret("good"), secret("123456"))
                .await
                .unwrap();

            assert_eq!(logout_in(&dir).await.unwrap(), SESSION);
            assert_eq!(*f.stub.logged_out.lock().unwrap(), [SESSION]);
            for name in [KEY, PUBLIC, CERTIFICATE] {
                assert!(!dir.join(name).exists(), "{name}");
            }
            assert!(dir.join(ROOT).exists() && dir.join(CONFIG).exists());
            // Nothing left to close.
            assert!(matches!(logout_in(&dir).await, Err(LoginError::Files(_))));
            f.listener.close();
        });
    }

    /// An OpenSSH tool on the path; with `OSTENA_REQUIRE_OPENSSH=1` (CI) its
    /// absence fails the test.
    fn openssh(tool: &str) -> Option<std::process::Command> {
        let found = std::process::Command::new(tool).arg("-V").output().is_ok();
        if !found {
            assert!(
                std::env::var("OSTENA_REQUIRE_OPENSSH").as_deref() != Ok("1"),
                "{tool} introuvable alors que OSTENA_REQUIRE_OPENSSH=1"
            );
            eprintln!("{tool} introuvable : test sauté");
        }
        found.then(|| std::process::Command::new(tool))
    }

    fn stdout(command: &mut std::process::Command) -> String {
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// OpenSSH reads the key, the certificate and the fragment as written.
    #[test]
    fn openssh_reads_the_files() {
        let (Some(mut keygen), Some(mut ssh)) = (openssh("ssh-keygen"), openssh("ssh")) else {
            return;
        };
        runtime().block_on(async {
            let f = Fixture::start("openssh").await;
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            let dir = f.dir();

            let shown = stdout(keygen.arg("-L").arg("-f").arg(dir.join(CERTIFICATE)));
            assert!(shown.contains("user certificate"), "{shown}");
            assert!(shown.contains(&format!("Key ID: \"{SESSION}\"")), "{shown}");
            assert!(shown.contains(USER), "{shown}");
            assert!(shown.contains("permit-pty"), "{shown}");
            assert!(!shown.contains("permit-agent-forwarding"), "{shown}");

            let public = stdout(
                std::process::Command::new("ssh-keygen")
                    .arg("-y")
                    .arg("-f")
                    .arg(dir.join(KEY)),
            );
            let written = fs::read_to_string(dir.join(PUBLIC)).unwrap();
            assert_eq!(
                public.split(' ').take(2).collect::<Vec<_>>(),
                written.split(' ').take(2).collect::<Vec<_>>()
            );

            let config = stdout(
                ssh.arg("-G")
                    .arg("-F")
                    .arg(dir.join(SSH_CONFIG))
                    .arg("compte@srv@bastion.test"),
            );
            for line in [
                "port 2222",
                "identitiesonly yes",
                "stricthostkeychecking true",
                "forwardagent no",
                "clearallforwardings yes",
                "ciphers aes256-gcm@openssh.com",
                "kexalgorithms ecdh-sha2-nistp256",
            ] {
                assert!(config.lines().any(|l| l == line), "{line}\n{config}");
            }
            // No explicit certificate: OpenSSH pairs `id_ecdsa-cert.pub`
            // with `id_ecdsa` (see `ssh_config`).
            assert!(
                !config.lines().any(|l| l.starts_with("certificatefile ")),
                "{config}"
            );
            let key = dir.join(KEY);
            assert!(
                config
                    .lines()
                    .any(|l| l == format!("identityfile {}", key.display())),
                "{config}"
            );
            f.listener.close();
        });
    }

    /// `ostena config ssh` writes the aliases, OpenSSH resolves them to
    /// the bastion with the account and the options of the session, and
    /// `ostena logout` removes them.
    #[test]
    fn config_ssh_writes_aliases_that_openssh_resolves() {
        runtime().block_on(async {
            let f = Fixture::start("aliases").await;
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            let dir = f.dir();
            let written = hosts::config_ssh_in(&dir).await.unwrap();
            assert_eq!(written.written, 2);
            assert_eq!(written.skipped, ["DOM\\svc ops@db01"]);
            #[cfg(unix)]
            assert_eq!(mode_of(&dir.join(SSH_HOSTS)), 0o600);
            let text = fs::read_to_string(dir.join(SSH_HOSTS)).unwrap();
            // The only account of a resource gets the resource as alias too;
            // an account among several gets only `account.resource`.
            assert!(text.contains("Host srv-lab01 root.srv-lab01\n"), "{text}");
            assert!(text.contains("Host postgres.db01\n"), "{text}");
            assert!(!text.contains("Host db01"), "{text}");
            assert!(!text.contains("svc"), "{text}");
            if let Some(mut ssh) = openssh("ssh") {
                let config = stdout(
                    ssh.arg("-G")
                        .arg("-F")
                        .arg(dir.join(SSH_CONFIG))
                        .arg("srv-lab01"),
                );
                for line in [
                    "hostname bastion.test",
                    "user root@srv-lab01",
                    "port 2222",
                    "stricthostkeychecking true",
                    "forwardagent no",
                    "kexalgorithms ecdh-sha2-nistp256",
                ] {
                    assert!(config.lines().any(|l| l == line), "{line}\n{config}");
                }
                let known = dir.join(KNOWN_HOSTS);
                assert!(
                    config
                        .lines()
                        .any(|l| l == format!("userknownhostsfile {}", known.display())),
                    "{config}"
                );
            }
            logout_in(&dir).await.unwrap();
            assert!(!dir.join(SSH_HOSTS).exists());
            // No session, no listing.
            assert!(hosts::config_ssh_in(&dir).await.is_err());
            f.listener.close();
        });
    }

    #[test]
    fn refusal_writes_nothing() {
        runtime().block_on(async {
            let f = Fixture::start("refused").await;
            let error = login_with(&f.options(), secret("bad"), secret("123456"))
                .await
                .unwrap_err();
            assert!(
                matches!(&error, LoginError::Refused { code, .. } if code == "AUTH-E001"),
                "{error}"
            );
            assert!(!f.dir().exists());
            let error = login_with(
                &Options {
                    hours: Some(9),
                    ..f.options()
                },
                secret("good"),
                secret("123456"),
            )
            .await
            .unwrap_err();
            assert!(matches!(error, LoginError::Usage(_)));
            f.listener.close();
        });
    }

    #[test]
    fn a_certificate_that_does_not_match_is_refused() {
        runtime().block_on(async {
            let f = Fixture::start("mismatch").await;
            for mode in [Mode::OtherKey, Mode::OtherDates] {
                *f.stub.mode.lock().unwrap() = mode;
                let error = login_with(&f.options(), secret("good"), secret("123456"))
                    .await
                    .unwrap_err();
                assert!(matches!(error, LoginError::Certificate(_)), "{error}");
                assert!(!f.dir().join(KEY).exists());
            }
            f.listener.close();
        });
    }

    #[test]
    fn the_pinned_root_is_kept() {
        runtime().block_on(async {
            let f = Fixture::start("root").await;
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            let pinned = fs::read(f.dir().join(ROOT)).unwrap();

            // Another root given: refused without --replace-root.
            let other = TestPki::new("other").unwrap();
            let other_path = f.scratch.0.join("other-root.pem");
            fs::write(
                &other_path,
                pem_certificate(other.root_anchor().certificate()),
            )
            .unwrap();
            let options = Options {
                root: Some(other_path),
                ..f.options()
            };
            let error = login_with(&options, secret("good"), secret("123456"))
                .await
                .unwrap_err();
            assert!(matches!(error, LoginError::RootChanged(_)), "{error}");
            assert_eq!(fs::read(f.dir().join(ROOT)).unwrap(), pinned);

            // With --replace-root, the core certificate no longer matches.
            let error = login_with(
                &Options {
                    replace_root: true,
                    ..options
                },
                secret("good"),
                secret("123456"),
            )
            .await
            .unwrap_err();
            assert!(matches!(error, LoginError::Unreachable(_)), "{error}");
            assert_eq!(fs::read(f.dir().join(ROOT)).unwrap(), pinned);
            drop(f.pki);
            f.listener.close();
        });
    }

    #[test]
    fn a_device_login_waits_for_the_portal() {
        let rt = runtime();
        rt.block_on(async {
            let f = Fixture::start("device").await;
            let options = Options {
                user: None,
                factors: Factors::Device,
                ..f.options()
            };
            let mut shown = None;
            let summary = device_with(&options, |p| shown = Some(p.clone()))
                .await
                .unwrap();
            let shown = shown.unwrap();
            assert_eq!(shown.user_code, "BCDF-GHJK");
            assert_eq!(shown.verification_uri, "https://portal.test/");
            // The fingerprint shown is the one of the certified key.
            let dir = f.dir();
            let (key, _) =
                ostena_ssh::keys::decode(&SecretBytes::from(fs::read(dir.join(KEY)).unwrap()))
                    .unwrap();
            assert_eq!(
                shown.fingerprint,
                ostena_ssh::keys::fingerprint(&key.verifying_key())
            );
            assert_eq!(summary.login_session, SESSION);
            // Pending, slow_down, then the certificate: three polls.
            assert_eq!(f.stub.device.lock().unwrap().unwrap().1, 3);
            let settings = read_settings(&dir).unwrap().unwrap();
            assert_eq!(settings.user, None);
        });
    }

    #[test]
    fn audit_hmac_signs_the_name_with_the_session_key() {
        runtime().block_on(async {
            let f = Fixture::start("name-hmac").await;
            // No session yet.
            assert!(matches!(
                name_hmac::name_hmac_in(&f.dir(), "jdupont").await,
                Err(LoginError::Usage(_))
            ));
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            // Put in lower case, as ostena login sends it.
            let answer = name_hmac::name_hmac_in(&f.dir(), " CORP/JDupont\n")
                .await
                .unwrap();
            assert_eq!(answer.length, "corp/jdupont".len() as u64);
            assert_eq!(answer.kid, "cd".repeat(8));
            // A name no refusal can hold is refused before any request.
            assert!(matches!(
                name_hmac::name_hmac_in(&f.dir(), "a b").await,
                Err(LoginError::Usage(_))
            ));
        });
    }

    #[test]
    fn audit_access_at_signs_its_question_and_reads_its_answer() {
        runtime().block_on(async {
            let f = Fixture::start("access-at").await;
            let question = |user: &str| AccessQuestion {
                at: 1_700_000_000,
                user: Some(user.into()),
                resource: Some("srv-1".into()),
                account: Some("root".into()),
                refused: true,
            };
            assert!(matches!(
                access_at::access_at_in(&f.dir(), question("jdupont")).await,
                Err(LoginError::Usage(_))
            ));
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            let (document, answer) = access_at::access_at_in(&f.dir(), question("jdupont"))
                .await
                .unwrap();
            assert_eq!(answer.question, question("jdupont"));
            assert_eq!(
                serde_json::from_slice::<AccessAt>(&document).unwrap(),
                answer
            );
            assert!(matches!(
                access_at::access_at_in(&f.dir(), question("nobody")).await,
                Err(LoginError::Refused { code, .. }) if code == "AUTH-E012"
            ));
            assert!(matches!(
                access_at::access_at_in(&f.dir(), question("other")).await,
                Err(LoginError::Response(_))
            ));
            // Refused before any request.
            assert!(matches!(
                access_at::access_at_in(&f.dir(), question("a b")).await,
                Err(LoginError::Usage(_))
            ));
        });
    }

    #[test]
    fn audit_user_export_signs_and_writes_a_private_file() {
        runtime().block_on(async {
            let f = Fixture::start("user-export").await;
            assert!(matches!(
                user_export::user_export_in(&f.dir(), "jdupont", None).await,
                Err(LoginError::Usage(_))
            ));
            login_with(&f.options(), secret("good"), secret("123456"))
                .await
                .unwrap();
            let document = user_export::user_export_in(&f.dir(), " Corp/JDupont", Some(86_400))
                .await
                .unwrap();
            let doc: serde_json::Value = serde_json::from_slice(&document).unwrap();
            assert_eq!(doc["name"], "corp/jdupont");
            assert_eq!(doc["since"], 86_400);
            // The refusal of the core, with its code.
            assert!(matches!(
                user_export::user_export_in(&f.dir(), "nobody", None).await,
                Err(LoginError::Refused { code, .. }) if code == "AUTH-E012"
            ));
            // Another document is not written.
            assert!(matches!(
                user_export::user_export_in(&f.dir(), "other", None).await,
                Err(LoginError::Response(_))
            ));
            let out = f.dir().join("bob.json");
            let written = user_export::write_document(&out, &document).unwrap();
            assert_eq!(fs::read(&out).unwrap(), document);
            assert_eq!(written.size, document.len());
            assert_eq!(written.sha256.len(), 64);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            // Never overwritten.
            assert!(user_export::write_document(&out, b"{}").is_err());
        });
    }
}

/// An answer to `question`: one access given by an approval, one refused.
fn answer_at(question: AccessQuestion) -> AccessAt {
    let entry = |allowed: bool| EntryAt {
        user_id: "u".into(),
        user: "jdupont".into(),
        resource: "srv-1".into(),
        account: "root".into(),
        protocol: if allowed { "ssh" } else { "rdp" }.into(),
        allowed,
        code: (!allowed).then(|| "POL-E002".into()),
        rule: Some("r-1".into()),
        functions: if allowed {
            vec!["shell".into()]
        } else {
            Vec::new()
        },
        max_session_secs: allowed.then_some(3600),
        max_file_mib: None,
        window_until: allowed.then_some(1_700_003_600),
        restricted_by: None,
        approvals_required: 1,
        ticket_required: false,
    };
    AccessAt {
        format: ACCESS_AT_FORMAT.into(),
        generated_at: 1_700_100_000,
        question,
        known_since: 1_600_000_000,
        known: true,
        erased_since: None,
        user: None,
        resource: None,
        entries: vec![entry(true), entry(false)],
        total: 2,
        truncated: false,
        rules: [(
            "r-1".to_owned(),
            RuleAt {
                kind: "rule".into(),
                subject: "user:jdupont".into(),
                target: "root@srv-1".into(),
                effect: "allow".into(),
                valid_from: 1_699_999_000,
                valid_until: Some(1_700_003_600),
                schedule: None,
                network: None,
                created_by: "adurand".into(),
                revoked_at: None,
                request: Some(RequestAt {
                    id: "q-1".into(),
                    approvers: vec!["adurand".into()],
                }),
                emergency: None,
            },
        )]
        .into(),
    }
}

#[test]
fn the_text_of_an_answer_never_passes_unknown_for_nobody() {
    let question = AccessQuestion {
        at: 1_700_000_000,
        user: Some("jdupont".into()),
        resource: None,
        account: None,
        refused: true,
    };
    let mut answer = answer_at(question);
    let text = access_at::text(&answer);
    assert!(
        text.contains(
            "jdupont\troot@srv-1\tssh\tautorisé\tfonctions shell\tsession 3600 s\tfenêtre \
             jusqu'au 2023-11-14 23:13:20 UTC\trègle r-1\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("\trdp\trefusé POL-E002\trègle r-1\n"),
        "{text}"
    );
    assert!(text.contains("demande q-1 approuvée par adurand"), "{text}");
    assert!(text.contains("total\t2 accès\n"), "{text}");
    answer.erased_since = Some(1_700_050_000);
    answer.truncated = true;
    let text = access_at::text(&answer);
    assert!(text.contains("des personnes peuvent manquer"), "{text}");
    assert!(text.contains("les 2 premiers seulement"), "{text}");
    answer.known = false;
    let text = access_at::text(&answer);
    assert!(text.contains("historique inconnu avant le"), "{text}");
    assert!(!text.contains("total"), "{text}");
}

#[test]
fn instants_need_their_offset() {
    for (text, expected) in [
        ("1970-01-01T00:00Z", 0),
        ("2023-11-14T22:13:20Z", 1_700_000_000),
        ("2023-11-14T23:13:20+01:00", 1_700_000_000),
        ("2023-11-14 17:43:20-04:30", 1_700_000_000),
        ("1700000000", 1_700_000_000),
    ] {
        assert_eq!(access_at::instant_of(text).unwrap(), expected, "{text}");
    }
    for bad in [
        "",
        "2023-11-14",
        "2023-11-14T22:13",
        "2023-11-14T22Z",
        "2023-11-14T24:00Z",
        "2023-11-14T22:60Z",
        "2023-11-14T22:13:20:00Z",
        "2023-11-14T22:13+1:00",
        "2023-11-14T22:13+0100",
        "2023-02-29T22:13Z",
        "1970-01-01T00:00+01:00",
        "1700000000T00:00Z",
        "2023-11-14T22:13é+01:00",
    ] {
        assert!(access_at::instant_of(bad).is_err(), "{bad}");
    }
}

#[test]
fn since_dates_are_utc_midnights() {
    assert_eq!(user_export::since_of("1970-01-01").unwrap(), 0);
    assert_eq!(user_export::since_of("2000-03-01").unwrap(), 951_868_800);
    assert_eq!(user_export::since_of("2024-02-29").unwrap(), 1_709_164_800);
    assert_eq!(user_export::since_of("1700000000").unwrap(), 1_700_000_000);
    for bad in [
        "",
        "2023-02-29",
        "2024-13-01",
        "2024-1-01",
        "1969-12-31",
        "x",
        "2024-00-10",
    ] {
        assert!(user_export::since_of(bad).is_err(), "{bad}");
    }
}
