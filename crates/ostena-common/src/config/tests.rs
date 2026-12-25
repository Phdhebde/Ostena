use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use proptest::sample::select;

use super::validation::{Host, is_local_address, parse_host_port};
use super::*;

fn parse(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

fn production_codes(config: &Config) -> Vec<Code> {
    config
        .validate_for_production()
        .err()
        .map(|v| v.codes())
        .unwrap_or_default()
}

fn has(config: &Config, code: Code) -> bool {
    production_codes(config).contains(&code)
}

// ---------------------------------------------------------------- parsing

#[test]
fn empty_file_gives_safe_defaults() {
    let config = parse("");
    assert_eq!(config, Config::default());
    assert_eq!(config.mode, Mode::Production);
    assert_eq!(
        config.ssh.host_key_verification,
        HostKeyVerification::Strict
    );
    assert_eq!(
        config.rdp.certificate_validation,
        CertificateValidation::Pinned
    );
    assert!(!config.rdp.ntlm_fallback);
    assert_eq!(config.grant.signature_algorithm, "ecdsa-p256-sha256");
    assert_eq!(config.logging.outputs, vec![Output::Stdout {}]);
    assert!(config.validate_for_production().is_ok());
}

#[test]
fn full_example_parses() {
    let config = parse(
        r#"
        mode = "development"
        [ssh]
        host_key_verification = "accept-new"
        [rdp]
        certificate_validation = "pki"
        pki_ca_bundle = "/etc/ostena/rdp-ca.pem"
        password_delegation = true
        ntlm_fallback = false
        [grant]
        signature_algorithm = "ecdsa-p256-sha256"
        [logging]
        level = "debug"
        [[logging.outputs]]
        kind = "file"
        path = "/var/log/ostena/ostena.json"
        [[audit.outputs]]
        kind = "syslog"
        address = "siem.example:6514"
        [[audit.outputs]]
        kind = "syslog"
        address = "siem2.example:6514"
        format = "cef"
        [[audit.outputs]]
        kind = "syslog-unix"
        path = "/dev/log"
        "#,
    );
    assert_eq!(config.mode, Mode::Development);
    assert_eq!(config.logging.level, LogLevel::Debug);
    assert_eq!(
        config.audit.outputs[0],
        Output::Syslog {
            address: "siem.example:6514".to_owned(),
            transport: Transport::Tls,
            tls: None,
            format: SyslogFormat::Ocsf,
        }
    );
    assert!(matches!(
        &config.audit.outputs[1],
        Output::Syslog {
            format: SyslogFormat::Cef,
            ..
        }
    ));
    assert!(config.validate().is_ok());
    assert!(
        Config::from_toml_str(
            "[[audit.outputs]]\nkind = \"syslog\"\naddress = \"a:1\"\nformat = \"leef\""
        )
        .is_err()
    );
}

#[test]
fn unknown_fields_are_rejected_everywhere() {
    for text in [
        "unknown = 1",
        "[ssh]\nunknown = 1",
        "[rdp]\nunknown = 1",
        "[grant]\nunknown = 1",
        "[logging]\nunknown = 1",
        "[audit]\nunknown = 1",
        "[unknown]",
        "[[logging.outputs]]\nkind = \"stdout\"\nunknown = 1",
        "[[audit.outputs]]\nkind = \"syslog\"\naddress = \"a:1\"\nunknown = 1",
    ] {
        let err = Config::from_toml_str(text).unwrap_err();
        assert_eq!(err.codes(), vec![Code::Parse], "accepted: {text}");
    }
}

#[test]
fn host_key_verification_cannot_be_disabled() {
    let err = Config::from_toml_str("[ssh]\nhost_key_verification = \"off\"").unwrap_err();
    assert_eq!(err.codes(), vec![Code::Parse]);
}

#[test]
fn parse_error_message_is_french_and_coded() {
    let err = Config::from_toml_str("mode = 3").unwrap_err();
    assert!(
        err.to_string()
            .starts_with("[CFG-E002] fichier de configuration invalide")
    );
}

// ---------------------------------------------------------------- codes

#[test]
fn codes_are_stable_and_unique() {
    let expected = [
        "CFG-E001", "CFG-E002", "CFG-V001", "CFG-V002", "CFG-V003", "CFG-V004", "CFG-V005",
        "CFG-P001", "CFG-P002", "CFG-P003", "CFG-P004", "CFG-P005", "CFG-P006", "CFG-V006",
        "CFG-V007", "CFG-V008", "CFG-V009", "CFG-V010", "CFG-P007", "CFG-P008", "CFG-P009",
        "CFG-P010", "CFG-V011", "CFG-V012", "CFG-V013", "CFG-V014", "CFG-P011", "CFG-P012",
        "CFG-P014", "CFG-V015", "CFG-V016", "CFG-V017", "CFG-P015", "CFG-P016", "CFG-V018",
        "CFG-P017", "CFG-V019", "CFG-P018", "CFG-P019", "CFG-V020", "CFG-P020", "CFG-P021",
        "CFG-P022", "CFG-P024", "CFG-V021", "CFG-P023", "CFG-P025", "CFG-P026", "CFG-P027",
        "CFG-V022", "CFG-P028", "CFG-P034", "CFG-V023", "CFG-W001", "CFG-W002", "CFG-V024",
        "CFG-P029", "CFG-P030", "CFG-P031", "CFG-P035", "CFG-V025", "CFG-V026", "CFG-P032",
        "CFG-P033", "CFG-V027", "CFG-V028", "CFG-P037", "CFG-V029", "CFG-P039", "CFG-V030",
        "CFG-P040", "CFG-V031", "CFG-P041", "CFG-V032", "CFG-V033",
    ];
    let actual: Vec<_> = Code::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(actual, expected);
    for code in Code::ALL {
        assert_eq!(code.is_weakening(), code.as_str().starts_with("CFG-P"));
    }
}

// ---------------------------------------------------------------- consistency rules

#[test]
fn v001_pki_without_bundle() {
    let config = parse("[rdp]\ncertificate_validation = \"pki\"");
    assert_eq!(
        config.validate().unwrap_err().codes(),
        vec![Code::PkiWithoutCaBundle]
    );
}

#[test]
fn v002_bundle_without_pki() {
    let config = parse("[rdp]\npki_ca_bundle = \"/ca.pem\"");
    assert_eq!(
        config.validate().unwrap_err().codes(),
        vec![Code::CaBundleUnused]
    );
}

#[test]
fn v003_empty_paths() {
    let config = parse(
        "[rdp]\ncertificate_validation = \"pki\"\npki_ca_bundle = \"\"\n\
         [[logging.outputs]]\nkind = \"file\"\npath = \"\"\n\
         [[audit.outputs]]\nkind = \"syslog-unix\"\npath = \"\"",
    );
    assert_eq!(
        config.validate().unwrap_err().codes(),
        vec![Code::EmptyPath, Code::EmptyPath, Code::EmptyPath]
    );
}

#[test]
fn v004_unknown_algorithm() {
    let config = parse("[grant]\nsignature_algorithm = \"md5\"");
    assert_eq!(
        config.validate().unwrap_err().codes(),
        vec![Code::UnknownSignatureAlgorithm]
    );
    // Not reported twice as P004.
    assert!(!has(&config, Code::GrantAlgorithmNotEcdsaP256));
}

#[test]
fn v005_invalid_syslog_address() {
    for address in [
        "",
        "siem",
        "siem:",
        "siem:0",
        "siem:70000",
        ":514",
        "-a:514",
        "a b:514",
    ] {
        let config = Config {
            audit: AuditConfig {
                outputs: vec![Output::Syslog {
                    address: address.to_owned(),
                    transport: Transport::Tls,
                    tls: None,
                    format: SyslogFormat::Ocsf,
                }],
            },
            ..Config::default()
        };
        assert_eq!(
            config.validate().unwrap_err().codes(),
            vec![Code::InvalidSyslogAddress],
            "accepted: {address:?}"
        );
    }
}

// ---------------------------------------------------------------- production rules

#[test]
fn p001_accept_new_host_key() {
    let config = parse("[ssh]\nhost_key_verification = \"accept-new\"");
    assert!(config.validate().is_ok());
    assert_eq!(production_codes(&config), vec![Code::SshHostKeyNotStrict]);
}

#[test]
fn p002_rdp_certificate_not_validated() {
    let config = parse("[rdp]\ncertificate_validation = \"none\"");
    assert!(config.validate().is_ok());
    assert_eq!(
        production_codes(&config),
        vec![Code::RdpCertificateNotValidated]
    );
    let pki = parse("[rdp]\ncertificate_validation = \"pki\"\npki_ca_bundle = \"/ca.pem\"");
    assert!(pki.validate_for_production().is_ok());
}

#[test]
fn p003_ntlm_with_password_delegation() {
    let config = parse("[rdp]\npassword_delegation = true\nntlm_fallback = true");
    assert_eq!(
        production_codes(&config),
        vec![Code::NtlmWithPasswordDelegation]
    );
    let ntlm_only = parse("[rdp]\nntlm_fallback = true");
    assert!(ntlm_only.validate_for_production().is_ok());
}

#[test]
fn p022_disconnected_sessions_kept() {
    let config = parse("[rdp]\ndisconnected_sessions = \"keep\"");
    assert!(config.validate().is_ok());
    assert_eq!(production_codes(&config), vec![Code::RdpSessionsKept]);
    let logoff = parse("[rdp]\ndisconnected_sessions = \"logoff\"");
    // The clipboard bound (ADR-0019 section 11).
    assert_eq!(parse("").rdp.clipboard_max_size, 64 * 1024);
    assert!(parse("[rdp]\nclipboard_max_size = 4096").validate().is_ok());
    for bad in ["0", "262145"] {
        let codes = parse(&format!("[rdp]\nclipboard_max_size = {bad}"))
            .validate()
            .unwrap_err()
            .codes();
        assert_eq!(codes, [Code::AgentBounds]);
    }
    assert!(logoff.validate_for_production().is_ok());
    assert_eq!(
        parse("").rdp.disconnected_sessions,
        DisconnectedSessions::Logoff
    );
}

#[test]
fn p004_grant_not_ecdsa_p256() {
    for algorithm in KNOWN_SIGNATURE_ALGORITHMS
        .iter()
        .filter(|a| **a != GRANT_SIGNATURE_ALGORITHM)
    {
        let config = parse(&format!("[grant]\nsignature_algorithm = \"{algorithm}\""));
        assert!(config.validate().is_ok());
        assert_eq!(
            production_codes(&config),
            vec![Code::GrantAlgorithmNotEcdsaP256]
        );
    }
}

#[test]
fn p005_unencrypted_remote_outputs() {
    let config = parse(
        "[[logging.outputs]]\nkind = \"syslog\"\naddress = \"10.0.0.5:514\"\ntransport = \"udp\"\n\
         [[audit.outputs]]\nkind = \"syslog\"\naddress = \"localhost:514\"\ntransport = \"tcp\"\n\
         [[audit.outputs]]\nkind = \"syslog\"\naddress = \"127.0.0.1:514\"\ntransport = \"udp\"\n\
         [[audit.outputs]]\nkind = \"syslog\"\naddress = \"[::1]:514\"\ntransport = \"tcp\"\n\
         [[audit.outputs]]\nkind = \"syslog\"\naddress = \"10.0.0.5:6514\"\ntransport = \"tls\"",
    );
    let violations = config.validate_for_production().unwrap_err();
    assert_eq!(
        violations.codes(),
        vec![Code::UnencryptedRemoteOutput, Code::UnencryptedRemoteOutput]
    );
    assert!(
        violations.as_slice()[0]
            .message
            .starts_with("logging.outputs[0]")
    );
    // localhost is not resolved, hence treated as remote.
    assert!(
        violations.as_slice()[1]
            .message
            .starts_with("audit.outputs[0]")
    );
}

#[test]
fn all_violations_are_reported_at_once() {
    let config = parse(
        "[ssh]\nhost_key_verification = \"accept-new\"\n\
         [rdp]\ncertificate_validation = \"none\"\npki_ca_bundle = \"/ca.pem\"\n\
         password_delegation = true\nntlm_fallback = true\n\
         [grant]\nsignature_algorithm = \"hmac-sha256\"\n\
         [[audit.outputs]]\nkind = \"syslog\"\naddress = \"siem:514\"\ntransport = \"tcp\"",
    );
    let violations = config.validate_for_production().unwrap_err();
    assert_eq!(
        violations.codes(),
        vec![
            Code::CaBundleUnused,
            Code::SshHostKeyNotStrict,
            Code::RdpCertificateNotValidated,
            Code::NtlmWithPasswordDelegation,
            Code::GrantAlgorithmNotEcdsaP256,
            Code::UnencryptedRemoteOutput,
        ]
    );
    let text = violations.to_string();
    assert!(text.starts_with("configuration refusée (6 problème(s)) :"));
    assert!(text.contains("\n  - [CFG-P001] ssh.host_key_verification"));
}

// ---------------------------------------------------------------- addresses

#[test]
fn host_port_parsing() {
    assert_eq!(
        parse_host_port("siem.example:6514"),
        Some((Host::Name("siem.example".to_owned()), 6514))
    );
    assert_eq!(
        parse_host_port("[::1]:514"),
        Some((Host::Ip("::1".parse().unwrap()), 514))
    );
    assert!(is_local_address("127.10.0.1:514"));
    assert!(is_local_address("[::ffff:127.0.0.1]:514"));
    assert!(!is_local_address("localhost:514"));
    assert!(!is_local_address("[::]:514"));
    assert!(!is_local_address("0.0.0.0:514"));
}

// ---------------------------------------------------------------- CFG-P006

#[test]
fn p006_evaluate() {
    let path = PathBuf::from("/etc/ostena/ostena.toml");
    assert_eq!(
        permissions::evaluate("le fichier", &path, 0, 0o100_640, 999),
        None
    );
    assert_eq!(
        permissions::evaluate("le fichier", &path, 999, 0o100_600, 999),
        None
    );
    let other_owner = permissions::evaluate("le fichier", &path, 1000, 0o100_600, 999).unwrap();
    assert!(other_owner.contains("uid 1000"));
    let group_write = permissions::evaluate("le dossier", &path, 0, 0o040_775, 999).unwrap();
    assert!(group_write.contains("mode 775"));
    assert!(permissions::evaluate("le dossier", &path, 0, 0o041_777, 999).is_some());
}

/// A private directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn write(&self, content: &str) -> PathBuf {
        let path = self.0.join("ostena.toml");
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn load_missing_file() {
    let err = load(Path::new("/nonexistent/ostena.toml")).unwrap_err();
    assert_eq!(err.codes(), vec![Code::Read]);
    assert!(err.to_string().starts_with("[CFG-E001] impossible de lire"));
}

#[test]
fn load_development_keeps_weakenings() {
    let dir = TempDir::new("load-dev");
    let path = dir.write("mode = \"development\"\n[ssh]\nhost_key_verification = \"accept-new\"");
    let loaded = load(&path).unwrap();
    let mut codes: Vec<_> = loaded.weakenings.iter().map(|w| w.code).collect();
    codes.retain(|c| *c != Code::ConfigFileWritableByOthers); // always present on Windows
    assert_eq!(codes, vec![Code::SshHostKeyNotStrict]);
}

#[test]
fn load_development_still_refuses_inconsistencies() {
    let dir = TempDir::new("load-dev-invalid");
    let path = dir.write("mode = \"development\"\n[rdp]\ncertificate_validation = \"pki\"");
    assert_eq!(
        load(&path).unwrap_err().codes(),
        vec![Code::PkiWithoutCaBundle]
    );
}

#[cfg(unix)]
#[test]
fn load_production_accepts_protected_file() {
    let dir = TempDir::new("load-prod-ok");
    let path = dir.write("");
    let loaded = load(&path).unwrap();
    assert_eq!(loaded.weakenings, Vec::new());
}

#[cfg(unix)]
#[test]
fn load_production_refuses_writable_file_and_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("load-prod-p006");
    let path = dir.write("");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        load(&path).unwrap_err().codes(),
        vec![Code::ConfigFileWritableByOthers]
    );

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = load(&path).unwrap_err();
    assert_eq!(err.codes(), vec![Code::ConfigFileWritableByOthers]);
    assert!(err.to_string().contains("le dossier"));
}

#[cfg(not(unix))]
#[test]
fn load_production_fails_closed_on_windows() {
    let dir = TempDir::new("load-prod-windows");
    let path = dir.write("");
    let err = load(&path).unwrap_err();
    assert_eq!(err.codes(), vec![Code::ConfigFileWritableByOthers]);
    assert!(err.to_string().contains("ostena-platform"));
}

#[test]
fn production_reports_p006_with_other_violations() {
    let dir = TempDir::new("load-prod-all");
    let path = dir.write(
        "[ssh]\nhost_key_verification = \"accept-new\"\n[rdp]\ncertificate_validation = \"pki\"",
    );
    let codes = load(&path).unwrap_err().codes();
    assert!(codes.starts_with(&[Code::PkiWithoutCaBundle, Code::SshHostKeyNotStrict]));
}

// ---------------------------------------------------------------- properties

fn host_key() -> impl Strategy<Value = HostKeyVerification> {
    prop_oneof![
        Just(HostKeyVerification::Strict),
        Just(HostKeyVerification::AcceptNew)
    ]
}

fn certificate_validation() -> impl Strategy<Value = CertificateValidation> {
    prop_oneof![
        Just(CertificateValidation::Pinned),
        Just(CertificateValidation::Pki),
        Just(CertificateValidation::Disabled),
    ]
}

fn path() -> impl Strategy<Value = PathBuf> {
    prop_oneof![Just(String::new()), "/[a-z]{1,8}(/[a-z]{1,8}){0,2}"].prop_map(PathBuf::from)
}

fn algorithm() -> impl Strategy<Value = String> {
    prop_oneof![
        select(KNOWN_SIGNATURE_ALGORITHMS).prop_map(str::to_owned),
        "[a-z0-9-]{0,16}",
    ]
}

fn transport() -> impl Strategy<Value = Transport> {
    prop_oneof![
        Just(Transport::Tls),
        Just(Transport::Tcp),
        Just(Transport::Udp)
    ]
}

fn address() -> impl Strategy<Value = String> {
    prop_oneof![
        (any::<IpAddr>(), any::<u16>())
            .prop_map(|(ip, port)| SocketAddr::new(ip, port).to_string()),
        ("[a-z][a-z0-9-]{0,10}(\\.[a-z]{1,6}){0,2}", 1..=u16::MAX)
            .prop_map(|(host, port)| format!("{host}:{port}")),
        ".{0,20}",
    ]
}

fn output() -> impl Strategy<Value = Output> {
    prop_oneof![
        Just(Output::Stdout {}),
        path().prop_map(|path| Output::File { path }),
        (address(), transport()).prop_map(|(address, transport)| Output::Syslog {
            address,
            transport,
            tls: None,
            format: SyslogFormat::Ocsf,
        }),
        path().prop_map(|path| Output::SyslogUnix { path }),
    ]
}

fn config() -> impl Strategy<Value = Config> {
    (
        prop_oneof![Just(Mode::Production), Just(Mode::Development)],
        host_key(),
        certificate_validation(),
        proptest::option::of(path()),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        algorithm(),
        proptest::collection::vec(output(), 0..4),
        proptest::collection::vec(output(), 0..4),
    )
        .prop_map(
            |(mode, hk, cv, bundle, delegation, ntlm, keep, algorithm, logging, audit)| Config {
                mode,
                ssh: SshConfig {
                    host_key_verification: hk,
                },
                rdp: RdpConfig {
                    certificate_validation: cv,
                    pki_ca_bundle: bundle,
                    password_delegation: delegation,
                    ntlm_fallback: ntlm,
                    disconnected_sessions: if keep {
                        DisconnectedSessions::Keep
                    } else {
                        DisconnectedSessions::Logoff
                    },
                    clipboard_max_size: RDP_CLIPBOARD_DEFAULT_SIZE,
                },
                grant: GrantConfig {
                    signature_algorithm: algorithm,
                },
                logging: LoggingConfig {
                    level: LogLevel::Info,
                    outputs: logging,
                },
                audit: AuditConfig { outputs: audit },
                agent: None,
                core: None,
                vault: None,
                pair: None,
                witness: None,
                webiso: None,
                metrics: None,
            },
        )
}

fn all_outputs(c: &Config) -> impl Iterator<Item = &Output> {
    c.logging.outputs.iter().chain(&c.audit.outputs)
}

proptest! {
    #[test]
    fn prop_p001_iff_accept_new(c in config()) {
        prop_assert_eq!(
            has(&c, Code::SshHostKeyNotStrict),
            c.ssh.host_key_verification == HostKeyVerification::AcceptNew
        );
    }

    #[test]
    fn prop_p002_iff_validation_disabled(c in config()) {
        prop_assert_eq!(
            has(&c, Code::RdpCertificateNotValidated),
            c.rdp.certificate_validation == CertificateValidation::Disabled
        );
    }

    #[test]
    fn prop_p003_iff_ntlm_and_delegation(c in config()) {
        prop_assert_eq!(
            has(&c, Code::NtlmWithPasswordDelegation),
            c.rdp.password_delegation && c.rdp.ntlm_fallback
        );
    }

    #[test]
    fn prop_p022_iff_sessions_kept(c in config()) {
        prop_assert_eq!(
            has(&c, Code::RdpSessionsKept),
            c.rdp.disconnected_sessions == DisconnectedSessions::Keep
        );
    }

    #[test]
    fn prop_p004_iff_known_non_ecdsa_p256(c in config()) {
        let a = c.grant.signature_algorithm.as_str();
        prop_assert_eq!(
            has(&c, Code::GrantAlgorithmNotEcdsaP256),
            a != GRANT_SIGNATURE_ALGORITHM && KNOWN_SIGNATURE_ALGORITHMS.contains(&a)
        );
    }

    #[test]
    fn prop_p005_iff_clear_text_remote_syslog(c in config()) {
        let expected = all_outputs(&c).any(|o| matches!(
            o,
            Output::Syslog { address, transport, .. }
                if *transport != Transport::Tls && !is_local_address(address)
        ));
        prop_assert_eq!(has(&c, Code::UnencryptedRemoteOutput), expected);
    }

    #[test]
    fn prop_v001_iff_pki_without_bundle(c in config()) {
        let codes = c.validate().err().map(|v| v.codes()).unwrap_or_default();
        prop_assert_eq!(
            codes.contains(&Code::PkiWithoutCaBundle),
            c.rdp.certificate_validation == CertificateValidation::Pki && c.rdp.pki_ca_bundle.is_none()
        );
        prop_assert_eq!(
            codes.contains(&Code::CaBundleUnused),
            c.rdp.certificate_validation != CertificateValidation::Pki && c.rdp.pki_ca_bundle.is_some()
        );
    }

    #[test]
    fn prop_v004_iff_unknown_algorithm(c in config()) {
        let codes = c.validate().err().map(|v| v.codes()).unwrap_or_default();
        prop_assert_eq!(
            codes.contains(&Code::UnknownSignatureAlgorithm),
            !KNOWN_SIGNATURE_ALGORITHMS.contains(&c.grant.signature_algorithm.as_str())
        );
    }

    #[test]
    fn prop_levels_do_not_mix(c in config()) {
        let consistency = c.validate().err().map(|v| v.codes()).unwrap_or_default();
        prop_assert!(consistency.iter().all(|code| !code.is_weakening()));
        prop_assert!(c.weakenings().iter().all(|w| w.code.is_weakening()));
        let mut expected = consistency;
        expected.extend(c.weakenings().iter().map(|w| w.code));
        prop_assert_eq!(production_codes(&c), expected);
    }

    #[test]
    fn prop_validation_ignores_mode(c in config()) {
        let other = Config {
            mode: match c.mode {
                Mode::Production => Mode::Development,
                Mode::Development => Mode::Production,
            },
            ..c.clone()
        };
        prop_assert_eq!(c.validate(), other.validate());
        prop_assert_eq!(c.weakenings(), other.weakenings());
    }

    #[test]
    fn prop_only_literal_loopback_is_local(ip in any::<IpAddr>(), port in 1..=u16::MAX) {
        let address = SocketAddr::new(ip, port).to_string();
        prop_assert_eq!(is_local_address(&address), ip.to_canonical().is_loopback());
    }

    #[test]
    fn prop_names_are_never_local(host in "[a-z][a-z0-9-]{0,10}(\\.[a-z]{1,6}){0,2}", port in 1..=u16::MAX) {
        let address = format!("{host}:{port}");
        prop_assert!(!is_local_address(&address));
    }

    #[test]
    fn prop_parsing_never_panics(text in ".{0,200}") {
        let _ = Config::from_toml_str(&text);
    }

    #[test]
    fn prop_p006_iff_foreign_owner_or_shared_write(
        owner in prop_oneof![Just(0u32), Just(999u32), any::<u32>()],
        mode in 0u32..0o10_000,
        service in prop_oneof![Just(0u32), Just(999u32)],
    ) {
        let refused = permissions::evaluate("le fichier", Path::new("/x"), owner, mode, service).is_some();
        let expected = (owner != 0 && owner != service) || mode & 0o022 != 0;
        prop_assert_eq!(refused, expected);
    }
}

// ---------------------------------------------------------------- agent

const AGENT: &str = r#"
[agent]
gateway_group = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6"
core_address = "core.corp.example:8443"
tls_certificate = "/etc/ostena/agent.crt"
tls_private_key = "/etc/ostena/agent.key"
tls_core_ca = "/etc/ostena/core-ca.pem"
replay_journal = "/var/lib/ostena/replay.journal"

[[agent.scope.allow]]
networks = ["10.0.0.0/8"]
ports = ["22", "3389"]

[[agent.infrastructure]]
role = "core"
addresses = ["core.corp.example", "10.0.0.5"]

[[agent.infrastructure]]
role = "postgresql"
addresses = ["10.0.0.0/30"]
"#;

fn agent_with(replace: &str, by: &str) -> Config {
    parse(&AGENT.replace(replace, by))
}

fn agent_codes(c: &Config) -> Vec<Code> {
    c.validate().err().map(|v| v.codes()).unwrap_or_default()
}

#[test]
fn agent_section_parses() {
    let c = parse(AGENT);
    assert!(c.validate_for_production().is_ok());
    let a = c.agent.as_ref().unwrap();
    assert_eq!(a.shutdown_grace_secs, 30);
    assert_eq!(a.infrastructure.len(), 2);
    assert_eq!(a.scope.allow[0].ports, ["22", "3389"]);
    let policy = a.scope_policy();
    assert_eq!(policy.gateway_group, a.gateway_group);
    let workers = a.worker_threads();
    assert!((1..=4).contains(&workers));
}

#[test]
fn agent_unknown_fields_are_rejected() {
    for (anchor, extra) in [
        ("[agent]\n", "[agent]\nunknown = 1\n"),
        (
            "[[agent.scope.allow]]\n",
            "[[agent.scope.allow]]\nunknown = 1\n",
        ),
        (
            "role = \"postgresql\"\n",
            "role = \"postgresql\"\nunknown = 1\n",
        ),
        ("role = \"postgresql\"", "role = \"mysql\""),
    ] {
        let text = AGENT.replacen(anchor, extra, 1);
        assert_eq!(
            Config::from_toml_str(&text).unwrap_err().codes(),
            vec![Code::Parse],
            "{extra}"
        );
    }
}

#[test]
fn v006_gateway_group() {
    let c = agent_with("2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6", "dc-paris");
    assert_eq!(agent_codes(&c), vec![Code::AgentGatewayGroup]);
}

#[test]
fn v007_core_address() {
    for bad in [
        "core.corp.example",
        "core.corp.example:0",
        "https://core:443",
    ] {
        let c = agent_with("core.corp.example:8443", bad);
        assert_eq!(agent_codes(&c), vec![Code::AgentCoreAddress], "{bad}");
    }
}

/// `core_address`, or a list; never both, nor a core without enrolment.
#[test]
fn v007_core_addresses() {
    const ONE: &str = "core_address = \"core.corp.example:8443\"\n";
    let with = |text: &str| agent_with(ONE, text);
    let list = "core_addresses = [\"a.corp.example:8443\", \"[2001:db8::2]:9443\"]\n";
    let c = with(list);
    assert_eq!(agent_codes(&c), vec![]);
    let agent = c.agent.unwrap();
    assert_eq!(agent.cores(), ["a.corp.example:8443", "[2001:db8::2]:9443"]);
    assert_eq!(
        agent.enrollments(),
        ["a.corp.example:8444", "[2001:db8::2]:8444"]
    );
    // Both nodes are protected, declared or not.
    let added = agent.components().pop().unwrap();
    assert_eq!(added.role, scope::InfrastructureRole::Core);
    assert_eq!(added.addresses, ["a.corp.example", "2001:db8::2"]);
    let single = parse(AGENT).agent.unwrap();
    assert_eq!(single.components(), single.infrastructure);

    let both = format!("{list}enrollment_addresses = [\"a.corp.example:1\", \"b:2\"]\n");
    let agent = with(&both).agent.unwrap();
    assert_eq!(agent.enrollments(), ["a.corp.example:1", "b:2"]);

    for bad in [
        String::new(),
        "core_addresses = []\n".into(),
        "core_addresses = [\"a:1\", \"b:1\", \"c:1\", \"d:1\", \"e:1\"]\n".into(),
        "core_addresses = [\"a:1\", \"b\"]\n".into(),
        "core_addresses = [\"a:1\", \"A:1\"]\n".into(),
        format!("{ONE}{list}"),
        format!("{list}enrollment_address = \"a:1\"\n"),
        format!("{list}enrollment_addresses = [\"a:1\"]\n"),
        format!("{ONE}enrollment_address = \"a:1\"\nenrollment_addresses = [\"a:1\"]\n"),
    ] {
        assert_eq!(
            agent_codes(&with(&bad)),
            vec![Code::AgentCoreAddress],
            "{bad}"
        );
    }
}

proptest! {
    /// Any list is accepted or refused with its code, never a panic; one
    /// accepted has an enrolment address and a protected host per core.
    #[test]
    fn core_address_lists(
        addresses in proptest::collection::vec(
            prop_oneof![
                "[a-c]{1,3}(\\.[a-c]{1,3})?:[0-9]{1,5}",
                "\\[[0-9a-f:]{2,9}\\]:[0-9]{1,4}",
                "\\PC{0,12}",
            ],
            0..6,
        ),
    ) {
        let mut c = parse(AGENT);
        let agent = c.agent.as_mut().unwrap();
        agent.core_address = None;
        agent.core_addresses = Some(addresses.clone());
        let codes = agent_codes(&c);
        prop_assert!(codes.iter().all(|c| *c == Code::AgentCoreAddress));
        if codes.is_empty() {
            let agent = c.agent.unwrap();
            prop_assert!((1..=4).contains(&addresses.len()));
            prop_assert_eq!(agent.cores(), addresses.as_slice());
            prop_assert_eq!(agent.enrollments().len(), addresses.len());
            for address in agent.enrollments() {
                prop_assert!(parse_host_port(&address).is_some(), "{}", address);
            }
            let hosts = agent.components().pop().unwrap().addresses;
            prop_assert_eq!(hosts.len(), addresses.len());
            prop_assert!(hosts.iter().all(|h| !h.is_empty() && !h.contains(['[', ']'])));
        }
    }
}

#[test]
fn v003_v008_paths() {
    let c = agent_with("/etc/ostena/agent.key", "agent.key");
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
    let c = agent_with("/var/lib/ostena/replay.journal", "");
    assert_eq!(agent_codes(&c), vec![Code::EmptyPath]);
}

#[test]
fn v009_bounds() {
    let c = agent_with(
        "[agent]\n",
        "[agent]\nshutdown_grace_secs = 0\nworker_threads = 65\n",
    );
    assert_eq!(agent_codes(&c), vec![Code::AgentBounds, Code::AgentBounds]);
}

#[test]
fn v010_infrastructure() {
    let c = agent_with("addresses = [\"10.0.0.0/30\"]", "addresses = []");
    assert_eq!(agent_codes(&c), vec![Code::AgentInfrastructure]);
    let c = agent_with("\"10.0.0.0/30\"", "\"http://db\"");
    assert_eq!(agent_codes(&c), vec![Code::AgentInfrastructure]);
    let c = agent_with(
        "[[agent.scope.allow]]\n",
        "[[agent.scope.infrastructure]]\nrole = \"core\"\nnetworks = [\"10.0.0.5\"]\n\n[[agent.scope.allow]]\n",
    );
    assert_eq!(agent_codes(&c), vec![Code::AgentInfrastructure]);
    let c = agent_with(
        "[[agent.scope.allow]]\n",
        "[agent.scope]\ngateway_group = \"other\"\n\n[[agent.scope.allow]]\n",
    );
    assert_eq!(agent_codes(&c), vec![Code::AgentInfrastructure]);
}

#[test]
fn p007_core_ca_required_in_production() {
    let c = agent_with("tls_core_ca = \"/etc/ostena/core-ca.pem\"\n", "");
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), vec![Code::CoreCaMissing]);
}

#[test]
fn sessions_section_has_safe_defaults_and_bounds() {
    let c = parse(AGENT);
    let a = c.agent.as_ref().unwrap();
    assert_eq!(a.sessions, AgentSessionsConfig::default());
    assert_eq!(a.session_bounds().max_sessions_per_user, 8);
    assert!(c.validate_for_production().is_ok());

    // The obsolete SSH key is the agent bound unless the section sets one.
    let c = parse(&format!("{AGENT}{SSH}max_sessions = 12\n"));
    assert_eq!(c.agent.unwrap().session_bounds().max_sessions, 12);
    let c = parse(&format!(
        "{AGENT}\n[agent.sessions]\nmax_sessions = 100\n{SSH}max_sessions = 12\n"
    ));
    assert_eq!(c.agent.unwrap().session_bounds().max_sessions, 100);

    for (field, bad, good) in [
        ("max_sessions", 0, 5_000),
        ("max_sessions", 5_001, 1),
        ("max_sessions_per_user", 0, 1),
        ("max_sessions_per_user", 257, 256),
        ("max_sessions_per_target", 0, 1),
        ("max_sessions_per_target", 257, 256),
        ("idle_timeout_secs", 59, 60),
        ("idle_timeout_secs", 86_401, 86_400),
        ("end_warning_secs", 301, 300),
        ("end_warning_secs", 1_000_000, 0),
        ("desktop_grace_secs", 301, 300),
        ("desktop_grace_secs", 1_000_000, 0),
    ] {
        let c = parse(&format!("{AGENT}\n[agent.sessions]\n{field} = {bad}\n"));
        assert_eq!(
            agent_codes(&c),
            vec![Code::AgentSessions],
            "{field} = {bad}"
        );
        let c = parse(&format!("{AGENT}\n[agent.sessions]\n{field} = {good}\n"));
        assert!(c.validate().is_ok(), "{field} = {good}");
    }
    let text = format!("{AGENT}\n[agent.sessions]\nunknown = 1\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
    // The per-protocol keys of M2 moved to the common section.
    let text = format!("{AGENT}{SSH}idle_timeout_secs = 900\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn p017_idle_timeout_disabled() {
    let c = parse(&format!(
        "{AGENT}\n[agent.sessions]\nidle_timeout_secs = 0\n"
    ));
    assert!(c.validate().is_ok());
    assert_eq!(
        c.agent.as_ref().unwrap().session_bounds().idle_timeout_secs,
        None
    );
    assert_eq!(production_codes(&c), vec![Code::IdleTimeoutDisabled]);
}

const SSH: &str = "\n[agent.ssh]\nlisten = [\"0.0.0.0:2222\", \"[::]:2222\"]\n";

fn agent_ssh(extra: &str) -> Config {
    parse(&format!("{AGENT}{SSH}{extra}"))
}

#[test]
fn ssh_section_parses_with_safe_defaults() {
    let c = agent_ssh("");
    assert!(c.validate_for_production().is_ok());
    let a = c.agent.as_ref().unwrap();
    let ssh = a.ssh.as_ref().unwrap();
    assert_eq!(ssh.listen, ["0.0.0.0:2222", "[::]:2222"]);
    assert_eq!(ssh.max_sessions, None);
    assert_eq!(
        a.session_bounds(),
        SessionBounds {
            max_sessions: 64,
            max_sessions_per_user: 8,
            max_sessions_per_target: 8,
            idle_timeout_secs: Some(900),
            end_warning_secs: 15,
        }
    );
    assert_eq!(ssh.max_unauthenticated, 16);
    assert_eq!(ssh.max_unauthenticated_per_source, 4);
    assert_eq!(ssh.login_grace_secs, 30);
    assert_eq!(ssh.target_connect_timeout_secs, 5);
    assert_eq!(ssh.reconnect_grace_secs, 60);
    let paths = a.ssh_paths().unwrap();
    let state = Path::new("/var/lib/ostena");
    assert_eq!(paths.host_key, state.join("ssh_host_key"));
    assert_eq!(paths.target_key, state.join("ssh_target_key"));
    assert_eq!(paths.host_certificate, state.join("ssh_host_certificate"));
    // Without the section: no SSH server.
    assert_eq!(parse(AGENT).agent.unwrap().ssh_paths(), None);
}

#[test]
fn ssh_section_refuses_unknown_fields_and_requires_listen() {
    let text = format!("{AGENT}{SSH}unknown = 1\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
    let text = format!("{AGENT}\n[agent.ssh]\nmax_sessions = 8\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v015_ssh_addresses_bounds_and_keys() {
    let c = parse(&format!("{AGENT}\n[agent.ssh]\nlisten = []\n"));
    assert_eq!(agent_codes(&c), vec![Code::AgentSsh]);
    let c = parse(&format!(
        "{AGENT}\n[agent.ssh]\nlisten = [\"2222\", \"bastion:0\", \"h:22\"]\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::AgentSsh, Code::AgentSsh]);
    for (field, bad, good) in [
        ("max_sessions", 0, 256),
        ("max_sessions", 257, 1),
        ("max_unauthenticated", 0, 256),
        ("max_unauthenticated", 257, 1),
        ("max_unauthenticated_per_source", 0, 256),
        ("max_unauthenticated_per_source", 257, 1),
        ("login_grace_secs", 4, 5),
        ("login_grace_secs", 121, 120),
        ("target_connect_timeout_secs", 0, 1),
        ("target_connect_timeout_secs", 31, 30),
        ("reconnect_grace_secs", 301, 0),
        ("reconnect_grace_secs", 1000, 300),
    ] {
        let c = agent_ssh(&format!("{field} = {bad}\n"));
        assert_eq!(agent_codes(&c), vec![Code::AgentSsh], "{field} = {bad}");
        let c = agent_ssh(&format!("{field} = {good}\n"));
        assert!(c.validate().is_ok(), "{field} = {good}");
    }
    let c = agent_ssh("host_key = \"/etc/ostena/ssh.key\"\ntarget_key = \"/etc/ostena/ssh.key\"\n");
    assert_eq!(agent_codes(&c), vec![Code::AgentSsh]);
    // The same file through the default.
    let c = agent_ssh("target_key = \"/var/lib/ostena/ssh_host_key\"\n");
    assert_eq!(agent_codes(&c), vec![Code::AgentSsh]);
    let c = agent_ssh("host_certificate = \"ssh.crt\"\n");
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
}

#[test]
fn p008_ssh_keys_through_the_injected_checker() {
    let dir = TempDir::new("agent-ssh-perms");
    let host = dir.0.join("ssh_host");
    let target = dir.0.join("ssh_target");
    let text = format!(
        "{AGENT}{SSH}host_key = '{}'\ntarget_key = '{}'\n",
        host.display(),
        target.display()
    );
    let path = dir.write(&text);
    let bad = FakeChecker {
        writable: vec![],
        exposed: vec![host.clone(), target.clone()],
    };
    // Not created yet: the agent creates them with private rights.
    assert!(load_with(&path, &bad).is_ok());
    // But in a directory that others can modify: refused before any key
    // is created there.
    let open_dir = FakeChecker {
        writable: vec![dir.0.clone()],
        exposed: vec![],
    };
    let codes = load_with(&path, &open_dir).unwrap_err().codes();
    assert_eq!(
        codes,
        vec![Code::PrivateKeyExposed, Code::PrivateKeyExposed]
    );
    std::fs::write(&host, b"k").unwrap();
    std::fs::write(&target, b"k").unwrap();
    let codes = load_with(&path, &bad).unwrap_err().codes();
    assert_eq!(
        codes,
        vec![Code::PrivateKeyExposed, Code::PrivateKeyExposed]
    );
}

/// Refuses the paths it is told to refuse.
struct FakeChecker {
    writable: Vec<PathBuf>,
    exposed: Vec<PathBuf>,
}

impl PermissionChecker for FakeChecker {
    fn not_writable_by_others(&self, path: &Path) -> Result<(), String> {
        if self.writable.iter().any(|p| p == path) {
            Err("modifiable".into())
        } else {
            Ok(())
        }
    }

    fn private(&self, path: &Path) -> Result<(), String> {
        if self.exposed.iter().any(|p| p == path) {
            Err("lisible".into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn p006_p008_p009_through_the_injected_checker() {
    let dir = TempDir::new("agent-perms");
    let path = dir.write(AGENT);
    let ok = FakeChecker {
        writable: vec![],
        exposed: vec![],
    };
    assert_eq!(load_with(&path, &ok).unwrap().weakenings, Vec::new());

    let bad = FakeChecker {
        writable: vec![path.clone(), PathBuf::from("/var/lib/ostena")],
        exposed: vec![PathBuf::from("/etc/ostena/agent.key")],
    };
    let codes = load_with(&path, &bad).unwrap_err().codes();
    assert_eq!(
        codes,
        vec![
            Code::ConfigFileWritableByOthers,
            Code::PrivateKeyExposed,
            Code::ReplayJournalExposed
        ]
    );
}

#[test]
fn private_key_is_read_into_a_secret() {
    let dir = TempDir::new("agent-key");
    let key = dir.0.join("agent.key");
    std::fs::write(&key, b"-----BEGIN PRIVATE KEY-----").unwrap();
    let mut c = parse(AGENT);
    let agent = c.agent.as_mut().unwrap();
    agent.tls_private_key = key;
    let secret = agent.read_private_key().unwrap();
    // SECRET-EXPOSURE: test checks the loaded bytes.
    #[expect(clippy::disallowed_methods)]
    let bytes = secret.expose_secret();
    assert_eq!(bytes, b"-----BEGIN PRIVATE KEY-----");
}

#[test]
fn private_rule_on_unix_modes() {
    let p = PathBuf::from("/etc/ostena/agent.key");
    assert_eq!(
        permissions::evaluate_private("le fichier", &p, 0, 0o100_600, 999),
        None
    );
    assert_eq!(
        permissions::evaluate_private("le fichier", &p, 999, 0o100_400, 999),
        None
    );
    assert!(
        permissions::evaluate_private("le fichier", &p, 0, 0o100_640, 999)
            .unwrap()
            .contains("chmod 600")
    );
    assert!(permissions::evaluate_private("le fichier", &p, 1000, 0o100_600, 999).is_some());
}

proptest! {
    #[test]
    fn prop_v009_iff_out_of_bounds(grace in 0u64..1_000, workers in proptest::option::of(0usize..100)) {
        let mut c = parse(AGENT);
        let a = c.agent.as_mut().unwrap();
        a.shutdown_grace_secs = grace;
        a.worker_threads = workers;
        let n = agent_codes(&c).iter().filter(|x| **x == Code::AgentBounds).count();
        let expected = usize::from(!(1..=300).contains(&grace)) + usize::from(workers.is_some_and(|w| !(1..=64).contains(&w)));
        prop_assert_eq!(n, expected);
    }
}

#[test]
fn v011_control_endpoint() {
    for ok in [
        r"\\.\pipe\ostena-dev",
        "/run/ostena/agent.sock",
        "/tmp/ostena-dev/agent.sock",
    ] {
        let c = agent_with(
            "[agent]\n",
            &format!("[agent]\ncontrol_endpoint = '{ok}'\n"),
        );
        assert_eq!(agent_codes(&c), vec![], "{ok}");
    }
    for bad in [
        "agent.sock",
        r"\\.\pipe\",
        r"\\server\pipe\x",
        r"\\.\pipe\a\b",
        r"C:\agent.sock",
    ] {
        let c = agent_with(
            "[agent]\n",
            &format!("[agent]\ncontrol_endpoint = '{bad}'\n"),
        );
        assert_eq!(agent_codes(&c), vec![Code::ControlEndpoint], "{bad}");
    }
}

#[test]
fn enrollment_address_defaults_to_the_core_host_on_8444() {
    let c = parse(AGENT);
    let a = c.agent.as_ref().unwrap();
    let host = a.cores()[0].rsplit_once(':').unwrap().0;
    assert_eq!(a.enrollments(), [format!("{host}:8444")]);
    let c = agent_with(
        "[agent]\n",
        "[agent]\nenrollment_address = \"[2001:db8::1]:9000\"\n",
    );
    assert_eq!(c.agent.unwrap().enrollments(), ["[2001:db8::1]:9000"]);
}

#[test]
fn invalid_enrollment_address_is_refused() {
    let c = agent_with("[agent]\n", "[agent]\nenrollment_address = \"no port\"\n");
    assert_eq!(agent_codes(&c), vec![Code::AgentCoreAddress]);
}

#[test]
fn enrollment_loader_does_not_need_the_key() {
    let dir = std::env::temp_dir().join(format!("ostena-enroll-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("ostena.toml");
    // AGENT points to key and certificate files that do not exist.
    std::fs::write(&file, AGENT).unwrap();
    let config = load_for_enrollment(&file).unwrap();
    assert!(config.agent.is_some());
    std::fs::write(&file, AGENT.replace("core_address", "core_addres")).unwrap();
    assert!(load_for_enrollment(&file).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- core

const CORE: &str = r#"
[core]
tunnel_listen = "0.0.0.0:8443"
tls_root_ca = "/etc/ostena/ca/root.pem"
tls_certificate = "/etc/ostena/ca/server.pem"
tls_private_key = { credential = "server.key" }
issuing_certificate = "/etc/ostena/ca/issuing.pem"
issuing_private_key = { credential = "issuing.key" }
grant_signing_key = { credential = "grant.key" }
retention = { recordings_days = 180, audit_days = 365, sessions_days = 365, accounts_days = 365 }
audit = { signing_key = { credential = "audit.key" } }
"#;

fn core_with(extra: &str) -> Config {
    parse(&format!("{CORE}{extra}"))
}

fn core_codes(c: &Config) -> Vec<Code> {
    c.validate().err().map(|v| v.codes()).unwrap_or_default()
}

#[test]
fn core_section_defaults_are_safe() {
    let c = parse(CORE);
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(c.tolerated(), Vec::new());
    let core = c.core.unwrap();
    assert_eq!(core.enrollment_listen(), "0.0.0.0:8444".parse().unwrap());
    assert_eq!(core.agent_certificate_days, 30);
    let db = &core.database;
    assert_eq!(db.socket_dir, PathBuf::from("/var/run/postgresql"));
    assert_eq!((db.name.as_str(), db.user.as_str()), ("ostena", "ostena"));
    assert_eq!(db.migration_user, "ostena_admin");
    assert_eq!(db.max_connections, 8);
    assert!(db.tcp.is_none());
    let audit = &core.audit;
    assert_eq!(audit.signing_key, KeySource::Credential("audit.key".into()));
    assert_eq!(
        (
            audit.head_interval_secs,
            audit.heartbeat_secs,
            audit.head_max_records,
            audit.epoch_days
        ),
        (60, 300, 1000, 30)
    );
    assert_eq!(core.keys()[2].0, "core.audit.signing_key");
    assert_eq!(core.keys()[3].0, "core.grant_signing_key");
    assert_eq!(core.keys().len(), 4);
    assert!(core.ssh.is_none());
    assert!(audit.siem_pseudonym_key.is_none());
}

#[test]
fn core_siem_pseudonym_key() {
    let c = parse(&CORE.replace(
        "audit = { signing_key = { credential = \"audit.key\" } }",
        "audit = { signing_key = { credential = \"audit.key\" }, \
         siem_pseudonym_key = { credential = \"siem-pseudonym.key\" } }",
    ));
    assert_eq!(production_codes(&c), Vec::new());
    let core = c.core.as_ref().unwrap();
    assert_eq!(
        core.audit.siem_pseudonym_key,
        Some(KeySource::Credential("siem-pseudonym.key".into()))
    );
    assert!(!core.audit.siem_names);
    // The names in clear are a choice of the site, not both (ADR-0036).
    let names = CORE.replace(
        "audit = { signing_key = { credential = \"audit.key\" } }",
        "audit = { signing_key = { credential = \"audit.key\" }, siem_names = true }",
    );
    assert_eq!(production_codes(&parse(&names)), Vec::new());
    assert!(parse(&names).core.unwrap().audit.siem_names);
    let both = names.replace(
        "siem_names = true",
        "siem_names = true, siem_pseudonym_key = { credential = \"k\" }",
    );
    assert_eq!(core_codes(&parse(&both)), vec![Code::CoreBounds]);
    // A private key like the others: its file is checked, tolerated in
    // clear as they are.
    assert!(
        core.keys()
            .iter()
            .any(|(name, _)| *name == "core.audit.siem_pseudonym_key")
    );
}

#[test]
fn core_rdp_native_section() {
    const NATIVE: &str = "[core.rdp_native]\nlistener_certificate = \"/etc/ostena/ca/listener.pem\"\n\
                          listener_private_key = { credential = \"listener.key\" }\n";
    assert!(parse(CORE).core.unwrap().rdp_native.is_none());
    let c = core_with(NATIVE);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let core = c.core.unwrap();
    assert_eq!(
        core.rdp_native.as_ref().unwrap().listener_certificate_days,
        30
    );
    let names: Vec<_> = core.keys().iter().map(|(n, _)| *n).collect();
    assert!(names.contains(&"core.rdp_native.listener_private_key"));
    for (extra, code) in [
        ("listener_certificate_days = 0\n", Code::CoreBounds),
        ("listener_certificate_days = 91\n", Code::CoreBounds),
    ] {
        assert_eq!(
            core_codes(&core_with(&format!("{NATIVE}{extra}"))),
            vec![code],
            "{extra}"
        );
    }
    let relative = NATIVE.replace("/etc/ostena/ca/listener.pem", "listener.pem");
    assert_eq!(core_codes(&core_with(&relative)), vec![Code::RelativePath]);
    let reused = NATIVE.replace("listener.key", "grant.key");
    assert_eq!(core_codes(&core_with(&reused)), vec![Code::CoreKeyReused]);
    assert_eq!(
        Config::from_toml_str(&format!("{CORE}{NATIVE}other = 1\n"))
            .unwrap_err()
            .codes(),
        vec![Code::Parse]
    );
}

#[test]
fn core_grant_key_is_required() {
    let text = CORE.replace("grant_signing_key = { credential = \"grant.key\" }\n", "");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn core_ssh_section_and_v016_reused_keys() {
    let c = core_with(
        "[core.ssh]\nuser_ca_key = { credential = \"ssh-user.key\" }\n\
         host_ca_key = { file = \"/var/lib/ostena/ca/ssh-host.key\" }\n\
         transcripts_dir = \"/var/lib/ostena/transcripts\"\ncommand_mac_key = { credential = \"mac.key\" }\n",
    );
    assert_eq!(core_codes(&c), Vec::new());
    let core = c.core.clone().unwrap();
    let ssh = core.ssh.as_ref().unwrap();
    assert_eq!(ssh.host_certificate_days, 30);
    let names: Vec<_> = core.keys().iter().map(|(n, _)| *n).collect();
    assert!(names.contains(&"core.ssh.user_ca_key") && names.contains(&"core.ssh.host_ca_key"));
    assert!(names.contains(&"core.ssh.command_mac_key"));
    assert_eq!(
        ssh.transcripts_dir,
        std::path::Path::new("/var/lib/ostena/transcripts")
    );
    // The SSH keys follow the key rules: a plain file is waived, then refused.
    let waived = c.tolerated_at(core::KEY_FILE_WAIVER_END - 1);
    assert!(
        waived[0].message.contains("core.ssh.host_ca_key"),
        "{waived:?}"
    );
    // The same source for two keys.
    let c = core_with(
        "[core.ssh]\nuser_ca_key = { credential = \"grant.key\" }\n\
         host_ca_key = { credential = \"grant.key\" }\n\
         transcripts_dir = \"/var/lib/ostena/transcripts\"\ncommand_mac_key = { credential = \"mac.key\" }\n",
    );
    assert_eq!(
        core_codes(&c),
        vec![Code::CoreKeyReused, Code::CoreKeyReused]
    );
    // A relative transcript directory.
    let c = core_with(
        "[core.ssh]\nuser_ca_key = { credential = \"u\" }\nhost_ca_key = { credential = \"h\" }\n\
         transcripts_dir = \"transcripts\"\ncommand_mac_key = { credential = \"m\" }\n",
    );
    assert_eq!(core_codes(&c), vec![Code::RelativePath]);
    // Bounds and strictness.
    let c = core_with(
        "[core.ssh]\nuser_ca_key = { credential = \"u\" }\nhost_ca_key = { credential = \"h\" }\n\
         host_certificate_days = 91\ntranscripts_dir = \"/var/lib/ostena/transcripts\"\ncommand_mac_key = { credential = \"mac.key\" }\n",
    );
    assert_eq!(core_codes(&c), vec![Code::CoreBounds]);
    for extra in [
        "[core.ssh]\nuser_ca_key = { credential = \"u\" }\n",
        "[core.ssh]\nuser_ca_key = { credential = \"u\" }\nhost_ca_key = { credential = \"h\" }\nother = 1\n",
    ] {
        assert_eq!(
            Config::from_toml_str(&format!("{CORE}{extra}"))
                .unwrap_err()
                .codes(),
            vec![Code::Parse],
            "accepted: {extra}"
        );
    }
}

/// [`CORE`] with its `audit` table replaced by `audit`.
fn core_audit(audit: &str) -> String {
    CORE.replace(
        "audit = { signing_key = { credential = \"audit.key\" } }",
        audit,
    )
}

#[test]
fn core_audit_section_is_required_and_strict() {
    for text in [
        core_audit(""),
        core_audit("audit = {}"),
        core_audit("audit = { signing_key = { credential = \"a\" }, unknown = 1 }"),
        core_audit("audit = { signing_key = { env = \"A\" } }"),
    ] {
        assert_eq!(
            Config::from_toml_str(&text).unwrap_err().codes(),
            vec![Code::Parse],
            "accepted: {text}"
        );
    }
}

#[test]
fn v012_core_audit_bounds() {
    let ok = parse(&core_audit(
        "audit = { signing_key = { credential = \"a\" }, head_interval_secs = 3600, \
         heartbeat_secs = 3600, head_max_records = 100000, epoch_days = 365 }",
    ));
    assert_eq!(core_codes(&ok), Vec::new());
    let ok = parse(&core_audit(
        "audit = { signing_key = { credential = \"a\" }, head_interval_secs = 1, \
         heartbeat_secs = 86400, head_max_records = 1, epoch_days = 1 }",
    ));
    assert_eq!(core_codes(&ok), Vec::new());
    for audit in [
        "head_interval_secs = 0",
        "head_interval_secs = 3601, heartbeat_secs = 7200",
        "heartbeat_secs = 59",
        "heartbeat_secs = 86401",
        "head_max_records = 0",
        "head_max_records = 100001",
        "epoch_days = 0",
        "epoch_days = 366",
    ] {
        let c = parse(&core_audit(&format!(
            "audit = {{ signing_key = {{ credential = \"a\" }}, {audit} }}"
        )));
        assert_eq!(core_codes(&c), vec![Code::CoreBounds], "{audit}");
    }
}

#[test]
fn core_audit_key_follows_the_key_rules() {
    let c = parse(&core_audit(
        "audit = { signing_key = { credential = \"../audit.key\" } }",
    ));
    assert_eq!(core_codes(&c), vec![Code::CoreKeySource]);
    let c = parse(&core_audit(
        "audit = { signing_key = { file = \"audit.key\" } }",
    ));
    assert_eq!(core_codes(&c), vec![Code::RelativePath]);
    let c = parse(&core_audit(
        "audit = { signing_key = { file = \"/var/lib/ostena/audit.key\" } }",
    ));
    let waived = c.tolerated_at(core::KEY_FILE_WAIVER_END - 1);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile]
    );
    assert!(waived[0].message.contains("core.audit.signing_key"));
    assert_eq!(
        c.weakenings_at(core::KEY_FILE_WAIVER_END)
            .iter()
            .map(|v| v.code)
            .collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile]
    );
}

#[test]
fn core_section_rejects_unknown_fields_and_key_kinds() {
    for extra in [
        "unknown = 1\n",
        "[core.database]\npassword = \"x\"\n",
        "[core.database.tcp]\nhost = \"db\"\npassword = \"x\"\n",
    ] {
        let err = Config::from_toml_str(&format!("{CORE}{extra}")).unwrap_err();
        assert_eq!(err.codes(), vec![Code::Parse], "accepted: {extra}");
    }
    let text = CORE.replace("{ credential = \"server.key\" }", "{ env = \"KEY\" }");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v012_core_bounds() {
    let c = core_with(
        "agent_certificate_days = 91\nworker_threads = 0\nenrollment_listen = \"0.0.0.0:8443\"\n[core.database]\nmax_connections = 0\nconnect_timeout_secs = 61\nport = 0\n",
    );
    let codes = core_codes(&c);
    assert_eq!(
        codes.iter().filter(|c| **c == Code::CoreBounds).count(),
        6,
        "{codes:?}"
    );
}

#[test]
fn v013_database_identifiers() {
    let c = core_with("[core.database]\nname = \"Ostena\"\nuser = \"a;drop\"\n");
    assert_eq!(
        core_codes(&c),
        vec![Code::DatabaseIdentifier, Code::DatabaseIdentifier]
    );
    let c = core_with("[core.database]\nmigration_user = \"ostena-admin\"\n");
    assert_eq!(core_codes(&c), vec![Code::DatabaseIdentifier]);
    // The group roles of the schema are never login roles.
    let c =
        core_with("[core.database]\nuser = \"ostena_app\"\nmigration_user = \"ostena_owner\"\n");
    assert_eq!(
        core_codes(&c),
        vec![Code::DatabaseIdentifier, Code::DatabaseIdentifier]
    );
}

#[test]
fn v014_credential_names_and_v008_relative_paths() {
    let text = CORE
        .replace(
            "{ credential = \"server.key\" }",
            "{ credential = \"../server.key\" }",
        )
        .replace(
            "{ credential = \"issuing.key\" }",
            "{ file = \"issuing.key\" }",
        );
    assert_eq!(
        core_codes(&parse(&text)),
        vec![Code::CoreKeySource, Code::RelativePath]
    );
}

#[test]
fn p014_tcp_refused_in_production_only() {
    let c = core_with("[core.database.tcp]\nhost = \"127.0.0.1\"\n");
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), vec![Code::DatabaseOverTcp]);
}

#[test]
fn p012_key_files_are_waived_until_2027_04_30_then_refused() {
    let text = CORE
        .replace(
            "{ credential = \"server.key\" }",
            "{ file = \"/var/lib/ostena/ca/server.key\" }",
        )
        .replace(
            "{ credential = \"issuing.key\" }",
            "{ file = \"/var/lib/ostena/ca/issuing.key\" }",
        );
    let c = parse(&text);
    let last_second = core::KEY_FILE_WAIVER_END - 1;
    assert_eq!(c.weakenings_at(last_second), Vec::new());
    let waived = c.tolerated_at(last_second);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile, Code::CoreKeyInFile]
    );
    assert!(waived[0].message.contains("2027-04-30"));
    assert_eq!(c.tolerated_at(core::KEY_FILE_WAIVER_END), Vec::new());
    assert_eq!(
        c.weakenings_at(core::KEY_FILE_WAIVER_END)
            .iter()
            .map(|v| v.code)
            .collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile, Code::CoreKeyInFile]
    );
}

/// The transcript directory is private once it exists; before, its parent
/// must not be writable by others (ADR-0016).
#[test]
fn p016_transcript_directory_through_the_injected_checker() {
    let dir = TempDir::new("core-transcripts");
    let transcripts = dir.0.join("transcripts");
    let text = |path: &Path| {
        format!(
            "{CORE}[core.ssh]\nuser_ca_key = {{ credential = \"ssh-user.key\" }}\n\
             host_ca_key = {{ credential = \"ssh-host.key\" }}\n\
             transcripts_dir = '{}'\ncommand_mac_key = {{ credential = \"mac.key\" }}\n\
             recording_key = {{ credential = \"recording.key\" }}\n",
            path.display()
        )
    };
    let path = dir.write(&text(&transcripts));
    let ok = FakeChecker {
        writable: vec![],
        exposed: vec![],
    };
    assert!(load_with(&path, &ok).is_ok());
    // Not created yet: its parent is checked.
    let parent_open = FakeChecker {
        writable: vec![dir.0.clone()],
        exposed: vec![],
    };
    assert_eq!(
        load_with(&path, &parent_open).unwrap_err().codes(),
        vec![Code::TranscriptsExposed]
    );
    // Created: it must be private.
    std::fs::create_dir(&transcripts).unwrap();
    let exposed = FakeChecker {
        writable: vec![],
        exposed: vec![transcripts.clone()],
    };
    let err = load_with(&path, &exposed).unwrap_err();
    assert_eq!(err.codes(), vec![Code::TranscriptsExposed]);
    assert!(err.to_string().contains("core.ssh.transcripts_dir"));
    // The database commands run under other accounts and read none of the
    // service files (ADR-0011); the configuration file is still checked.
    assert!(load_for_database(&path, &exposed).is_ok());
    let file_open = FakeChecker {
        writable: vec![path.clone()],
        exposed: vec![transcripts.clone()],
    };
    assert_eq!(
        load_for_database(&path, &file_open).unwrap_err().codes(),
        vec![Code::ConfigFileWritableByOthers]
    );
}

#[test]
fn p011_key_files_through_the_injected_checker() {
    let dir = TempDir::new("core-perms");
    let text = CORE.replace(
        "{ credential = \"issuing.key\" }",
        "{ file = \"/var/lib/ostena/ca/issuing.key\" }",
    );
    let path = dir.write(&text);
    let bad = FakeChecker {
        writable: vec![],
        exposed: vec![PathBuf::from("/var/lib/ostena/ca/issuing.key")],
    };
    assert_eq!(
        load_with(&path, &bad).unwrap_err().codes(),
        vec![Code::CoreKeyExposed]
    );
    let ok = FakeChecker {
        writable: vec![],
        exposed: vec![],
    };
    let loaded = load_with(&path, &ok).unwrap();
    assert_eq!(loaded.weakenings, Vec::new());
    // Until the end of the waiver: accepted in production, and logged.
    assert_eq!(
        loaded.tolerated.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile]
    );
}

// ---------------------------------------------------------------- core.login

const LOGIN: &str = r#"
[core.ssh]
user_ca_key = { credential = "ssh-user.key" }
host_ca_key = { credential = "ssh-host.key" }
transcripts_dir = "/var/lib/ostena/transcripts"
command_mac_key = { credential = "mac.key" }
recording_key = { credential = "recording.key" }

[core.login]
listen = "0.0.0.0:8445"
totp_key = { credential = "totp.key" }
ssh_hosts = ["bastion.example", "*.bastion.example"]
"#;

#[test]
fn core_login_defaults_are_safe() {
    let c = core_with(LOGIN);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    // TOTP HMAC-SHA-1 by default: an accepted deviation, logged at every
    // start, never refused (ADR-0009).
    let waived = c.tolerated_at(core::KEY_FILE_WAIVER_END + 365 * 86_400);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::TotpSha1]
    );
    assert!(waived[0].message.contains("ADR-0009"));
    let core = c.core.unwrap();
    let login = core.login.as_ref().unwrap();
    assert_eq!(login.totp_algorithm, TotpAlgorithmSetting::Sha1);
    assert_eq!(login.totp_issuer, "Ostena");
    assert_eq!(
        (
            login.session_max_hours,
            login.max_failures,
            login.lockout_minutes,
            login.attempts_per_minute,
            login.max_connections,
            login.ssh_port
        ),
        (8, 5, 15, 10, 64, 2222)
    );
    let keys = core.keys();
    assert_eq!(keys.last().unwrap().0, "core.login.totp_key");
    // Without the section, no listener and no key.
    assert!(parse(CORE).core.unwrap().login.is_none());
}

#[test]
fn core_login_is_strict() {
    for text in [
        format!("{CORE}[core.login]\nlisten = \"0.0.0.0:8445\"\nssh_hosts = [\"b\"]\n"),
        format!("{CORE}{LOGIN}unknown = 1\n"),
        format!("{CORE}{LOGIN}totp_algorithm = \"md5\"\n"),
        format!("{CORE}{LOGIN}totp_algorithm = \"SHA1\"\n"),
    ] {
        assert_eq!(
            Config::from_toml_str(&text).unwrap_err().codes(),
            vec![Code::Parse],
            "accepted: {text}"
        );
    }
    let c = core_with(&format!("{LOGIN}totp_algorithm = \"sha256\"\n"));
    assert_eq!(c.tolerated(), Vec::new());
    assert_eq!(
        c.core.unwrap().login.unwrap().totp_algorithm,
        TotpAlgorithmSetting::Sha256
    );
}

#[test]
fn v017_core_login_rules() {
    let ok = core_with(&format!(
        "{LOGIN}session_max_hours = 1\nmax_failures = 20\nlockout_minutes = 1440\n\
         attempts_per_minute = 600\nmax_connections = 1\ntotp_issuer = \"Lab A\"\n"
    ));
    assert_eq!(core_codes(&ok), Vec::new());
    for extra in [
        "session_max_hours = 0",
        "session_max_hours = 9",
        "max_failures = 2",
        "max_failures = 21",
        "lockout_minutes = 0",
        "lockout_minutes = 1441",
        "attempts_per_minute = 0",
        "attempts_per_minute = 601",
        "max_connections = 0",
        "max_connections = 1025",
        "ssh_port = 0",
        "totp_issuer = \"\"",
        "totp_issuer = \"a:b\"",
    ] {
        let c = core_with(&format!("{LOGIN}{extra}\n"));
        assert_eq!(core_codes(&c), vec![Code::CoreLogin], "{extra}");
    }
    for hosts in [
        "[]",
        "[\"-x\"]",
        "[\"a b\"]",
        "[\"a/b\"]",
        "[\"\"]",
        "[\"*\"]",
        "[\"*.*\"]",
    ] {
        let c = core_with(&LOGIN.replace("[\"bastion.example\", \"*.bastion.example\"]", hosts));
        assert_eq!(core_codes(&c), vec![Code::CoreLogin], "{hosts}");
    }
    for listen in ["0.0.0.0:8443", "0.0.0.0:8444"] {
        let c = core_with(&LOGIN.replace("0.0.0.0:8445", listen));
        assert_eq!(core_codes(&c), vec![Code::CoreLogin], "{listen}");
    }
    // The session certificate needs the SSH user authority.
    let without_ssh = &LOGIN[LOGIN.find("[core.login]").unwrap()..];
    let c = core_with(without_ssh);
    assert_eq!(core_codes(&c), vec![Code::CoreLogin]);
}

#[test]
fn core_login_key_is_a_key_of_its_own() {
    for other in ["server.key", "issuing.key", "audit.key", "mac.key"] {
        let c = core_with(&LOGIN.replace("totp.key", other));
        // One key, one use (CFG-V016).
        assert_eq!(core_codes(&c), vec![Code::CoreKeyReused], "{other}");
    }
    let c = core_with(&LOGIN.replace("totp.key", "../totp.key"));
    assert_eq!(core_codes(&c), vec![Code::CoreKeySource]);
    // A plain file follows the waiver of the other keys.
    let c = core_with(&LOGIN.replace(
        "{ credential = \"totp.key\" }",
        "{ file = \"/var/lib/ostena/totp.key\" }",
    ));
    let waived = c.tolerated_at(core::KEY_FILE_WAIVER_END - 1);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::CoreKeyInFile, Code::TotpSha1]
    );
    assert!(waived[0].message.contains("core.login.totp_key"));
}

// ---------------------------------------------------------------- core.web

const WEB: &str = r#"
[core.web]
listen = "0.0.0.0:443"
origin = "https://bastion.example"
"#;

#[test]
fn core_web_defaults_are_safe() {
    let c = core_with(&format!("{LOGIN}{WEB}"));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let web = c.core.unwrap().web.unwrap();
    assert_eq!(
        (
            web.session_max_hours,
            web.idle_minutes,
            web.bind_source,
            web.tls_classic_fallback,
            web.max_connections,
            web.connections_per_source
        ),
        (8, 15, true, false, 256, 16)
    );
    assert!(core_with(LOGIN).core.unwrap().web.is_none());
    assert_eq!(
        Config::from_toml_str(&format!("{CORE}{LOGIN}{WEB}unknown = 1\n"))
            .unwrap_err()
            .codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v018_core_web_rules() {
    let ok = core_with(&format!(
        "{LOGIN}{WEB}session_max_hours = 1\nidle_minutes = 60\nmax_connections = 4096\n\
         connections_per_source = 1\n"
    ));
    assert_eq!(core_codes(&ok), Vec::new());
    for extra in [
        "session_max_hours = 0",
        "session_max_hours = 9",
        "idle_minutes = 4",
        "idle_minutes = 61",
        "max_connections = 0",
        "max_connections = 4097",
        "connections_per_source = 0",
        "connections_per_source = 257",
    ] {
        let c = core_with(&format!("{LOGIN}{WEB}{extra}\n"));
        assert_eq!(core_codes(&c), vec![Code::CoreWeb], "{extra}");
    }
    for listen in ["0.0.0.0:8443", "0.0.0.0:8444", "0.0.0.0:8445"] {
        let c = core_with(&format!("{LOGIN}{}", WEB.replace("0.0.0.0:443", listen)));
        assert_eq!(core_codes(&c), vec![Code::CoreWeb], "{listen}");
    }
    // The credentials and the lockout are those of [core.login].
    assert_eq!(core_codes(&core_with(WEB)), vec![Code::CoreWeb]);
}

#[test]
fn web_origins() {
    for ok in [
        "https://bastion.example",
        "https://bastion.example:8443",
        "https://10.0.0.1",
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:443",
        "https://b",
    ] {
        assert!(is_web_origin(ok), "{ok}");
        let c = core_with(&format!(
            "{LOGIN}{}",
            WEB.replace("https://bastion.example", ok)
        ));
        assert_eq!(core_codes(&c), Vec::new(), "{ok}");
    }
    for bad in [
        "",
        "bastion.example",
        "http://bastion.example",
        "https://",
        "https://Bastion.example",
        "https://bastion.example/",
        "https://bastion.example/portal",
        "https://bastion.example:",
        "https://bastion.example:0",
        "https://bastion.example:08443",
        "https://bastion.example:65536",
        "https://user@bastion.example",
        "https://-x.example",
        "https://a..b",
        "https://[2001:DB8::1]",
        "https://[2001:db8::1",
        "https://[2001:db8::1]x",
        "https://bastion.example?x",
    ] {
        assert!(!is_web_origin(bad), "{bad}");
    }
    let c = core_with(&format!(
        "{LOGIN}{}",
        WEB.replace("https://bastion.example", "https://x/")
    ));
    assert_eq!(core_codes(&c), vec![Code::CoreWeb]);
}

#[test]
fn apps_domains() {
    let origin = "https://bastion.example";
    for ok in [
        "bastion-apps.example",
        "apps.other.example",
        "apps.example.org",
    ] {
        assert!(is_apps_domain(ok, origin), "{ok}");
        let c = core_with(&format!("{LOGIN}{WEB}apps_domain = \"{ok}\"\n"));
        assert_eq!(core_codes(&c), Vec::new(), "{ok}");
    }
    for bad in [
        "",
        "example",
        "bastion.example",
        "example.bastion.example",
        "apps.bastion.example",
        "Apps.example",
        "10.0.0.1",
        "*.apps.example",
        "apps.example.",
    ] {
        assert!(!is_apps_domain(bad, origin), "{bad}");
    }
    // The parent of the portal would see its cookies and its children.
    assert!(!is_apps_domain("example", "https://bastion.example:8443"));
    assert!(!is_apps_domain("x.example", "https://a.x.example:8443"));
    let c = core_with(&format!(
        "{LOGIN}{WEB}apps_domain = \"x.bastion.example\"\n"
    ));
    assert_eq!(core_codes(&c), vec![Code::CoreWeb]);
}

#[test]
fn p017_p018_web_weakenings_are_refused_in_production() {
    let c = core_with(&format!(
        "{LOGIN}{WEB}bind_source = false\ntls_classic_fallback = true\n"
    ));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(
        production_codes(&c),
        vec![Code::WebSourceNotBound, Code::WebTlsClassic]
    );
    // Development: logged, not refused.
    let dev = parse(&format!(
        "mode = \"development\"\n{CORE}{LOGIN}{WEB}bind_source = false\n"
    ));
    assert_eq!(
        dev.weakenings().iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::WebSourceNotBound]
    );
}

// ---------------------------------------------------------------- identity sources

const IDENTITY: &str = r#"
[core.identity]
default_source = "corp"

[[core.identity.ldap]]
name = "corp"
kind = "active-directory"
servers = ["ldaps://dc01.corp.example", "ldaps://dc02.corp.example:636"]
ca_bundle = "/etc/ostena/corp-ca.pem"
bind_dn = "CN=svc-ostena,OU=Services,DC=corp,DC=example"
bind_password = { credential = "corp-bind" }
user_base = "OU=Users,DC=corp,DC=example"
suffixes = ["corp.example"]

[[core.identity.ldap.groups]]
directory = "CN=Ostena-RDP,OU=Groups,DC=corp,DC=example"
group = "rdp-users"

[[core.identity.ldap]]
name = "lab"
kind = "openldap"
servers = ["ldaps://ldap.lab.example"]
ca_bundle = "/etc/ostena/lab-ca.pem"
bind_dn = "cn=ostena,ou=services,dc=lab,dc=example"
bind_password = { file = "/etc/ostena/lab-bind.secret" }
user_base = "ou=people,dc=lab,dc=example"
require_group = false
"#;

#[test]
fn identity_sources_are_read_with_safe_defaults() {
    let c = core_with(IDENTITY);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let identity = c.core.clone().unwrap().identity.unwrap();
    assert_eq!(identity.check_interval_secs, 20);
    assert_eq!(identity.sync_interval_secs, 900);
    let corp = &identity.ldap[0];
    assert_eq!(corp.kind, DirectoryKind::ActiveDirectory);
    assert!(corp.require_group);
    assert_eq!(
        (corp.connect_timeout_secs, corp.operation_timeout_secs),
        (5, 10)
    );
    assert_eq!(identity.ldap[1].kind, DirectoryKind::Openldap);
    // TLS 1.3 only by default: nothing tolerated.
    assert_eq!(corp.tls_min_version, DirectoryTlsVersion::Tls13);
    assert_eq!(c.tolerated(), Vec::new());
}

/// TLS 1.2 towards a source: an accepted deviation, tolerated in
/// production and logged at every start, never refused.
#[test]
fn directory_tls12_is_an_accepted_deviation() {
    let text = IDENTITY.replace(
        "ca_bundle = \"/etc/ostena/lab-ca.pem\"",
        "ca_bundle = \"/etc/ostena/lab-ca.pem\"\ntls_min_version = \"1.2\"",
    );
    let c = core_with(&text);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let waived = c.tolerated();
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::DirectoryTls12]
    );
    assert!(waived[0].message.contains("« lab »"));
    assert!(waived[0].message.contains("ADR-0009"));
    let identity = c.core.unwrap().identity.unwrap();
    assert_eq!(identity.ldap[0].tls_min_version, DirectoryTlsVersion::Tls13);
    assert_eq!(identity.ldap[1].tls_min_version, DirectoryTlsVersion::Tls12);
    // Neither TLS 1.1 nor a bare number.
    for bad in ["\"1.1\"", "\"1.0\"", "1.2"] {
        let text = IDENTITY.replace(
            "ca_bundle = \"/etc/ostena/lab-ca.pem\"",
            &format!("ca_bundle = \"/etc/ostena/lab-ca.pem\"\ntls_min_version = {bad}"),
        );
        assert!(
            Config::from_toml_str(&format!("{CORE}{text}")).is_err(),
            "{bad}"
        );
    }
}

/// Plain LDAP (and so StartTLS) is refused in every mode, not only in
/// production.
#[test]
fn plain_ldap_is_refused_everywhere() {
    for (from, to) in [
        ("ldaps://dc01.corp.example\"", "ldap://dc01.corp.example\""),
        ("ldaps://ldap.lab.example", "ldap://ldap.lab.example:389"),
        ("ldaps://ldap.lab.example", "starttls://ldap.lab.example"),
    ] {
        let text = IDENTITY.replace(from, to);
        let c = core_with(&text);
        assert_eq!(core_codes(&c), vec![Code::CoreIdentity], "{to}");
        let dev = parse(&format!("mode = \"development\"\n{CORE}{text}"));
        assert_eq!(core_codes(&dev), vec![Code::CoreIdentity], "{to}");
    }
}

#[test]
fn identity_rules() {
    for (from, to) in [
        ("name = \"lab\"", "name = \"local\""),
        ("name = \"lab\"", "name = \"corp\""),
        ("name = \"lab\"", "name = \"Lab\""),
        ("default_source = \"corp\"", "default_source = \"nowhere\""),
        ("require_group = false", "require_group = true"),
        ("group = \"rdp-users\"", "group = \"RDP users\""),
        (
            "ca_bundle = \"/etc/ostena/lab-ca.pem\"",
            "ca_bundle = \"lab-ca.pem\"",
        ),
        (
            "suffixes = [\"corp.example\"]",
            "suffixes = [\"corp example\"]",
        ),
        (
            "[core.identity]",
            "[core.identity]\ncheck_interval_secs = 60",
        ),
        (
            "[core.identity]",
            "[core.identity]\nsync_interval_secs = 10",
        ),
        (
            "require_group = false",
            "require_group = false\nconnect_timeout_secs = 0",
        ),
        (
            "bind_dn = \"cn=ostena,ou=services,dc=lab,dc=example\"",
            "bind_dn = \"\"",
        ),
    ] {
        let text = IDENTITY.replace(from, to);
        assert_ne!(text, IDENTITY, "{to}");
        let codes = core_codes(&core_with(&text));
        assert!(
            !codes.is_empty()
                && codes
                    .iter()
                    .all(|c| matches!(c, Code::CoreIdentity | Code::RelativePath)),
            "{to}: {codes:?}"
        );
    }
    // The same suffix routed to two sources.
    let text = IDENTITY.replace(
        "require_group = false",
        "require_group = false\nsuffixes = [\"CORP.example\"]",
    );
    assert_eq!(core_codes(&core_with(&text)), vec![Code::CoreIdentity]);
}

// ---------------------------------------------------------------- identity providers

const OIDC: &str = r#"
[[core.identity.oidc]]
name = "entra"
label = "Compte de l'entreprise"
issuer = "https://login.corp.example/tenant/v2.0"
client_id = "0f6c-ostena"
client_secret = { credential = "entra-client" }
authorization_endpoint = "https://login.corp.example/tenant/oauth2/v2.0/authorize"
token_endpoint = "https://login.corp.example/tenant/oauth2/v2.0/token"
jwks_uri = "https://login.corp.example/tenant/discovery/v2.0/keys"
ca_bundle = "/etc/ostena/entra-ca.pem"
groups_claim = "groups"
strong_amr = ["mfa"]

[[core.identity.oidc.groups]]
claim = "5f2c1a9e-admins"
group = "admins"
"#;

fn with_oidc(oidc: &str) -> Config {
    core_with(&format!("{LOGIN}{WEB}{IDENTITY}{oidc}"))
}

/// The tolerated codes, without `CFG-P015` (TOTP SHA-1 of `LOGIN`).
fn provider_tolerated(c: &Config) -> Vec<Violation> {
    c.tolerated()
        .into_iter()
        .filter(|v| v.code != Code::TotpSha1)
        .collect()
}

#[test]
fn oidc_providers_are_read_with_safe_defaults() {
    let c = with_oidc(OIDC);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(provider_tolerated(&c), Vec::new());
    let identity = c.core.unwrap().identity.unwrap();
    let entra = &identity.oidc[0];
    assert_eq!(entra.algorithms, ["ES256"]);
    assert_eq!(entra.scopes, ["openid", "profile"]);
    assert_eq!(entra.username_claim, "preferred_username");
    assert!(entra.require_group);
    assert_eq!((entra.clock_skew_secs, entra.connect_timeout_secs), (60, 5));
    assert_eq!(entra.tls_min_version, DirectoryTlsVersion::Tls13);
}

const SAML: &str = r#"
[[core.identity.saml]]
name = "adfs"
label = "Annuaire de l'entreprise"
idp_entity_id = "https://sts.corp.example/adfs/services/trust"
sso_url = "https://sts.corp.example/adfs/ls/"
slo_url = "https://sts.corp.example/adfs/ls/?wa=wsignout1.0"
idp_certificate = "/etc/ostena/adfs-signing.pem"
groups_attribute = "http://schemas.xmlsoap.org/claims/Group"
strong_authn_contexts = ["urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor"]

[[core.identity.saml.groups]]
claim = "Ostena-Admins"
group = "admins"
"#;

#[test]
fn saml_providers_are_read_with_safe_defaults() {
    let c = with_oidc(SAML);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(provider_tolerated(&c), Vec::new());
    let identity = c.core.unwrap().identity.unwrap();
    let adfs = &identity.saml[0];
    assert_eq!(adfs.algorithms, ["ES256"]);
    assert!(adfs.require_group && !adfs.allow_idp_initiated);
    assert_eq!(adfs.username_attribute, None);
    assert_eq!(adfs.clock_skew_secs, 60);
    assert_eq!(identity.source_names().last(), Some("adfs"));
}

#[test]
fn saml_providers_are_checked() {
    for (from, to) in [
        ("sso_url = \"https://", "sso_url = \"http://"),
        ("slo_url = \"https://", "slo_url = \"ftp://"),
        ("name = \"adfs\"", "name = \"corp\""),
        ("name = \"adfs\"", "name = \"local\""),
        (
            "groups_attribute = \"http://schemas.xmlsoap.org/claims/Group\"",
            "",
        ),
        (
            "strong_authn_contexts",
            "algorithms = [\"PS256\"]\nstrong_authn_contexts",
        ),
        (
            "strong_authn_contexts",
            "clock_skew_secs = 301\nstrong_authn_contexts",
        ),
    ] {
        let text = SAML.replace(from, to);
        assert_ne!(text, SAML, "{from}");
        assert_eq!(
            core_codes(&with_oidc(&text)),
            vec![Code::CoreIdentity],
            "{to}"
        );
    }
    let twice = format!(
        "{SAML}{}",
        SAML.replace("name = \"adfs\"", "name = \"adfs2\"")
    );
    assert_eq!(core_codes(&with_oidc(&twice)), vec![Code::CoreIdentity]);
    let without_web = core_with(&format!("{LOGIN}{IDENTITY}{SAML}"));
    assert!(core_codes(&without_web).contains(&Code::CoreIdentity));
}

/// Signed requests: the key of the core is required, is a key of the core
/// (sources, one use) and is listed with them.
#[test]
fn saml_signed_requests_need_the_core_key() {
    let signed = SAML.replace(
        "strong_authn_contexts",
        "sign_requests = true\nstrong_authn_contexts",
    );
    assert_eq!(core_codes(&with_oidc(&signed)), vec![Code::CoreIdentity]);
    let keyed = |key: &str| {
        let identity = IDENTITY.replace(
            "default_source = \"corp\"",
            &format!("default_source = \"corp\"\nsaml_signing_key = {key}"),
        );
        core_with(&format!("{LOGIN}{WEB}{identity}{signed}"))
    };
    let c = keyed("{ credential = \"saml-signing\" }");
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let core = c.core.as_ref().unwrap();
    assert!(core.identity.as_ref().unwrap().saml[0].sign_requests);
    assert_eq!(
        core.keys().last().map(|(field, _)| *field),
        Some("core.identity.saml_signing_key")
    );
    assert_eq!(
        core_codes(&keyed("{ credential = \"../x\" }")),
        vec![Code::CoreKeySource]
    );
    assert_eq!(
        core_codes(&keyed("{ credential = \"grant.key\" }")),
        vec![Code::CoreKeyReused]
    );
}

/// The flow initiated by the provider: refused in production without a
/// justification, logged at every start with one.
#[test]
fn p026_idp_initiated_needs_a_justification() {
    let text = SAML.replace(
        "strong_authn_contexts",
        "allow_idp_initiated = true\nstrong_authn_contexts",
    );
    let c = with_oidc(&text);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), vec![Code::IdpInitiated]);
    let short = text.replace(
        "strong_authn_contexts",
        "idp_initiated_justification = \"portail\"\nstrong_authn_contexts",
    );
    assert_eq!(
        production_codes(&with_oidc(&short)),
        vec![Code::IdpInitiated]
    );
    let justified = text.replace(
        "strong_authn_contexts",
        "idp_initiated_justification = \"lanceur d'applications de l'IdP\"\nstrong_authn_contexts",
    );
    let c = with_oidc(&justified);
    assert_eq!(production_codes(&c), Vec::new());
    let waived = provider_tolerated(&c);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::IdpInitiated]
    );
    assert!(waived[0].message.contains("lanceur d'applications"));
    assert_eq!(Code::IdpInitiated.as_str(), "CFG-P026");
    assert!(Code::IdpInitiated.is_weakening());
    let rsa = SAML.replace(
        "strong_authn_contexts",
        "algorithms = [\"ES256\", \"RS256\"]\nstrong_authn_contexts",
    );
    let waived = provider_tolerated(&with_oidc(&rsa));
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::IdentityRsaAssertions]
    );
    assert!(waived[0].message.contains("« adfs »"));
}

/// RS256 authenticators: the same accepted deviation, off by default.
#[test]
fn p025_webauthn_rs256_is_a_logged_deviation() {
    let c = core_with(&format!("{LOGIN}{WEB}"));
    assert!(
        !c.core
            .as_ref()
            .unwrap()
            .web
            .as_ref()
            .unwrap()
            .webauthn_rs256
    );
    let c = core_with(&format!("{LOGIN}{WEB}webauthn_rs256 = true\n"));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let waived = provider_tolerated(&c);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::IdentityRsaAssertions]
    );
    assert!(waived[0].message.contains("webauthn_rs256"));
}

/// RSA tokens: a deviation tolerated per provider, logged at every start.
#[test]
fn p025_rsa_assertions_are_a_logged_deviation() {
    let text = OIDC.replace(
        "strong_amr",
        "algorithms = [\"ES256\", \"RS256\"]\nstrong_amr",
    );
    let c = with_oidc(&text);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let waived = provider_tolerated(&c);
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::IdentityRsaAssertions]
    );
    assert!(waived[0].message.contains("« entra »") && waived[0].message.contains("RS256"));
    let text = OIDC.replace("strong_amr", "tls_min_version = \"1.2\"\nstrong_amr");
    assert_eq!(
        provider_tolerated(&with_oidc(&text))
            .iter()
            .map(|v| v.code)
            .collect::<Vec<_>>(),
        vec![Code::DirectoryTls12]
    );
}

#[test]
fn oidc_rules() {
    for (from, to) in [
        ("name = \"entra\"", "name = \"corp\""),
        ("name = \"entra\"", "name = \"local\""),
        (
            "https://login.corp.example/tenant/v2.0",
            "http://login.corp.example/tenant/v2.0",
        ),
        (
            "token_endpoint = \"https://login.corp.example/tenant/oauth2/v2.0/token\"",
            "token_endpoint = \"https://user@login.corp.example/token\"",
        ),
        (
            "jwks_uri = \"https://login.corp.example/tenant/discovery/v2.0/keys\"",
            "",
        ),
        ("strong_amr", "algorithms = [\"HS256\"]\nstrong_amr"),
        ("strong_amr", "algorithms = []\nstrong_amr"),
        ("strong_amr", "scopes = [\"profile\"]\nstrong_amr"),
        ("strong_amr", "clock_skew_secs = 3600\nstrong_amr"),
        ("groups_claim = \"groups\"", ""),
        ("group = \"admins\"", "group = \"Admins\""),
        ("client_id = \"0f6c-ostena\"", "client_id = \"\""),
    ] {
        let text = OIDC.replace(from, to);
        assert_ne!(text, OIDC, "{to}");
        let codes = core_codes(&with_oidc(&text));
        assert_eq!(codes, vec![Code::CoreIdentity], "{to}");
    }
    // A provider needs the portal.
    let c = core_with(&format!("{LOGIN}{IDENTITY}{OIDC}"));
    assert_eq!(core_codes(&c), vec![Code::CoreIdentity]);
    // Unknown fields are refused.
    let text = OIDC.replace("strong_amr", "discovery = true\nstrong_amr");
    assert!(Config::from_toml_str(&format!("{CORE}{LOGIN}{WEB}{IDENTITY}{text}")).is_err());
}

// ---------------------------------------------------------------- write-once files

#[test]
fn p024_worm_disabled_is_refused_in_production() {
    assert_eq!(parse(CORE).core.unwrap().audit.worm, WormSetting::Required);
    let disabled = CORE.replace(
        "audit = { signing_key = { credential = \"audit.key\" } }",
        "audit = { signing_key = { credential = \"audit.key\" }, worm = \"disabled\" }",
    );
    let c = parse(&disabled);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), vec![Code::WormDisabled]);
    let dev = parse(&format!("mode = \"development\"\n{disabled}"));
    assert_eq!(
        dev.weakenings().iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::WormDisabled]
    );
    let unknown = CORE.replace(
        "audit = { signing_key = { credential = \"audit.key\" } }",
        "audit = { signing_key = { credential = \"audit.key\" }, worm = \"maybe\" }",
    );
    assert!(Config::from_toml_str(&unknown).is_err());
}

// ---------------------------------------------------------------- retention

/// The core without `[core.retention]`.
fn core_without_retention() -> String {
    CORE.replace(
        "retention = { recordings_days = 180, audit_days = 365, sessions_days = 365, accounts_days = 365 }\n",
        "",
    )
}

/// ADR-0033: in production, the core refuses to start until the retention
/// periods are chosen (`CFG-P034`); development applies short periods,
/// logged as a weakening.
#[test]
fn p034_retention_is_required_in_production() {
    let text = core_without_retention();
    assert_ne!(text, CORE);
    let c = parse(&text);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), vec![Code::RetentionUnset]);
    let message = c.validate_for_production().unwrap_err().to_string();
    assert!(
        message.contains("[CFG-P034] [core.retention] absente"),
        "{message}"
    );
    assert!(
        message.contains("180") && message.contains("365"),
        "{message}"
    );
    let core = c.core.as_ref().unwrap();
    assert_eq!(core.retention, None);
    assert_eq!(core.retention(), CoreRetentionConfig::DEVELOPMENT);
    let dev = parse(&format!("mode = \"development\"\n{text}"));
    assert_eq!(
        dev.weakenings().iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::RetentionUnset]
    );
    // Given, it is used as is.
    let given = parse(CORE).core.unwrap();
    assert_eq!(
        given.retention(),
        CoreRetentionConfig {
            recordings_days: 180,
            audit_days: 365,
            sessions_days: 365,
            accounts_days: 365,
        }
    );
}

/// ADR-0035: with `[core.ssh]`, the recordings are encrypted under
/// `recording_key`; without it they would be written in clear, refused in
/// production (`CFG-P035`) and logged in development.
#[test]
fn p035_recordings_in_clear_are_refused_in_production() {
    let ssh = "[core.ssh]\nuser_ca_key = { credential = \"u\" }\nhost_ca_key = { credential = \"h\" }\n\
               transcripts_dir = \"/var/lib/ostena/transcripts\"\ncommand_mac_key = { credential = \"m\" }\n";
    let c = core_with(ssh);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), vec![Code::RecordingsInClear]);
    let message = c.validate_for_production().unwrap_err().to_string();
    assert!(
        message.contains("[CFG-P035] core.ssh.recording_key"),
        "{message}"
    );
    let dev = parse(&format!("mode = \"development\"\n{CORE}{ssh}"));
    assert!(
        dev.weakenings()
            .iter()
            .any(|v| v.code == Code::RecordingsInClear)
    );
    // With the key, and former keys for reading.
    let c = core_with(&format!(
        "{ssh}recording_key = {{ credential = \"recording.key\" }}\n\
         recording_previous_keys = [{{ credential = \"recording-2026.key\" }}]\n"
    ));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let core = c.core.unwrap();
    let names: Vec<_> = core.keys().iter().map(|(n, _)| *n).collect();
    assert!(names.contains(&"core.ssh.recording_key"));
    assert!(names.contains(&"core.ssh.recording_previous_keys"));
    let ssh = core.ssh.unwrap();
    assert_eq!(
        ssh.recording_key,
        Some(KeySource::Credential("recording.key".into()))
    );
    assert_eq!(ssh.recording_previous_keys.len(), 1);
}

#[test]
fn retention_periods_are_bounded() {
    let with = |r: &str, a: &str, s: &str, u: &str| {
        let text = core_without_retention().replace(
            "audit = {",
            &format!(
                "retention = {{ recordings_days = {r}, audit_days = {a}, sessions_days = {s}, \
                 accounts_days = {u} }}\naudit = {{"
            ),
        );
        parse(&text)
    };
    assert_eq!(core_codes(&with("1", "30", "1", "1")), Vec::new());
    assert_eq!(
        core_codes(&with("1095", "3650", "1095", "3650")),
        Vec::new()
    );
    for (r, a, s, u) in [
        ("0", "30", "1", "1"),
        ("1096", "3650", "1", "1"),
        ("1", "29", "1", "1"),
        ("1", "3651", "1", "1"),
        ("1", "30", "0", "1"),
        ("1", "3650", "1096", "1"),
        ("1", "30", "1", "0"),
        ("1", "3650", "1", "3651"),
        // The chain is kept at least as long as what it proves.
        ("200", "180", "1", "1"),
        ("1", "180", "200", "1"),
    ] {
        let c = with(r, a, s, u);
        assert_eq!(core_codes(&c), vec![Code::CoreBounds], "{r} {a} {s} {u}");
    }
    // Every field is required, and no other is accepted.
    for text in [
        "retention = { recordings_days = 180, audit_days = 365, sessions_days = 365 }",
        "retention = { recordings_days = 180, audit_days = 365, accounts_days = 365 }",
        "retention = { recordings_days = 180, audit_days = 365, sessions_days = 365, \
         accounts_days = 365, logs_days = 1 }",
    ] {
        let toml = core_without_retention().replace("audit = {", &format!("{text}\naudit = {{"));
        assert!(Config::from_toml_str(&toml).is_err(), "{text}");
    }
    // Accounts erased before the chain is retired: a warning, no refusal.
    let warning = |u: &str| {
        let c = with("30", "365", "60", u);
        assert_eq!(core_codes(&c), Vec::new());
        assert_eq!(production_codes(&c), Vec::new());
        c.core.unwrap().retention().accounts_warning()
    };
    let w = warning("364").unwrap();
    assert_eq!(w.code.as_str(), "CFG-W002");
    assert!(w.message.contains("364") && w.message.contains("365"));
    assert!(warning("365").is_none());
}

// ---------------------------------------------------------------- time-stamps

#[test]
fn timestamping_is_checked() {
    let with = |extra: &str| {
        parse(&format!(
            "{}\n[core.audit.timestamping]\n{extra}",
            CORE.replace(
                "audit = { signing_key = { credential = \"audit.key\" } }",
                "[core.audit]\nsigning_key = { credential = \"audit.key\" }"
            )
        ))
    };
    let c = with("url = \"http://tsa.lab:318/tsr\"\nca = \"/etc/ostena/tsa.pem\"\n");
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    let ts = c.core.unwrap().audit.timestamping.unwrap();
    assert_eq!((ts.interval_secs, ts.timeout_secs), (600, 10));
    assert_eq!(
        ts.target().unwrap(),
        HttpTarget {
            host: "tsa.lab".into(),
            port: 318,
            path: "/tsr".into()
        }
    );
    for (url, ok) in [
        ("http://10.0.0.5", true),
        ("http://[fd00::5]:8080/a?b=c", true),
        ("https://tsa.lab/", false),
        ("http://user@tsa.lab/", false),
        ("http://tsa.lab:0/", false),
        ("http://tsa lab/", false),
        ("http:///x", false),
        ("http://[zz]/", false),
    ] {
        let c = with(&format!("url = \"{url}\"\nca = \"/a.pem\"\n"));
        assert_eq!(core_codes(&c).is_empty(), ok, "{url}");
    }
    let c = with("url = \"http://t/\"\nca = \"rel.pem\"\ninterval_secs = 10\ntimeout_secs = 0\n");
    assert_eq!(
        core_codes(&c),
        vec![Code::RelativePath, Code::CoreBounds, Code::CoreBounds]
    );
}

#[test]
fn v021_syslog_tls_settings_are_checked() {
    let output = |rest: &str| {
        parse(&format!(
            "[[audit.outputs]]\nkind = \"syslog\"\naddress = \"siem.example:6514\"\n{rest}"
        ))
    };
    let good = output(
        "tls = { ca = \"/etc/ostena/siem-ca.pem\", server_name = \"siem.example\", \
         certificate = \"/etc/ostena/core-siem.pem\", private_key = { credential = \"siem.key\" } }",
    );
    assert!(good.validate().is_ok());
    let Output::Syslog { tls: Some(tls), .. } = &good.audit.outputs[0] else {
        panic!("tls attendu");
    };
    assert_eq!(tls.server_name.as_deref(), Some("siem.example"));
    assert!(output("tls = { ca = \"/ca.pem\" }").validate().is_ok());
    for bad in [
        "transport = \"tcp\"\ntls = { ca = \"/ca.pem\" }",
        "tls = { ca = \"\" }",
        "tls = { ca = \"/ca.pem\", certificate = \"/c.pem\" }",
        "tls = { ca = \"/ca.pem\", private_key = { credential = \"k\" } }",
        "tls = { ca = \"/ca.pem\", certificate = \"/c.pem\", private_key = { file = \"/k.pem\" } }",
        "tls = { ca = \"/ca.pem\", server_name = \"a b\" }",
    ] {
        let codes = output(bad).validate().unwrap_err().codes();
        assert!(codes.contains(&Code::SyslogTls), "{bad} : {codes:?}");
    }
    assert!(Config::from_toml_str(
        "[[audit.outputs]]\nkind = \"syslog\"\naddress = \"a:1\"\ntls = { ca = \"/c\", unknown = 1 }"
    )
    .is_err());
}

#[test]
fn p023_role_cumulation_needs_a_justification_in_production() {
    // Default: separate roles, nothing to log.
    let c = parse(CORE);
    assert!(!c.core.as_ref().unwrap().admin.allow_role_cumulation);
    // Without a justification, or too short: refused in production, logged
    // in development.
    for extra in [
        "\n[core.admin]\nallow_role_cumulation = true\n",
        "\n[core.admin]\nallow_role_cumulation = true\n\
         role_cumulation_justification = \"  équipe de deux     \"\n",
    ] {
        let c = core_with(extra);
        assert_eq!(core_codes(&c), Vec::new());
        assert_eq!(production_codes(&c), vec![Code::RoleCumulation], "{extra}");
        assert_eq!(c.tolerated(), Vec::new());
        let dev = parse(&format!("mode = \"development\"\n{CORE}{extra}"));
        assert_eq!(
            dev.weakenings().iter().map(|v| v.code).collect::<Vec<_>>(),
            vec![Code::RoleCumulation]
        );
    }
    // Justified: accepted in production, logged at every start with its
    // justification.
    let c = core_with(
        "\n[core.admin]\nallow_role_cumulation = true\n\
         role_cumulation_justification = \"Deux administrateurs seulement sur ce site\"\n",
    );
    assert_eq!(production_codes(&c), Vec::new());
    let waived = c.tolerated();
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::RoleCumulation]
    );
    assert!(waived[0].message.contains("Deux administrateurs"));
    assert_eq!(Code::RoleCumulation.as_str(), "CFG-P023");
    assert!(Code::RoleCumulation.is_weakening());
    // A justification alone changes nothing.
    let c = core_with(
        "\n[core.admin]\nrole_cumulation_justification = \"Deux administrateurs seulement\"\n",
    );
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(c.tolerated(), Vec::new());
    // An unknown field is refused.
    assert!(Config::from_toml_str(&format!("{CORE}\n[core.admin]\nallow = true\n")).is_err());
}

// ---------------------------------------------------------------- Kerberos realms

const KERBEROS: &str = r#"
[[core.identity.kerberos]]
directory = "corp"
realm = "CORP.EXAMPLE"
service_principal = "HTTP/bastion.corp.example"
keytab = { credential = "corp-http.keytab" }
"#;

#[test]
fn kerberos_realms_are_read_with_safe_defaults() {
    let c = core_with(&format!("{IDENTITY}{KERBEROS}"));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    // The SHA-1 types of Active Directory are admitted: a deviation
    // logged at every start, never refused (ADR-0009, 2026-11-30).
    let waived = c.tolerated();
    assert_eq!(
        waived.iter().map(|v| v.code).collect::<Vec<_>>(),
        vec![Code::KerberosSha1]
    );
    assert!(waived[0].message.contains("« CORP.EXAMPLE »"));
    let identity = c.core.unwrap().identity.unwrap();
    let realm = &identity.kerberos[0];
    assert_eq!(realm.max_skew_secs, 300);
    assert!(!realm.require_sha2);
    assert_eq!(realm.admitted_realms(), vec!["CORP.EXAMPLE".to_owned()]);
    // `require_sha2`: RFC 8009 only, nothing to log.
    let c = core_with(&format!("{IDENTITY}{KERBEROS}require_sha2 = true\n"));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(c.tolerated(), Vec::new());
    assert!(c.core.unwrap().identity.unwrap().kerberos[0].require_sha2);
}

#[test]
fn kerberos_rules() {
    for (from, to) in [
        ("directory = \"corp\"", "directory = \"nowhere\""),
        ("realm = \"CORP.EXAMPLE\"", "realm = \"corp.example\""),
        (
            "service_principal = \"HTTP/bastion.corp.example\"",
            "service_principal = \"HTTP/bastion.corp.example@CORP.EXAMPLE\"",
        ),
        (
            "service_principal = \"HTTP/bastion.corp.example\"",
            "service_principal = \"HTTP//x\"",
        ),
        (
            "keytab = { credential = \"corp-http.keytab\" }",
            "keytab = { credential = \"corp-http.keytab\" }\nmax_skew_secs = 3600",
        ),
        (
            "keytab = { credential = \"corp-http.keytab\" }",
            "keytab = { credential = \"corp-http.keytab\" }\nclient_realms = [\"lab\"]",
        ),
    ] {
        let text = format!("{IDENTITY}{}", KERBEROS.replace(from, to));
        assert_eq!(
            core_codes(&core_with(&text)),
            vec![Code::CoreIdentity],
            "{to}"
        );
    }
    // A relative keytab path.
    let text = format!(
        "{IDENTITY}{}",
        KERBEROS.replace(
            "keytab = { credential = \"corp-http.keytab\" }",
            "keytab = { file = \"http.keytab\" }"
        )
    );
    assert_eq!(core_codes(&core_with(&text)), vec![Code::RelativePath]);
    // The same realm and principal twice.
    let text = format!("{IDENTITY}{KERBEROS}{KERBEROS}");
    assert_eq!(core_codes(&core_with(&text)), vec![Code::CoreIdentity]);
    // An unknown field.
    let text = format!("{IDENTITY}{KERBEROS}allow_ntlm = true\n");
    assert!(Config::from_toml_str(&format!("{CORE}{text}")).is_err());
}

const RADIUS: &str = r#"
[[core.identity.radius]]
name = "otp"
directories = ["corp"]
servers = ["radsec://otp1.corp.example", "radsec://[2001:db8::5]:2084"]
ca_bundle = "/etc/ostena/otp-ca.pem"
certificate = "/etc/ostena/otp-client.pem"
private_key = { credential = "otp-client.key" }
"#;

#[test]
fn radius_sources_are_read_with_safe_defaults() {
    let c = core_with(&format!("{IDENTITY}{RADIUS}"));
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(c.tolerated(), Vec::new());
    let identity = c.core.unwrap().identity.unwrap();
    let source = &identity.radius[0];
    assert_eq!(source.timeout_secs, 5);
    assert_eq!(source.nas_identifier, "ostena");
    assert_eq!(
        RadsecServer::parse(&source.servers[0]).unwrap(),
        RadsecServer {
            host: "otp1.corp.example".into(),
            port: 2083
        }
    );
    assert_eq!(RadsecServer::parse(&source.servers[1]).unwrap().port, 2084);
}

#[test]
fn radius_rules() {
    for (from, to) in [
        ("name = \"otp\"", "name = \"OTP\""),
        ("directories = [\"corp\"]", "directories = []"),
        ("directories = [\"corp\"]", "directories = [\"nowhere\"]"),
        (
            "directories = [\"corp\"]",
            "directories = [\"corp\", \"corp\"]",
        ),
        (
            "servers = [\"radsec://otp1.corp.example\", \"radsec://[2001:db8::5]:2084\"]",
            "servers = [\"radius://otp1.corp.example:1812\"]",
        ),
        (
            "servers = [\"radsec://otp1.corp.example\", \"radsec://[2001:db8::5]:2084\"]",
            "servers = []",
        ),
        (
            "servers = [\"radsec://otp1.corp.example\", \"radsec://[2001:db8::5]:2084\"]",
            "servers = [\"radsec://otp1.corp.example:0\"]",
        ),
        (
            "private_key = { credential = \"otp-client.key\" }",
            "private_key = { credential = \"otp-client.key\" }\ntimeout_secs = 60",
        ),
        (
            "private_key = { credential = \"otp-client.key\" }",
            "private_key = { credential = \"otp-client.key\" }\nnas_identifier = \"a b\"",
        ),
        (
            "private_key = { credential = \"otp-client.key\" }",
            "private_key = { credential = \"otp-client.key\" }\nserver_name = \"x/y\"",
        ),
    ] {
        let text = format!("{IDENTITY}{}", RADIUS.replace(from, to));
        assert_eq!(
            core_codes(&core_with(&text)),
            vec![Code::CoreIdentity],
            "{to}"
        );
    }
    // A relative path.
    let text = format!(
        "{IDENTITY}{}",
        RADIUS.replace("/etc/ostena/otp-ca.pem", "otp-ca.pem")
    );
    assert_eq!(core_codes(&core_with(&text)), vec![Code::RelativePath]);
    // The same directory in two sources.
    let text = format!(
        "{IDENTITY}{RADIUS}{}",
        RADIUS.replace("\"otp\"", "\"otp2\"")
    );
    assert_eq!(core_codes(&core_with(&text)), vec![Code::CoreIdentity]);
    // No shared secret exists: an unknown field.
    let text = format!("{IDENTITY}{RADIUS}secret = \"testing123\"\n");
    assert!(Config::from_toml_str(&format!("{CORE}{text}")).is_err());
}

// ---------------------------------------------------------------- [agent.rdp]

const RDP: &str = "\n[agent.rdp]\naccounts_dir = \"/etc/ostena/rdp-accounts\"\n";

#[test]
fn agent_web_section() {
    let c = parse(&format!("{AGENT}\n[agent.web]\n"));
    assert_eq!(
        c.agent.as_ref().unwrap().web,
        Some(AgentWebConfig::default())
    );
    assert!(c.validate().is_ok());
    let c = parse(&format!(
        "{AGENT}\n[agent.web]\nca_bundle = \"/etc/ostena/web-ca.pem\"\n"
    ));
    assert!(c.validate().is_ok());
    let c = parse(&format!(
        "{AGENT}\n[agent.web]\nca_bundle = \"relatif.pem\"\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
    assert!(Config::from_toml_str(&format!("{AGENT}\n[agent.web]\nother = 1\n")).is_err());
    let c = parse(&format!(
        "{AGENT}\n[agent.web]\naccounts_dir = \"relatif\"\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
    let c = parse(&format!(
        "{AGENT}\n[agent.web]\naccounts_dir = \"/etc/ostena/web-accounts\"\n"
    ));
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), []);
    let c = parse(&format!(
        "{AGENT}\n[agent.web]\nsecret_storage = \"plain\"\n"
    ));
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), vec![Code::RdpSecretsInClear]);
}

fn agent_rdp(extra: &str) -> Config {
    parse(&format!("{AGENT}{RDP}{extra}"))
}

#[test]
fn rdp_section_parses_with_safe_defaults() {
    let c = agent_rdp(
        "\n[[agent.rdp.kerberos]]\nrealm = \"CORP.EXAMPLE.TEST\"\n\
         kdcs = [\"dc1.corp.example.test:88\", \"[2001:db8::1]:88\"]\n",
    );
    assert!(c.validate_for_production().is_ok());
    let rdp = c.agent.as_ref().unwrap().rdp.as_ref().unwrap();
    assert_eq!(rdp.secret_storage, SecretStorage::Platform);
    assert_eq!(rdp.workstation(), "OSTENA");
    assert_eq!(rdp.connect_timeout_secs, 15);
    assert_eq!(rdp.kerberos[0].kdcs.len(), 2);
    // No [agent.rdp]: no RDP.
    assert!(parse(AGENT).agent.unwrap().rdp.is_none());
    // Unknown fields refused.
    let text = format!("{AGENT}{RDP}password = \"x\"\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v022_rdp_bounds_realms_and_kdcs() {
    for (extra, n) in [
        ("connect_timeout_secs = 4\n", 1),
        ("connect_timeout_secs = 61\n", 1),
        ("workstation = \"\"\n", 1),
        ("workstation = \"NOM-BIEN-TROP-LONG\"\n", 1),
        ("workstation = \"a b\"\n", 1),
        (
            "[[agent.rdp.kerberos]]\nrealm = \"\"\nkdcs = [\"dc:88\"]\n",
            1,
        ),
        ("[[agent.rdp.kerberos]]\nrealm = \"CORP\"\nkdcs = []\n", 1),
        (
            "[[agent.rdp.kerberos]]\nrealm = \"CORP\"\nkdcs = [\"dc\", \"dc:0\"]\n",
            2,
        ),
        (
            "[[agent.rdp.kerberos]]\nrealm = \"CORP\"\nkdcs = [\"dc:88\"]\n\
             [[agent.rdp.kerberos]]\nrealm = \"corp\"\nkdcs = [\"dc:88\"]\n",
            1,
        ),
    ] {
        let c = agent_rdp(extra);
        assert_eq!(agent_codes(&c), vec![Code::AgentRdp; n], "{extra}");
    }
    let c = agent_rdp("workstation = \"OST-GW01\"\nconnect_timeout_secs = 60\n");
    assert!(c.validate().is_ok());
    let c = parse(&format!(
        "{AGENT}\n[agent.rdp]\naccounts_dir = \"relatif\"\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
}

#[test]
fn laps_needs_ldaps_servers_and_ntlm() {
    let laps = |extra: &str| {
        parse(&format!(
            "{AGENT}{RDP}[agent.rdp.laps]\n\
             servers = [\"dc1.corp.example.test:636\"]\n\
             base_dn = \"DC=corp,DC=example,DC=test\"\n\
             bind = \"laps@corp.example.test\"\n\
             ca_bundle = \"/etc/ostena/ad-ca.pem\"\n{extra}\n[rdp]\nntlm_fallback = true\npassword_delegation = false\n"
        ))
    };
    let mut c = laps("");
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), []);
    let read = c.agent.as_ref().unwrap().rdp.as_ref().unwrap();
    assert_eq!(read.laps.as_ref().unwrap().timeout_secs, 5);
    // A local account has no Kerberos: without NTLM no session would open.
    c.rdp.ntlm_fallback = false;
    assert_eq!(agent_codes(&c), vec![Code::AgentRdp]);
    assert_eq!(
        agent_codes(&laps("timeout_secs = 31")),
        vec![Code::AgentRdp]
    );
    let c = laps("tls_min_version = \"1.2\"");
    assert!(c.validate_for_production().is_ok());
    assert!(tolerated_codes(&c).contains(&Code::DirectoryTls12));
    let mut c = laps("");
    let edit = c.agent.as_mut().unwrap().rdp.as_mut().unwrap();
    let edit = edit.laps.as_mut().unwrap();
    edit.servers = vec!["ldaps://dc1".into()];
    edit.bind.clear();
    edit.ca_bundle = "ad-ca.pem".into();
    assert_eq!(
        agent_codes(&c),
        vec![Code::RelativePath, Code::AgentRdp, Code::AgentRdp]
    );
}

#[test]
fn upstream_gateways_are_joined_with_kerberos_only() {
    let gateway = |edit: fn(&mut AgentUpstreamGateway)| {
        let mut c = agent_rdp(
            "[[agent.rdp.kerberos]]\nrealm = \"CORP.EXAMPLE.TEST\"\n\
             kdcs = [\"dc1.corp.example.test:88\"]\n\
             [[agent.rdp.gateways]]\nserver = \"rdgw.corp.example.test:443\"\n\
             account = \"ostena@corp.example.test\"\nnetworks = [\"10.20.0.0/16\", \"2001:db8::7\"]\n\
             ca_bundle = \"/etc/ostena/ad-ca.pem\"\n",
        );
        edit(&mut c.agent.as_mut().unwrap().rdp.as_mut().unwrap().gateways[0]);
        c
    };
    let c = gateway(|g| assert_eq!(g.target_by, UpstreamTargetBy::Address));
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), []);
    let c = gateway(|g| g.account = "corp\\ostena".into());
    assert_eq!(agent_codes(&c), []);
    let c = gateway(|g| g.tls_min_version = DirectoryTlsVersion::Tls12);
    assert!(c.validate_for_production().is_ok());
    assert!(tolerated_codes(&c).contains(&Code::DirectoryTls12));
    let refused: [fn(&mut AgentUpstreamGateway); 8] = [
        |g| g.server = "10.0.0.1:443".into(),
        |g| g.server = "rdgw.corp.example.test".into(),
        // Without a realm, only NTLM would be left.
        |g| g.account = "ostena".into(),
        |g| g.account = "ostena@other.test".into(),
        |g| g.account = "@corp.example.test".into(),
        |g| g.networks.clear(),
        |g| g.networks = vec!["srv1.corp.example.test".into()],
        |g| g.networks = vec!["10.0.0.0/x".into()],
    ];
    for edit in refused {
        assert_eq!(agent_codes(&gateway(edit)), vec![Code::AgentRdp]);
    }
    let c = gateway(|g| g.ca_bundle = "ca.pem".into());
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
}

#[test]
fn entra_id_is_an_application_of_the_tenant() {
    let entra = |edit: fn(&mut AgentEntraConfig)| {
        let mut c = agent_rdp(
            "[agent.rdp.entra]\ntenant = \"11111111-2222-3333-4444-555555555555\"\n\
             client_id = \"AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee\"\n\
             redirect_uri = \"https://bastion.example.test/signin.html\"\n\
             ca_bundle = \"/etc/ostena/entra-ca.pem\"\n",
        );
        let rdp = c.agent.as_mut().unwrap().rdp.as_mut().unwrap();
        edit(rdp.entra.as_mut().unwrap());
        c
    };
    let c = entra(|e| {
        assert_eq!(e.authority, "https://login.microsoftonline.com");
        assert_eq!(e.timeout_secs, 10);
    });
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), []);
    assert_eq!(
        agent_codes(&entra(|e| e.authority = "https://login.example:8443".into())),
        []
    );
    let c = entra(|e| e.tls_min_version = DirectoryTlsVersion::Tls12);
    assert!(c.validate_for_production().is_ok());
    assert!(tolerated_codes(&c).contains(&Code::DirectoryTls12));
    let refused: [fn(&mut AgentEntraConfig); 8] = [
        // Any tenant could sign in.
        |e| e.tenant = "common".into(),
        |e| e.client_id = "11111111-2222-3333-4444-55555555555g".into(),
        |e| e.redirect_uri = "http://bastion.example.test/signin.html".into(),
        |e| e.redirect_uri = "https://bastion.example.test/".into(),
        |e| e.authority = "https://login.example/tenant".into(),
        |e| e.authority = "https://login.example/".into(),
        |e| e.authority = "http://login.example".into(),
        |e| e.timeout_secs = 31,
    ];
    for edit in refused {
        assert_eq!(agent_codes(&entra(edit)), vec![Code::AgentRdp]);
    }
    let c = entra(|e| e.ca_bundle = "ca.pem".into());
    assert_eq!(agent_codes(&c), vec![Code::RelativePath]);
}

#[test]
fn p028_secrets_in_clear() {
    let c = agent_rdp("secret_storage = \"plain\"\n");
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), vec![Code::RdpSecretsInClear]);
    let c = agent_rdp("secret_storage = \"platform\"\n");
    assert_eq!(production_codes(&c), Vec::new());
}

#[test]
fn p008_rdp_secrets_through_the_injected_checker() {
    let dir = TempDir::new("agent-rdp-perms");
    let accounts = dir.0.join("rdp-accounts");
    std::fs::create_dir(&accounts).unwrap();
    std::fs::write(accounts.join("corp%5cadmin.cred"), b"x").unwrap();
    std::fs::write(accounts.join("notes.txt"), b"x").unwrap();
    let text = format!(
        // A literal string: a Windows path keeps its backslashes.
        "{AGENT}\n[agent.rdp]\naccounts_dir = '{}'\n",
        accounts.display()
    );
    let path = dir.write(&text);
    let ok = FakeChecker {
        writable: vec![],
        exposed: vec![],
    };
    assert!(load_with(&path, &ok).is_ok());
    let exposed = FakeChecker {
        writable: vec![],
        exposed: vec![
            accounts.join("corp%5cadmin.cred"),
            accounts.join("notes.txt"),
        ],
    };
    assert_eq!(
        load_with(&path, &exposed).unwrap_err().codes(),
        vec![Code::PrivateKeyExposed]
    );
    let open = FakeChecker {
        writable: vec![accounts.clone()],
        exposed: vec![],
    };
    assert_eq!(
        load_with(&path, &open).unwrap_err().codes(),
        vec![Code::PrivateKeyExposed]
    );
}

#[test]
fn core_approval_ttl_is_bounded() {
    let audit = "audit = { signing_key = { credential = \"audit.key\" } }";
    let c = parse(CORE);
    assert_eq!(c.core.as_ref().unwrap().approval.request_ttl_secs, 3_600);
    for (ttl, ok) in [(300, true), (86_400, true), (299, false), (86_401, false)] {
        let c = parse(&core_audit(&format!(
            "{audit}\napproval = {{ request_ttl_secs = {ttl} }}"
        )));
        let expected = if ok { vec![] } else { vec![Code::CoreBounds] };
        assert_eq!(core_codes(&c), expected, "{ttl}");
    }
    let text = core_audit(&format!("{audit}\napproval = {{ ttl = 300 }}"));
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn core_approval_ticket_formats_are_checked() {
    let audit = "audit = { signing_key = { credential = \"audit.key\" } }";
    assert_eq!(parse(CORE).core.unwrap().approval.ticket_formats.len(), 0);
    let nine = ["\"INC#\""; 9].join(", ");
    for (formats, ok) in [
        ("", true),
        ("\"INC#{7}\", \"CHG-#{1,8}\"", true),
        ("\"INC[0-9]+\"", false),
        ("\"INC#{7}\", \"\"", false),
        ("\"TOUJOURS\"", false),
        (nine.as_str(), false),
    ] {
        let c = parse(&core_audit(&format!(
            "{audit}\napproval = {{ ticket_formats = [{formats}] }}"
        )));
        let expected = if ok { vec![] } else { vec![Code::CoreBounds] };
        assert_eq!(core_codes(&c), expected, "{formats}");
    }
}

// ------------------------------------------- [core.approval.emergency], webhook

const EMERGENCY_WEB: &str =
    "[core.web]\nlisten = \"0.0.0.0:443\"\norigin = \"https://bastion.example\"\n";

#[test]
fn v012_emergency_bounds() {
    use super::CoreEmergencyConfig;
    assert!(parse(CORE).core.unwrap().approval.emergency.is_none());
    let bounds = |c: &Config| core_codes(c).contains(&Code::CoreBounds);
    let with = |fields: &str| {
        core_with(&format!(
            "[core.approval.emergency]\n{fields}\n{EMERGENCY_WEB}"
        ))
    };
    let c = with("");
    assert!(!bounds(&c), "{:?}", c.validate());
    assert_eq!(
        c.core.unwrap().approval.emergency,
        Some(CoreEmergencyConfig::default())
    );
    assert!(!bounds(&with(
        "max_secs = 14400\nper_person_per_day = 10\ntotal_per_day = 100\nreview_hours = 168"
    )));
    for bad in [
        "max_secs = 299",
        "max_secs = 14401",
        "per_person_per_day = 0",
        "per_person_per_day = 11\ntotal_per_day = 20",
        // Fewer for everybody than for one person.
        "per_person_per_day = 5\ntotal_per_day = 4",
        "total_per_day = 101",
        "review_hours = 0",
        "review_hours = 169",
    ] {
        assert!(bounds(&with(bad)), "{bad}");
    }
    // Without the portal, nobody could open one nor review it.
    assert!(bounds(&core_with("[core.approval.emergency]\n")));
}

/// `CFG-P040`: an emergency access must alert someone, and be recorded.
#[test]
fn p040_emergency_needs_a_collector_and_recordings() {
    let text = format!("[core.approval.emergency]\n{EMERGENCY_WEB}");
    let unwatched = |c: &Config| {
        production_codes(c)
            .into_iter()
            .filter(|c| *c == Code::EmergencyUnwatched)
            .count()
    };
    assert_eq!(unwatched(&core_with(&text)), 2);
    let siem = "[[audit.outputs]]\nkind = \"syslog\"\naddress = \"siem:6514\"\n\
                transport = \"tls\"\ntls = { ca = \"/etc/ostena/siem.pem\" }\n";
    assert_eq!(unwatched(&core_with(&format!("{text}{siem}"))), 1);
    assert_eq!(unwatched(&core_with(siem)), 0);
}

#[test]
fn v012_ticket_webhook() {
    let with = |fields: &str| {
        core_with(&format!(
            "[core.approval]\nticket_formats = [\"INC#{{7}}\"]\n\
             [core.approval.ticket_webhook]\nca = \"/etc/ostena/itsm.pem\"\n{fields}"
        ))
    };
    let good = "url = \"https://itsm.example/check\"\nnetworks = [\"10.1.0.0/24\"]\n\
                hmac_key = { credential = \"itsm.key\" }";
    let c = with(good);
    assert_eq!(core_codes(&c), Vec::new());
    let core = c.core.unwrap();
    assert!(
        core.keys()
            .iter()
            .any(|(name, _)| *name == "core.approval.ticket_webhook.hmac_key")
    );
    let webhook = core.approval.ticket_webhook.unwrap();
    assert_eq!((webhook.timeout_ms, webhook.send_requester), (5_000, false));
    for bad in [
        good.replace("https://", "http://"),
        good.replace("[\"10.1.0.0/24\"]", "[]"),
        // Nothing to tell the core from anybody else.
        good.replace("hmac_key = { credential = \"itsm.key\" }", ""),
        format!("{good}\ncertificate = \"/etc/ostena/itsm-client.pem\""),
        format!("{good}\ntimeout_ms = 10001"),
        format!("{good}\ntimeout_ms = 499"),
    ] {
        assert_eq!(core_codes(&with(&bad)), vec![Code::CoreBounds], "{bad}");
    }
    // Without a format, no request carries a ticket.
    let c = core_with(&format!(
        "[core.approval.ticket_webhook]\nca = \"/etc/ostena/itsm.pem\"\n{good}"
    ));
    assert_eq!(core_codes(&c), vec![Code::CoreBounds]);
}

// ---------------------------------------------------------------- [core.notice]

#[test]
fn v023_notice_section() {
    // Absent: the template, no violation (the warning comes at the start).
    assert!(parse(CORE).core.unwrap().notice.is_none());
    for ok in [
        "[core.notice]\nfr = \"Texte\"\n",
        "[core.notice]\nfr = \"Texte\"\nen = \"Text\"\n",
        "[core.notice]\nfr_file = \"/etc/ostena/notice.fr.txt\"\nen_file = \"/etc/ostena/notice.en.txt\"\n",
        "[core.notice]\nfr = \"\"\"\nLigne 1\nLigne 2\n\"\"\"\n",
    ] {
        assert_eq!(core_codes(&core_with(ok)), Vec::new(), "{ok}");
    }
    for bad in [
        "[core.notice]\n",
        "[core.notice]\nen = \"Text\"\n",
        "[core.notice]\nfr = \"Texte\"\nfr_file = \"/etc/ostena/notice.fr.txt\"\n",
        "[core.notice]\nfr = \"Texte\"\nen = \"a\"\nen_file = \"/b\"\n",
        "[core.notice]\nfr = \"  \"\n",
        "[core.notice]\nfr = \"a\\u001b[2Jb\"\n",
        "[core.notice]\nfr = \"a\\u202Eb\"\n",
    ] {
        assert_eq!(core_codes(&core_with(bad)), vec![Code::CoreNotice], "{bad}");
    }
    let long = format!("[core.notice]\nfr = \"{}\"\n", "a".repeat(4097));
    assert_eq!(core_codes(&core_with(&long)), vec![Code::CoreNotice]);
    assert_eq!(
        core_codes(&core_with("[core.notice]\nfr_file = \"notice.txt\"\n")),
        vec![Code::RelativePath]
    );
    assert_eq!(
        Config::from_toml_str(&format!("{CORE}[core.notice]\nfr = \"a\"\nunknown = 1\n"))
            .unwrap_err()
            .codes(),
        vec![Code::Parse]
    );
    // Never a production refusal.
    assert_eq!(
        production_codes(&core_with("[core.notice]\nfr = \"[[à compléter]]\"\n")),
        Vec::new()
    );
}

// ---------------------------------------------------------------- [agent.rdp_native]

const RDP_NATIVE: &str =
    "\n[agent.rdp_native]\nlisten = [\"10.20.0.5:3389\"]\nnames = [\"gw01.corp.example.test\"]\n";

fn agent_rdp_native(extra: &str) -> Config {
    parse(&format!("{AGENT}{RDP}{RDP_NATIVE}{extra}"))
}

fn tolerated_codes(c: &Config) -> Vec<Code> {
    c.tolerated().iter().map(|v| v.code).collect()
}

#[test]
fn rdp_native_is_off_by_default_and_parses_with_safe_defaults() {
    assert!(parse(AGENT).agent.unwrap().rdp_native.is_none());
    assert_eq!(tolerated_codes(&agent_rdp("")), Vec::new());
    let c = agent_rdp_native("");
    assert!(c.validate_for_production().is_ok());
    let native = c.agent.as_ref().unwrap().rdp_native.as_ref().unwrap();
    assert_eq!(native.max_unauthenticated, 16);
    assert_eq!(native.max_unauthenticated_per_source, 4);
    assert_eq!(native.login_grace_secs, 30);
    assert!(!native.tls12_clients);
    // The direct door is an accepted deviation, logged at every start.
    assert_eq!(tolerated_codes(&c), vec![Code::RdpNativeDirect]);
    let text = format!("{AGENT}{RDP}{RDP_NATIVE}password = \"x\"\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v023_rdp_native_addresses_names_and_bounds() {
    for (extra, n) in [
        ("max_unauthenticated = 0\n", 1),
        ("max_unauthenticated_per_source = 257\n", 1),
        ("login_grace_secs = 4\n", 1),
        ("login_grace_secs = 121\n", 1),
    ] {
        let c = agent_rdp_native(extra);
        assert_eq!(agent_codes(&c), vec![Code::AgentRdpNative; n], "{extra}");
    }
    for (section, n) in [
        ("listen = []\nnames = [\"gw\"]\n", 1),
        ("listen = [\"gw01:3389\"]\nnames = [\"gw\"]\n", 1),
        ("listen = [\"10.0.0.1:0\"]\nnames = [\"gw\"]\n", 1),
        ("listen = [\"10.0.0.1:3389\"]\nnames = []\n", 1),
        (
            "listen = [\"10.0.0.1:3389\"]\nnames = [\"10.0.0.1\", \"a b\"]\n",
            2,
        ),
    ] {
        let c = parse(&format!("{AGENT}{RDP}\n[agent.rdp_native]\n{section}"));
        assert_eq!(agent_codes(&c), vec![Code::AgentRdpNative; n], "{section}");
    }
    // The session towards the target needs the driver.
    let c = parse(&format!("{AGENT}{RDP_NATIVE}"));
    assert_eq!(agent_codes(&c), vec![Code::AgentRdpNative]);
    let c = parse(&format!(
        "{AGENT}{RDP}\n[agent.rdp_native]\nlisten = [\"[2001:db8::5]:3390\"]\nnames = [\"gw\"]\n"
    ));
    assert!(c.validate().is_ok());
}

#[test]
fn p029_unspecified_listen_address() {
    for address in ["0.0.0.0:3389", "[::]:3389"] {
        let c = parse(&format!(
            "{AGENT}{RDP}\n[agent.rdp_native]\nlisten = [\"10.0.0.1:3389\", \"{address}\"]\n\
             names = [\"gw\"]\n"
        ));
        assert!(c.validate().is_ok());
        assert_eq!(production_codes(&c), vec![Code::NativeListenUnspecified]);
    }
    assert_eq!(production_codes(&agent_rdp_native("")), Vec::new());
}

#[test]
fn p030_tls12_clients_is_tolerated_and_logged() {
    let c = agent_rdp_native("tls12_clients = true\n");
    assert!(c.validate_for_production().is_ok());
    assert_eq!(
        tolerated_codes(&c),
        vec![Code::RdpNativeDirect, Code::NativeTls12]
    );
}

// ---------------------------------------------------------------- [agent.vnc], [agent.vnc_native]

const VNC: &str = "\n[agent.vnc]\n";
const VNC_NATIVE: &str =
    "\n[agent.vnc_native]\nlisten = [\"10.20.0.5:5900\"]\nnames = [\"gw01.corp.example.test\"]\n";

#[test]
fn vnc_is_off_by_default_and_parses_with_safe_defaults() {
    let agent = parse(AGENT).agent.unwrap();
    assert!(agent.vnc.is_none() && agent.vnc_native.is_none());
    let c = parse(&format!("{AGENT}{VNC}"));
    assert!(c.validate_for_production().is_ok());
    let vnc = c.agent.as_ref().unwrap().vnc.as_ref().unwrap();
    assert_eq!(vnc.connect_timeout_secs, 10);
    assert_eq!(vnc.secret_storage, SecretStorage::Platform);
    assert!(vnc.accounts_dir.is_none() && vnc.pki_ca_bundle.is_none());
    let c = parse(&format!("{AGENT}{VNC}{VNC_NATIVE}"));
    assert!(c.validate().is_ok());
    let native = c.agent.as_ref().unwrap().vnc_native.as_ref().unwrap();
    assert_eq!(
        (
            native.max_unauthenticated,
            native.max_unauthenticated_per_source,
            native.login_grace_secs
        ),
        (16, 4, 30)
    );
    assert_eq!(tolerated_codes(&c), Vec::new());
}

#[test]
fn v025_vnc_delay_and_paths() {
    for (extra, codes) in [
        ("connect_timeout_secs = 1\n", vec![Code::AgentVnc]),
        ("connect_timeout_secs = 61\n", vec![Code::AgentVnc]),
        ("accounts_dir = \"vnc\"\n", vec![Code::RelativePath]),
        ("pki_ca_bundle = \"ca.pem\"\n", vec![Code::RelativePath]),
    ] {
        let c = parse(&format!("{AGENT}{VNC}{extra}"));
        assert_eq!(agent_codes(&c), codes, "{extra}");
    }
}

#[test]
fn v026_vnc_native_addresses_names_bounds_and_driver() {
    for (extra, n) in [
        ("max_unauthenticated = 0\n", 1),
        ("max_unauthenticated_per_source = 257\n", 1),
        ("login_grace_secs = 121\n", 1),
    ] {
        let c = parse(&format!("{AGENT}{VNC}{VNC_NATIVE}{extra}"));
        assert_eq!(agent_codes(&c), vec![Code::AgentVncNative; n], "{extra}");
    }
    for (section, n) in [
        ("listen = []\nnames = [\"gw\"]\n", 1),
        ("listen = [\"gw01:5900\"]\nnames = [\"gw\"]\n", 1),
        (
            "listen = [\"10.0.0.1:5900\"]\nnames = [\"10.0.0.1\", \"a b\"]\n",
            2,
        ),
    ] {
        let c = parse(&format!("{AGENT}{VNC}\n[agent.vnc_native]\n{section}"));
        assert_eq!(agent_codes(&c), vec![Code::AgentVncNative; n], "{section}");
    }
    // The session towards the target needs the driver.
    let c = parse(&format!("{AGENT}{VNC_NATIVE}"));
    assert_eq!(agent_codes(&c), vec![Code::AgentVncNative]);
    // Never the address of the native RDP listener.
    let c = parse(&format!(
        "{AGENT}{RDP}{RDP_NATIVE}{VNC}\n[agent.vnc_native]\nlisten = [\"10.20.0.5:3389\"]\n\
         names = [\"gw\"]\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::AgentVncNative]);
}

#[test]
fn vnc_native_is_admitted_in_production_now_recorded() {
    let c = parse(&format!("{AGENT}{VNC}{VNC_NATIVE}"));
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), Vec::<Code>::new());
    let c = parse(&format!(
        "{AGENT}{VNC}\n[agent.vnc_native]\nlisten = [\"0.0.0.0:5900\"]\nnames = [\"gw\"]\n"
    ));
    assert_eq!(production_codes(&c), vec![Code::NativeListenUnspecified]);
    let c = parse(&format!("{AGENT}{VNC}secret_storage = \"plain\"\n"));
    assert_eq!(production_codes(&c), vec![Code::RdpSecretsInClear]);
}

// ---------------------------------------------------------------- [agent.rd_gateway]

const RD_GATEWAY: &str =
    "\n[agent.rd_gateway]\nlisten = [\"10.20.0.5:443\"]\nnames = [\"rdg.corp.example.test\"]\n";

/// ADR-0028, door 3: off by default, PAA cookie only, WebSocket on.
#[test]
fn rd_gateway_is_off_by_default_and_parses_with_safe_defaults() {
    assert!(parse(AGENT).agent.unwrap().rd_gateway.is_none());
    let c = parse(&format!("{AGENT}{RDP}{RD_GATEWAY}"));
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), Vec::new());
    let gateway = c.agent.as_ref().unwrap().rd_gateway.as_ref().unwrap();
    assert!(gateway.websocket && !gateway.basic && !gateway.tls12_clients);
    assert_eq!(
        (
            gateway.max_unauthenticated,
            gateway.max_unauthenticated_per_source,
            gateway.login_grace_secs,
            gateway.max_parked
        ),
        (16, 4, 30, 16)
    );
    let text = format!("{AGENT}{RDP}{RD_GATEWAY}ntlm = true\n");
    assert_eq!(
        Config::from_toml_str(&text).unwrap_err().codes(),
        vec![Code::Parse]
    );
}

#[test]
fn v027_rd_gateway_addresses_names_bounds_and_driver() {
    for (extra, n) in [
        ("max_unauthenticated = 0\n", 1),
        ("max_unauthenticated_per_source = 257\n", 1),
        ("login_grace_secs = 4\n", 1),
        ("max_parked = 0\n", 1),
        ("max_parked = 257\n", 1),
    ] {
        let c = parse(&format!("{AGENT}{RDP}{RD_GATEWAY}{extra}"));
        assert_eq!(agent_codes(&c), vec![Code::AgentRdGateway; n], "{extra}");
    }
    for (section, n) in [
        ("listen = []\nnames = [\"gw\"]\n", 1),
        ("listen = [\"rdg:443\"]\nnames = [\"gw\"]\n", 1),
        ("listen = [\"10.0.0.1:443\"]\nnames = [\"10.0.0.1\"]\n", 1),
    ] {
        let c = parse(&format!("{AGENT}{RDP}\n[agent.rd_gateway]\n{section}"));
        assert_eq!(agent_codes(&c), vec![Code::AgentRdGateway; n], "{section}");
    }
    // The inner connection goes to the native server, on the driver.
    let c = parse(&format!("{AGENT}{RD_GATEWAY}"));
    assert_eq!(agent_codes(&c), vec![Code::AgentRdGateway]);
    // Never the address of another native listener.
    let c = parse(&format!(
        "{AGENT}{RDP}{RDP_NATIVE}\n[agent.rd_gateway]\nlisten = [\"10.20.0.5:3389\"]\n\
         names = [\"gw\"]\n"
    ));
    assert_eq!(agent_codes(&c), vec![Code::AgentRdGateway]);
    // Next to the direct door, on its own port.
    let c = parse(&format!("{AGENT}{RDP}{RDP_NATIVE}{RD_GATEWAY}"));
    assert!(c.validate().is_ok());
}

#[test]
fn rd_gateway_unspecified_address_and_tls12() {
    let c = parse(&format!(
        "{AGENT}{RDP}\n[agent.rd_gateway]\nlisten = [\"[::]:443\"]\nnames = [\"gw\"]\n"
    ));
    assert!(c.validate().is_ok());
    assert_eq!(production_codes(&c), vec![Code::NativeListenUnspecified]);
    let c = parse(&format!("{AGENT}{RDP}{RD_GATEWAY}tls12_clients = true\n"));
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), vec![Code::NativeTls12]);
}

// ------------------------------------------------------- core.rdp_files

const RDP_FILES: &str = "[core.rdp_files]\npublisher_certificate = \"/etc/ostena/rdp-publisher.pem\"\n\
                         publisher_private_key = { credential = \"rdp-publisher.key\" }\n";

/// ADR-0028: the signed `.rdp` files, ECDSA, 60 s, port 3389 by default.
#[test]
fn rdp_files_parse_with_safe_defaults() {
    assert!(parse(CORE).core.unwrap().rdp_files.is_none());
    let c = core_with(RDP_FILES);
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), Vec::new());
    assert_eq!(tolerated_codes(&c), Vec::new());
    let files = c.core.unwrap().rdp_files.unwrap();
    assert_eq!(files.ttl_secs, 60);
    assert!(files.sign);
    assert_eq!(files.signature, RdpFileSignatureSetting::Ecdsa);
    assert_eq!(files.direct_port, 3389);
    assert_eq!(files.mode, RdpFileModeSetting::Direct);
    assert_eq!(files.gateway_port, 443);
    let c = core_with(&format!(
        "{RDP_FILES}mode = \"gateway\"\ngateway_port = 8443\n"
    ));
    assert_eq!(core_codes(&c), Vec::new());
    let files = c.core.unwrap().rdp_files.unwrap();
    assert_eq!(
        (files.mode, files.gateway_port),
        (RdpFileModeSetting::Gateway, 8443)
    );
    let text = format!("{CORE}{RDP_FILES}mode = \"proxy\"\n");
    assert!(Config::from_toml_str(&text).is_err());
}

/// The life of the grant is that the verifier admits; the publisher is
/// required to sign.
#[test]
fn rdp_files_bounds_and_publisher() {
    for ttl in [29, 301] {
        let c = core_with(&format!("{RDP_FILES}ttl_secs = {ttl}\n"));
        assert_eq!(core_codes(&c), vec![Code::CoreBounds], "{ttl}");
    }
    for ttl in [30, 300] {
        assert_eq!(
            core_codes(&core_with(&format!("{RDP_FILES}ttl_secs = {ttl}\n"))),
            Vec::new()
        );
    }
    let c = core_with("[core.rdp_files]\n");
    assert_eq!(core_codes(&c), vec![Code::CoreBounds]);
    let c = core_with(&format!("{RDP_FILES}direct_port = 0\n"));
    assert_eq!(core_codes(&c), vec![Code::CoreBounds]);
    let c = core_with(&format!("{RDP_FILES}gateway_port = 0\n"));
    assert_eq!(core_codes(&c), vec![Code::CoreBounds]);
    let c = core_with(
        "[core.rdp_files]\npublisher_certificate = \"relative.pem\"\n\
                       publisher_private_key = { credential = \"k\" }\n",
    );
    assert_eq!(core_codes(&c), vec![Code::RelativePath]);
}

/// `sign = false` is refused in production (`CFG-P032`), logged in
/// development.
#[test]
fn p032_unsigned_rdp_files_are_refused_in_production() {
    let c = core_with("[core.rdp_files]\nsign = false\n");
    assert_eq!(core_codes(&c), Vec::new());
    assert_eq!(production_codes(&c), vec![Code::RdpFilesUnsigned]);
    let message = c.validate_for_production().unwrap_err().to_string();
    assert!(
        message.contains("[CFG-P032] core.rdp_files.sign"),
        "{message}"
    );
    let dev = parse(&format!(
        "mode = \"development\"\n{CORE}[core.rdp_files]\nsign = false\n"
    ));
    assert!(
        dev.weakenings()
            .iter()
            .any(|v| v.code == Code::RdpFilesUnsigned)
    );
}

/// RSA is the accepted fallback: admitted in production, logged at every
/// start (`CFG-P033`).
#[test]
fn p033_rsa_rdp_files_are_tolerated_and_logged() {
    let c = core_with(&format!("{RDP_FILES}signature = \"rsa\"\n"));
    assert_eq!(core_codes(&c), Vec::new());
    assert!(c.validate_for_production().is_ok());
    assert_eq!(tolerated_codes(&c), vec![Code::RdpFilesRsa]);
    assert!(toml_refuses(&format!(
        "{CORE}{RDP_FILES}signature = \"dsa\"\n"
    )));
}

fn toml_refuses(text: &str) -> bool {
    Config::from_toml_str(text).is_err()
}

// ---------------------------------------------------------------- vault

#[test]
fn the_vault_section_is_safe_by_default() {
    let config = parse("[vault]");
    assert!(config.validate_for_production().is_ok());
    let vault = config.vault.unwrap();
    assert_eq!(vault.database.name, "ostena_vault");
    assert_eq!(vault.database.user, "ostena_vault");
    assert!(vault.database.tcp.is_none());
    assert!(vault.listen.is_none(), "no network face by default");
    assert!(vault.rotation.is_none(), "no password changed by default");
    // The functions to come are not silently accepted.
    for later in ["[vault.unseal]\ntpm = true", "[vault.rotation]\nx = 1"] {
        assert_eq!(
            Config::from_toml_str(later).unwrap_err().codes(),
            vec![Code::Parse],
            "{later}"
        );
    }
}

#[test]
fn v028_vault_bounds_and_paths() {
    for (text, code) in [
        ("[vault]\ncontrol_socket = \"/control.sock\"", Code::Vault),
        (
            "[vault]\ncontrol_socket = \"vault/control.sock\"",
            Code::RelativePath,
        ),
        ("[vault]\nlisten = \"0.0.0.0:7443\"", Code::Vault),
        ("[vault]\nlisten = \"[::]:7443\"", Code::Vault),
        ("[vault]\nlisten = \"10.0.0.5:0\"", Code::Vault),
        ("[vault]\nstate_dir = \"state\"", Code::RelativePath),
        ("[vault.database]\nmax_connections = 1", Code::Vault),
        ("[vault.database]\nport = 0", Code::Vault),
        ("[vault.database]\nconnect_timeout_secs = 61", Code::Vault),
        (
            "[vault.database]\nname = \"Ostena\"",
            Code::DatabaseIdentifier,
        ),
        (
            "[vault.database]\nuser = \"ostena_vault_app\"",
            Code::DatabaseIdentifier,
        ),
    ] {
        let codes = parse(text).validate().unwrap_err().codes();
        assert_eq!(codes, vec![code], "{text}");
    }
}

#[test]
fn p037_the_vault_shares_its_machine_with_no_other_role() {
    let mut config = parse("[vault]\n[vault.database.tcp]\nhost = \"127.0.0.1\"");
    let codes = |c: &Config| c.weakenings().iter().map(|w| w.code).collect::<Vec<_>>();
    assert_eq!(codes(&config), vec![Code::DatabaseOverTcp]);
    config.vault.as_mut().unwrap().database.tcp = None;
    assert_eq!(codes(&config), []);
    config.core = core_with("").core;
    assert!(codes(&config).contains(&Code::VaultWithAnotherRole));
}

/// `address` and `authority_fingerprint` of a vault.
fn vault_link(address: &str, fingerprint: &str) -> String {
    format!("address = \"{address}\"\nauthority_fingerprint = \"{fingerprint}\"\n")
}

#[test]
fn v028_the_vault_of_a_core_is_an_address_and_a_fingerprint() {
    let section = |link: String| core_with(&format!("\n[core.vault]\n{link}"));
    let good = section(vault_link("coffre.example:7443", &"0a".repeat(32)));
    assert_eq!(core_codes(&good), Vec::new());
    let vault = good.core.unwrap().vault.unwrap();
    assert_eq!(vault.link().authority(), Some([0x0a; 32]));
    assert_eq!(vault.state_dir, PathBuf::from("/var/lib/ostena-core/vault"));
    for (address, fingerprint) in [
        ("coffre.example", "0a".repeat(32)),
        ("coffre.example:0", "0a".repeat(32)),
        ("coffre.example:7443", "0a".repeat(31)),
        ("coffre.example:7443", "zz".repeat(32)),
    ] {
        let bad = section(vault_link(address, &fingerprint));
        assert_eq!(core_codes(&bad), vec![Code::Vault], "{address}");
    }
}

#[test]
fn v028_an_agent_never_opens_a_session_to_its_vault() {
    let link = vault_link("coffre.example:7443", &"0a".repeat(32));
    let with = |extra: &str| parse(&format!("{AGENT}\n[agent.vault]\n{link}\n{extra}"));
    assert_eq!(agent_codes(&with("")), vec![Code::Vault]);
    let declared = "[[agent.infrastructure]]\nrole = \"vault\"\naddresses = [\"coffre.example\"]";
    assert_eq!(agent_codes(&with(declared)), Vec::new());
}

#[test]
fn v028_an_agent_reaches_its_vault_directly_or_through_the_core() {
    let declared = "[[agent.infrastructure]]\nrole = \"vault\"\naddresses = [\"coffre.example\"]";
    let pin = format!("authority_fingerprint = \"{}\"\n", "0a".repeat(32));
    let with = |link: &str| parse(&format!("{AGENT}\n[agent.vault]\n{pin}{link}\n{declared}"));
    let core = with("via = \"core\"");
    assert_eq!(agent_codes(&core), Vec::new());
    assert_eq!(core.agent.unwrap().vault.unwrap().via, VaultPath::Core);
    // One path only: nothing to fall back on.
    let both = with("via = \"core\"\naddress = \"coffre.example:7443\"");
    assert_eq!(agent_codes(&both), vec![Code::Vault]);
    assert_eq!(agent_codes(&with("")), vec![Code::Vault]);
}

#[test]
fn v028_the_limits_of_the_releases_are_bounded_and_ordered() {
    let limits = |text: &str| parse(&format!("[vault.limits]\n{text}"));
    assert_eq!(limits("").vault.unwrap().limits.total_per_hour, 3000);
    assert!(limits("agent_per_minute = 5").validate().is_ok());
    for bad in [
        "agent_per_minute = 0",
        "total_per_hour = 100001",
        "agent_per_minute = 601\ntotal_per_minute = 700",
        "total_per_minute = 3001",
        "agent_per_minute = 301",
        "agent_per_hour = 3001",
    ] {
        let codes = limits(bad).validate().unwrap_err().codes();
        assert_eq!(codes, vec![Code::Vault], "{bad}");
    }
}

#[test]
fn v028_the_rotation_names_the_bastion_it_never_joins() {
    let bastion = "[[vault.scope.infrastructure]]\nrole = \"core\"\nnetworks = [\"10.0.0.5\"]\n";
    let with = |text: &str| parse(&format!("[vault.rotation]\n{text}\n{bastion}"));
    assert_eq!(parse("[vault]").vault.unwrap().rotation, None);
    let on = with("");
    assert!(on.validate().is_ok());
    let rotation = on.vault.unwrap().rotation.unwrap();
    assert_eq!((rotation.keep_days, rotation.retry_secs), (30, 60));
    let allow = "[[vault.scope.allow]]\nnetworks = [\"10.1.0.0/16\"]\nports = [\"22\"]\n";
    for bad in [
        "[vault.rotation]".to_owned(),
        // Which targets, but nothing to do there.
        format!("[vault]\n{allow}"),
        format!("[vault.rotation]\nkeep_days = 0\n{bastion}"),
        format!("[vault.rotation]\nretry_secs = 3601\n{bastion}"),
        format!("[vault.rotation]\ntimeout_secs = 1\n{bastion}"),
    ] {
        let codes = parse(&bad).validate().unwrap_err().codes();
        assert_eq!(codes, vec![Code::Vault], "{bad}");
    }
    let relative = with("directory_ca = \"ad.pem\"").validate().unwrap_err();
    assert_eq!(relative.codes(), vec![Code::RelativePath]);
    // TLS 1.2 towards the domain controllers: accepted, and logged.
    let old = with("directory_tls_min_version = \"1.2\"");
    assert!(old.validate().is_ok());
    let codes: Vec<_> = old.tolerated().iter().map(|v| v.code).collect();
    assert_eq!(codes, vec![Code::DirectoryTls12]);
}

// ------------------------------------------------------- rights_review

#[test]
fn v012_rights_review_bounds() {
    use super::CoreRightsReviewConfig;
    let default = core_with("").core.unwrap().rights_review;
    assert_eq!(default, CoreRightsReviewConfig::default());
    assert_eq!(default.dormant_after_days, 90);
    // Off by default: nothing is suspended for want of use.
    assert_eq!(default.suspend_after_days, None);

    let campaign = "[[core.rights_review.campaign]]\nname = \"annuelle\"\n\
                    first = \"2027-01-04\"\nevery_days = 365\nduration_days = 30\n";
    let ok = core_with(campaign);
    assert_eq!(core_codes(&ok), vec![]);
    assert_eq!(
        ok.core.unwrap().rights_review.campaign[0].first_day(),
        Some(20_822)
    );
    for section in [
        "[core.rights_review]\ndormant_after_days = 6\n".to_owned(),
        "[core.rights_review]\nsuspend_after_days = 6\n".to_owned(),
        "[core.rights_review]\nsuspend_after_days = 366\n".to_owned(),
        "[core.rights_review]\ngrace_days = 0\n".to_owned(),
        "[core.rights_review]\npostpone_percent = 101\n".to_owned(),
        campaign.replace("annuelle", "Annuelle"),
        campaign.replace("2027-01-04", "2027-02-30"),
        campaign.replace("= 365", "= 29"),
        campaign.replace("= 30", "= 6"),
        campaign.replace("= 365", "= 30"),
        format!("{campaign}account_group = \"a\"\nuser_group = \"b\"\n"),
        format!("{campaign}reviewers = [\"a b\"]\n"),
        format!("{campaign}{campaign}"),
    ] {
        let codes = core_codes(&core_with(&section));
        assert!(
            !codes.is_empty() && codes.iter().all(|c| *c == Code::CoreBounds),
            "{section} : {codes:?}"
        );
    }
}

// ---------------------------------------------------------------- scim

const SCIM: &str = r#"
[core.scim]
listen = "10.0.0.5:8447"
url = "https://scim.corp.example"
"#;

#[test]
fn scim_is_off_by_default_and_bounded() {
    assert!(core_with("").core.unwrap().scim.is_none());
    let config = core_with(&format!("{LOGIN}{WEB}{OIDC}{SCIM}"));
    assert_eq!(core_codes(&config), Vec::new());
    let core = config.core.unwrap();
    assert_eq!(core.federated_sources().len(), 1);
    let scim = core.scim.unwrap();
    assert_eq!((scim.requests_per_minute, scim.max_users), (1_200, 10_000));
    assert_eq!((scim.departures_percent, scim.departures_floor), (10, 5));
}

#[test]
fn v030_scim_rules() {
    let with = |scim: &str| core_with(&format!("{LOGIN}{WEB}{OIDC}{scim}"));
    for extra in [
        "requests_per_minute = 59",
        "requests_per_minute = 6001",
        "max_users = 0",
        "max_users = 100001",
        "departures_percent = 0",
        "departures_percent = 51",
        "departures_floor = 0",
        "departures_floor = 101",
    ] {
        let c = with(&format!("{SCIM}{extra}\n"));
        assert_eq!(core_codes(&c), vec![Code::CoreScim], "{extra}");
    }
    for listen in [
        "0.0.0.0:8443",
        "0.0.0.0:8444",
        "0.0.0.0:8445",
        "0.0.0.0:443",
    ] {
        let c = with(&SCIM.replace("10.0.0.5:8447", listen));
        assert_eq!(core_codes(&c), vec![Code::CoreScim], "{listen}");
    }
    for url in ["http://scim.corp.example", "https://scim.corp.example/"] {
        let c = with(&SCIM.replace("https://scim.corp.example", url));
        assert_eq!(core_codes(&c), vec![Code::CoreScim], "{url}");
    }
    // Without a federated source, a client could be bound to nothing.
    assert_eq!(core_codes(&core_with(SCIM)), vec![Code::CoreScim]);
}

// ---------------------------------------------------------------- federation

const FEDERATION: &str = r#"
[core.federation]
signing_key = { credential = "federation.key" }
listen = "10.0.0.5:8448"
issuer = "https://sso.corp.example:8448"
"#;

#[test]
fn federation_is_off_by_default_and_has_its_own_keys() {
    assert!(core_with("").core.unwrap().federation.is_none());
    let config = core_with(&format!(
        "{LOGIN}{WEB}{FEDERATION}rsa_key = {{ credential = \"federation-rsa.key\" }}\n\
         published_keys = [{{ credential = \"federation-next.key\" }}]\n"
    ));
    assert_eq!(core_codes(&config), Vec::new());
    let core = config.core.unwrap();
    let fields: Vec<_> = core.keys().into_iter().map(|(field, _)| field).collect();
    for field in ["signing_key", "rsa_key", "published_keys"] {
        assert!(fields.contains(&format!("core.federation.{field}").as_str()));
    }
}

#[test]
fn v033_federation_rules() {
    let codes = |federation: &str| core_codes(&core_with(&format!("{LOGIN}{WEB}{federation}")));
    assert_eq!(codes(FEDERATION), Vec::new());
    let alone = |line: &str| {
        let kept: Vec<&str> = FEDERATION
            .lines()
            .filter(|l| !l.starts_with(line))
            .collect();
        kept.join("\n") + "\n"
    };
    // The two go together, and may both be absent.
    assert_eq!(codes(&alone("listen")), vec![Code::CoreFederation]);
    assert_eq!(codes(&alone("issuer")), vec![Code::CoreFederation]);
    let neither = alone("listen").replace("issuer = \"https://sso.corp.example:8448\"", "");
    assert_eq!(codes(&neither), Vec::new());
    for (from, to) in [
        ("10.0.0.5:8448", "0.0.0.0:443"),
        ("10.0.0.5:8448", "0.0.0.0:8443"),
        ("https://sso.corp.example:8448", "https://sso.corp.example/"),
        ("https://sso.corp.example:8448", "http://sso.corp.example"),
    ] {
        assert_eq!(
            codes(&FEDERATION.replace(from, to)),
            vec![Code::CoreFederation],
            "{to}"
        );
    }
    assert!(core_codes(&core_with(FEDERATION)).contains(&Code::CoreFederation));
    // One key, one use.
    let twice = format!("{FEDERATION}rsa_key = {{ credential = \"federation.key\" }}\n");
    assert_ne!(codes(&twice), []);
}

// ---------------------------------------------------------------- pair

const PAIR: &str = r#"
[pair]
node = "bastion-a"
peer_node = "bastion-b"
listen = "10.0.0.1:8447"
peer_address = "bastion-b.example:8447"
certificate = "/etc/ostena/ca/pair.pem"
private_key = { credential = "pair.key" }
peer_fingerprints = ["00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF"]
"#;

#[test]
fn the_pair_section_is_safe_by_default() {
    let config = core_with(PAIR);
    assert!(config.validate_for_production().is_ok());
    let pair = config.pair.unwrap();
    assert_eq!(pair.socket_dir, PathBuf::from("/run/ostena-pair"));
    assert_eq!(pair.state_dir, PathBuf::from("/var/lib/ostena-pair"));
    assert_eq!(pair.postgresql_account, "postgres");
    assert_eq!(pair.core_account, "ostena_core");
    assert_eq!((pair.max_connections, pair.connect_timeout_secs), (8, 5));
    let pin = pair::parse_fingerprint(&pair.peer_fingerprints[0]).unwrap();
    assert_eq!((pin[1], pin[31]), (0x11, 0xff));
    assert_eq!(pair.witness, None);
    // Not an option: with a pair, they are copied.
    let error = Config::from_toml_str(&format!("{CORE}{PAIR}recordings = true")).unwrap_err();
    assert_eq!(error.codes(), vec![Code::Parse]);
}

#[test]
fn v029_pair_rules() {
    let long = format!("socket_dir = \"/{}\"\n", "x".repeat(100));
    let with = |line: &str| {
        let field = line.split(" =").next().unwrap();
        let kept = PAIR
            .lines()
            .filter(|l| !l.starts_with(&format!("{field} =")))
            .collect::<Vec<_>>();
        core_with(&format!("{}\n{line}\n", kept.join("\n")))
    };
    for line in [
        "node = \"Bastion\"",
        "node = \"-a\"",
        "node = \"bastion.a\"",
        "node = \"bastion-b\"",
        "peer_node = \"\"",
        "listen = \"10.0.0.1:0\"",
        // The enrolment listener, by default next to the tunnel.
        "listen = \"10.0.0.1:8444\"",
        "peer_address = \"bastion-b\"",
        "peer_fingerprints = []",
        "peer_fingerprints = [\"00\"]",
        "private_key = { credential = \"../pair.key\" }",
        "private_key = { credential = \"grant.key\" }",
        "socket_dir = \"/\"",
        "socket_dir = \"/var/run/postgresql\"",
        long.as_str(),
        "postgresql_account = \"\"",
        "core_account = \"\"",
        "max_connections = 1",
        "max_connections = 17",
        "connect_timeout_secs = 31",
    ] {
        let codes = with(line).validate().unwrap_err().codes();
        assert_eq!(codes, vec![Code::Pair], "{line}");
    }
    let pin = "ab".repeat(32);
    let twice = with(&format!("peer_fingerprints = [\"{pin}\", \"{pin}\"]"));
    assert_eq!(core_codes(&twice), vec![Code::Pair]);
    for line in ["certificate = \"pair.pem\"", "state_dir = \"state\""] {
        assert_eq!(core_codes(&with(line)), vec![Code::RelativePath], "{line}");
    }
    // Only beside a core, and only through its Unix socket.
    assert_eq!(core_codes(&parse(PAIR)), vec![Code::Pair]);
    let tcp = core_with(&format!(
        "{PAIR}\n[core.database.tcp]\nhost = \"127.0.0.1\""
    ));
    assert_eq!(core_codes(&tcp), vec![Code::Pair]);
}

const PAIR_WITNESS: &str = r#"
[pair.witness]
node = "witness"
address = "10.0.0.3:8447"
fingerprints = ["1111111111111111111111111111111111111111111111111111111111111111"]
"#;

#[test]
fn v029_the_witness_of_a_pair_is_a_third_machine() {
    let config = core_with(&format!("{PAIR}{PAIR_WITNESS}"));
    assert!(config.validate_for_production().is_ok());
    for (from, to) in [
        ("node = \"witness\"", "node = \"bastion-b\""),
        ("node = \"witness\"", "node = \"Witness\""),
        ("10.0.0.3:8447", "bastion-b.example:8447"),
        ("10.0.0.3:8447", "10.0.0.3"),
        (
            "1111111111111111111111111111111111111111111111111111111111111111",
            "00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff",
        ),
    ] {
        let config = core_with(&format!("{PAIR}{}", PAIR_WITNESS.replace(from, to)));
        assert_eq!(core_codes(&config), vec![Code::Pair], "{to}");
    }
    let relative = format!("{PAIR}{PAIR_WITNESS}data_dir = \"main\"\n");
    assert_eq!(core_codes(&core_with(&relative)), vec![Code::RelativePath]);
}

const WITNESS: &str = r#"
[witness]
node = "witness"
listen = "10.0.0.3:8447"
tls_root_ca = "/etc/ostena/ca/root.pem"
certificate = "/etc/ostena/ca/pair.pem"
private_key = { credential = "pair.key" }
nodes = [
  { node = "bastion-a", address = "10.0.0.1:8447", fingerprints = ["1111111111111111111111111111111111111111111111111111111111111111"] },
  { node = "bastion-b", address = "10.0.0.2:8447", fingerprints = ["2222222222222222222222222222222222222222222222222222222222222222"] },
]
"#;

#[test]
fn v029_witness_rules() {
    assert!(parse(WITNESS).validate_for_production().is_ok());
    for (from, to) in [
        ("listen = \"10.0.0.3:8447\"", "listen = \"10.0.0.3:0\""),
        ("node = \"bastion-b\"", "node = \"bastion-a\""),
        ("node = \"bastion-b\"", "node = \"witness\""),
        ("10.0.0.2:8447", "10.0.0.1:8447"),
        (
            "2222222222222222222222222222222222222222222222222222222222222222",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        ("credential = \"pair.key\"", "credential = \"../pair.key\""),
        ("[witness]\n", "[witness]\nmax_connections = 1\n"),
    ] {
        let codes = core_codes(&parse(&WITNESS.replace(from, to)));
        assert_eq!(codes, vec![Code::Pair], "{to}");
    }
    // On a machine of its own.
    assert_eq!(core_codes(&core_with(WITNESS)), vec![Code::Pair]);
    let in_file = WITNESS.replace("credential = \"pair.key\"", "file = \"/etc/pair.key\"");
    assert_eq!(
        production_codes(&parse(&in_file)),
        vec![Code::PairKeyInFile]
    );
}

#[test]
fn p039_the_pair_key_is_a_credential() {
    let text = PAIR.replace("credential = \"pair.key\"", "file = \"/etc/pair.key\"");
    assert_eq!(
        production_codes(&core_with(&text)),
        vec![Code::PairKeyInFile]
    );
}

#[test]
fn the_shared_keys_leave_out_those_of_the_machine() {
    let config = core_with(
        r#"
[core.ssh]
user_ca_key = { credential = "user.key" }
host_ca_key = { credential = "host.key" }
command_mac_key = { credential = "mac.key" }
recording_key = { credential = "rec.key" }
recording_previous_keys = [{ credential = "rec1.key" }, { credential = "rec2.key" }]
transcripts_dir = "/var/lib/ostena/transcripts"
"#,
    );
    let core = config.core.unwrap();
    let names: Vec<_> = shared_keys(&core).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names.len(), core.keys().len() - 1);
    assert!(!names.iter().any(|n| n == "core.tls_private_key"));
    assert!(names.contains(&"core.ssh.recording_previous_keys[1]".to_owned()));
}

#[test]
fn the_search_is_on_unless_it_is_cut() {
    let search = |text: &str| core_with(text).core.unwrap().search.enabled;
    assert!(search(""));
    assert!(search("[core.search]"));
    assert!(!search("[core.search]\nenabled = false"));
}

// ---------------------------------------------------------------- [webiso]

#[test]
#[cfg(target_os = "linux")]
fn v031_isolated_browser_of_the_agent() {
    let with = |text: &str| {
        parse(&format!(
            "{AGENT}\n[agent.web]\n[agent.web.isolated]\n{text}"
        ))
    };
    let config = with("");
    assert_eq!(agent_codes(&config), Vec::<Code>::new());
    let isolated = config.agent.unwrap().web.unwrap().isolated.unwrap();
    assert_eq!(isolated.service_dir, Path::new("/run/ostena-webiso"));
    assert_eq!(isolated.egress_dir, Path::new("/run/ostena-egress"));
    assert_eq!(
        agent_codes(&with("egress_dir = \"run\"\n")),
        vec![Code::RelativePath]
    );
    assert_eq!(
        agent_codes(&with("egress_dir = \"/run/ostena-webiso\"\n")),
        vec![Code::Webiso]
    );
}

#[test]
#[cfg(target_os = "linux")]
fn v031_and_p041_isolated_browser() {
    let config = parse("[webiso]\n");
    assert!(config.validate_for_production().is_ok());
    let webiso = config.webiso.unwrap();
    assert!(!webiso.allow_jit);
    assert_eq!(webiso.memory_max_mib, 1536);
    for refused in [
        "agent_account = \"\"",
        "agent_account = \"a:b\"",
        "max_browser_age_days = 0",
        "max_sessions = 65",
        "memory_max_mib = 511",
        "cpu_max_percent = 9",
    ] {
        let config = parse(&format!("[webiso]\n{refused}\n"));
        assert_eq!(core_codes(&config), vec![Code::Webiso], "{refused}");
    }
    for relative in ["socket_dir = \"run\"", "browser_path = \"chromium\""] {
        let config = parse(&format!("[webiso]\n{relative}\n"));
        assert_eq!(core_codes(&config), vec![Code::RelativePath], "{relative}");
    }
    assert_eq!(core_codes(&core_with("[webiso]\n")), vec![Code::Webiso]);
    let jit = parse("[webiso]\nallow_jit = true\n");
    assert!(jit.validate().is_ok());
    assert_eq!(
        jit.validate_for_production().unwrap_err().codes(),
        vec![Code::WebisoJit]
    );
    // Never a way to remove the sandbox of the browser itself.
    assert!(Config::from_toml_str("[webiso]\nno_sandbox = true\n").is_err());
}

// ---------------------------------------------------------------- [metrics]

#[test]
fn v032_metrics_stay_on_the_machine() {
    let with = |listen: &str| core_with(&format!("[metrics]\nlisten = \"{listen}\"\n"));
    assert!(core_with("").metrics.is_none());
    for good in ["127.0.0.1:9464", "[::1]:9464"] {
        assert_eq!(core_codes(&with(good)), Vec::<Code>::new(), "{good}");
    }
    for bad in ["0.0.0.0:9464", "10.0.0.5:9464", "[::]:9464", "127.0.0.1:0"] {
        assert_eq!(core_codes(&with(bad)), vec![Code::Metrics], "{bad}");
    }
    let metrics = "[metrics]\nlisten = \"127.0.0.1:9464\"\n";
    let beside = parse(&format!("[webiso]\n{metrics}"));
    assert!(core_codes(&beside).contains(&Code::Metrics));
    // No way to serve them further.
    assert!(Config::from_toml_str(&format!("{metrics}tls = true\n")).is_err());
}
