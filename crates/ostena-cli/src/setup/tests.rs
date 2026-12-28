#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::path::{Path, PathBuf};

use ostena_crypto::pki::{RootAuthority, Validity};

use super::*;

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";

fn root_pem(name: &str) -> (String, String) {
    let root = RootAuthority::generate(
        name,
        Validity {
            not_before: 1_700_000_000,
            not_after: 4_000_000_000,
        },
    )
    .unwrap();
    let fingerprint = hex(&tls::fingerprint(root.trust_anchor().certificate()));
    (root.certificate_pem(), fingerprint)
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-setup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn layout(&self) -> Layout {
        Layout {
            root: self.0.join("etc/root.pem"),
            state: self.0.join("state"),
            log_file: Some(self.0.join("state/agent.log")),
        }
    }

    fn config(&self) -> PathBuf {
        self.0.join("etc/ostena.toml")
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn args(dir: &Dir, root: Option<PathBuf>, fingerprint: Option<&str>) -> SetupArgs {
    SetupArgs {
        config: dir.config(),
        core_address: Some("core.example.test:8443".into()),
        gateway_group: Some(GROUP.into()),
        root_ca: root,
        root_fingerprint: fingerprint.map(str::to_owned),
        timeout: 1,
        ..SetupArgs::default()
    }
}

fn run(args: &SetupArgs, layout: &Layout) -> (Result<(), String>, Vec<String>) {
    let mut said = Vec::new();
    let result = prepare(args, layout, &mut |m| said.push(m.to_owned()));
    (result, said)
}

#[test]
fn fingerprints_as_written_in_a_record() {
    let hex64 = "ab".repeat(32);
    let expected = [0xab; 32];
    assert_eq!(parse_fingerprint(&hex64).unwrap(), expected);
    assert_eq!(parse_fingerprint(&hex64.to_uppercase()).unwrap(), expected);
    assert_eq!(
        parse_fingerprint(&format!("SHA256:{hex64}")).unwrap(),
        expected
    );
    let colons = vec!["AB"; 32].join(":");
    assert_eq!(parse_fingerprint(&colons).unwrap(), expected);
    let spaced = vec!["ab"; 32].join(" ");
    assert_eq!(
        parse_fingerprint(&format!("  {spaced} ")).unwrap(),
        expected
    );
    for bad in [
        "",
        "ab",
        &"ab".repeat(33),
        &"zz".repeat(32),
        &"é".repeat(32),
    ] {
        assert!(parse_fingerprint(bad).is_err(), "{bad}");
    }
}

#[test]
fn toml_strings_are_escaped() {
    assert_eq!(
        toml_string(r"C:\ProgramData\Ostena"),
        r#""C:\\ProgramData\\Ostena""#
    );
    assert_eq!(toml_string("a\"b\n"), r#""a\"b\u000A""#);
    // A value cannot add a key.
    let text = render_config(
        "core:8443\"\nmode = \"development",
        GROUP,
        None,
        &[],
        None,
        false,
        &Layout {
            root: PathBuf::from("/etc/ostena/root.pem"),
            state: PathBuf::from("/var/lib/ostena"),
            log_file: None,
        },
    );
    assert!(text.is_err(), "an invalid core address must be refused");
}

#[test]
fn new_configuration_is_production_and_valid() {
    let layout = Layout {
        root: PathBuf::from("/etc/ostena/root.pem"),
        state: PathBuf::from("/var/lib/ostena"),
        log_file: None,
    };
    let text = render_config(
        "core.example.test:8443",
        GROUP,
        Some("core.example.test:9444"),
        &[],
        None,
        false,
        &layout,
    )
    .unwrap();
    let config = ostena_common::config::Config::from_toml_str(&text).unwrap();
    assert_eq!(config.mode, ostena_common::config::Mode::Production);
    let agent = config.agent.unwrap();
    assert_eq!(agent.gateway_group, GROUP);
    assert_eq!(
        agent.tls_private_key,
        Path::new("/var/lib/ostena/agent.key")
    );
    assert_eq!(
        agent.tls_core_ca.as_deref(),
        Some(Path::new("/etc/ostena/root.pem"))
    );
    assert_eq!(
        agent.enrollment_address.as_deref(),
        Some("core.example.test:9444")
    );
    // Dial-back only: no listening SSH server.
    assert!(agent.ssh.is_none());
    assert!(
        render_config(
            "core.example.test:8443",
            "not-a-uuid",
            None,
            &[],
            None,
            false,
            &layout
        )
        .is_err()
    );
}

#[test]
fn the_machine_itself_is_a_target_only_when_asked() {
    let dir = Dir::new("own-host");
    let (pem, fingerprint) = root_pem("Root A");
    let layout = dir.layout();
    for (answer, own) in [(None, false), (Some("no"), false), (Some("yes"), true)] {
        assert_eq!(parse_own_host(answer), Ok(own));
    }
    assert!(
        parse_own_host(Some("oui"))
            .unwrap_err()
            .contains("AGT-E012")
    );
    // A configuration in place is never completed.
    let mut args = args(&dir, Some(dir.file("root.pem", &pem)), Some(&fingerprint));
    run(&args, &layout).0.unwrap();
    let before = fs::read_to_string(dir.config()).unwrap();
    assert!(!before.contains("own_host"));
    args.own_host = Some("yes".into());
    let refused = run(&args, &layout).0.unwrap_err();
    assert!(
        refused.contains("AGT-E012") && refused.contains("own_host = true"),
        "{refused}"
    );
    assert_eq!(fs::read_to_string(dir.config()).unwrap(), before);
}

#[test]
fn a_new_configuration_serves_what_is_asked() {
    use super::Served;
    let dir = Dir::new("served");
    let layout = dir.layout();
    let all = Served::parse("ssh, rdp,vnc,web,ssh", true).unwrap();
    assert_eq!(all, Served::ALL);
    let text = render_config(
        "core.example.test:8443",
        GROUP,
        None,
        &all,
        Some("10.0.0.0/8, 192.168.0.0/16"),
        true,
        &layout,
    )
    .unwrap();
    let config = ostena_common::config::Config::from_toml_str(&text).unwrap();
    let agent = config.agent.unwrap();
    assert!(Served::ALL.iter().all(|s| s.is_in(&agent)));
    let scope = agent.scope_policy();
    assert_eq!(scope.allow[0].networks, ["10.0.0.0/8", "192.168.0.0/16"]);
    assert!(scope.own_host);
    let wrong = render_config(
        "a.example.test:1",
        GROUP,
        None,
        &[],
        Some("serveur"),
        false,
        &layout,
    );
    assert!(wrong.is_err());
    assert_eq!(agent.ssh.unwrap().listen, ["0.0.0.0:2222"]);
    assert_eq!(agent.rdp.unwrap().accounts_dir, layout.rdp_accounts());
    for refused in ["telnet", "ssh,,vnc", "rdp"] {
        assert!(
            Served::parse(refused, false)
                .unwrap_err()
                .contains("AGT-E012"),
            "{refused}"
        );
    }

    // The configuration in place is never completed in silence.
    let (pem, fp) = root_pem("Root A");
    let mut args = args(&dir, Some(dir.file("a.pem", &pem)), Some(&fp));
    args.serve = Some("ssh".into());
    run(&args, &layout).0.unwrap();
    run(&args, &layout).0.unwrap();
    args.serve = Some("ssh,vnc".into());
    assert!(run(&args, &layout).0.unwrap_err().contains("[agent.vnc]"));
}

#[test]
fn several_cores_make_a_list() {
    let dir = Dir::new("pair");
    let layout = dir.layout();
    let render = |core: &str, enrollment: Option<&str>| {
        render_config(core, GROUP, enrollment, &[], None, false, &layout).map(|text| {
            let config = ostena_common::config::Config::from_toml_str(&text).unwrap();
            config.agent.unwrap()
        })
    };
    let agent = render("a.example.test:8443, b.example.test:8443", None).unwrap();
    assert_eq!(agent.core_address, None);
    assert_eq!(
        agent.cores(),
        ["a.example.test:8443", "b.example.test:8443"]
    );
    let agent = render("a:8443,b:8443", Some("a:9444,b:9445")).unwrap();
    assert_eq!(agent.enrollments(), ["a:9444", "b:9445"]);
    for (core, enrollment) in [
        ("a:8443,", None),
        ("a:8443,a:8443", None),
        ("a:1,b:1,c:1,d:1,e:1", None),
        ("a:8443,b:8443", Some("a:9444")),
    ] {
        assert!(render(core, enrollment).is_err(), "{core} {enrollment:?}");
    }

    // The parameters of a repair are compared to the list in place.
    let (pem, fp) = root_pem("Root A");
    let mut args = args(&dir, Some(dir.file("a.pem", &pem)), Some(&fp));
    args.core_address = Some("a:8443, b:8443".into());
    run(&args, &layout).0.unwrap();
    args.core_address = Some("a:8443,b:8443".into());
    run(&args, &layout).0.unwrap();
    args.core_address = Some("b:8443,a:8443".into());
    assert!(run(&args, &layout).0.unwrap_err().contains("core_address"));
}

#[test]
fn installs_root_and_configuration_then_is_idempotent() {
    let dir = Dir::new("fresh");
    let layout = dir.layout();
    let (pem, fingerprint) = root_pem("Root A");
    let root = dir.file("given.pem", &pem);
    let args = args(&dir, Some(root), Some(&fingerprint));

    let (result, said) = run(&args, &layout);
    result.unwrap();
    assert_eq!(fs::read_to_string(&layout.root).unwrap(), pem);
    // The service account reads the root: public, unlike the configuration.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&layout.root), 0o644);
        assert_eq!(mode(&dir.config()), 0o640);
    }
    let config = agent::read(&dir.config()).unwrap();
    let agent = config.agent.unwrap();
    assert_eq!(agent.cores(), ["core.example.test:8443"]);
    assert_eq!(agent.tls_core_ca.as_deref(), Some(layout.root.as_path()));
    assert!(said.iter().any(|m| m.contains("non enrôlé")), "{said:?}");

    // Again (repair, upgrade): nothing is rewritten.
    let before = fs::read(dir.config()).unwrap();
    let (result, said) = run(&args, &layout);
    result.unwrap();
    assert_eq!(fs::read(dir.config()).unwrap(), before);
    assert!(said.iter().any(|m| m.contains("conservée")), "{said:?}");
}

#[test]
fn refuses_a_root_with_another_fingerprint() {
    let dir = Dir::new("mismatch");
    let layout = dir.layout();
    let (pem, _) = root_pem("Root A");
    let (_, other) = root_pem("Root B");
    let root = dir.file("given.pem", &pem);
    let (result, _) = run(&args(&dir, Some(root.clone()), Some(&other)), &layout);
    let error = result.unwrap_err();
    assert!(error.contains("empreinte"), "{error}");
    assert!(
        !dir.config().exists() && !layout.root.exists(),
        "nothing written"
    );

    // A root without a fingerprint is refused too.
    let (result, _) = run(&args(&dir, Some(root), None), &layout);
    assert!(result.unwrap_err().contains("--root-fingerprint"));
}

#[test]
fn never_replaces_a_different_root() {
    let dir = Dir::new("replace");
    let layout = dir.layout();
    let (pem_a, fp_a) = root_pem("Root A");
    let (pem_b, fp_b) = root_pem("Root B");
    run(
        &args(&dir, Some(dir.file("a.pem", &pem_a)), Some(&fp_a)),
        &layout,
    )
    .0
    .unwrap();
    let (result, _) = run(
        &args(&dir, Some(dir.file("b.pem", &pem_b)), Some(&fp_b)),
        &layout,
    );
    assert!(result.unwrap_err().contains("autre racine"));
    assert_eq!(fs::read_to_string(&layout.root).unwrap(), pem_a);
    // The root in place is checked against a fingerprint given alone.
    let (result, _) = run(&args(&dir, None, Some(&fp_b)), &layout);
    assert!(result.unwrap_err().contains("empreinte"));
    run(&args(&dir, None, Some(&fp_a)), &layout).0.unwrap();
}

#[test]
fn existing_configuration_must_agree() {
    let dir = Dir::new("agree");
    let layout = dir.layout();
    let (pem, fp) = root_pem("Root A");
    run(
        &args(&dir, Some(dir.file("a.pem", &pem)), Some(&fp)),
        &layout,
    )
    .0
    .unwrap();
    let mut other = args(&dir, None, None);
    other.core_address = Some("elsewhere.example.test:8443".into());
    let error = run(&other, &layout).0.unwrap_err();
    assert!(error.contains("core_address"), "{error}");
    // Parameters left out: the configuration in place is used as is.
    let mut bare = args(&dir, None, None);
    bare.core_address = None;
    bare.gateway_group = None;
    run(&bare, &layout).0.unwrap();
}

#[test]
fn new_configuration_needs_its_parameters_and_a_root() {
    let dir = Dir::new("missing");
    let layout = dir.layout();
    let mut no_core = args(&dir, None, None);
    no_core.core_address = None;
    assert!(
        run(&no_core, &layout)
            .0
            .unwrap_err()
            .contains("--core-address")
    );
    let error = run(&args(&dir, None, None), &layout).0.unwrap_err();
    assert!(error.contains("racine"), "{error}");
    assert!(!dir.config().exists());
}

#[test]
fn empty_values_count_as_absent() {
    let args = SetupArgs {
        core_address: Some(String::new()),
        gateway_group: Some("  ".into()),
        root_ca: Some(PathBuf::new()),
        token_file: Some(PathBuf::new()),
        root_fingerprint: Some(String::new()),
        log: Some(PathBuf::new()),
        ..SetupArgs::default()
    }
    .normalized();
    assert!(args.core_address.is_none() && args.gateway_group.is_none());
    assert!(args.root_ca.is_none() && args.token_file.is_none());
    assert!(args.root_fingerprint.is_none() && args.log.is_none());
}

#[test]
fn an_agent_not_enrolled_is_not_started() {
    let d = Dir::new("start");
    let layout = d.layout();
    let config = d.0.join("ostena.toml");
    let text = render_config(
        "core.example.test:8443",
        GROUP,
        None,
        &[],
        None,
        false,
        &layout,
    )
    .unwrap();
    fs::write(&config, text).unwrap();
    // No certificate nor key yet: installed, not started.
    assert!(!start_after_setup(false, &config).unwrap());
    fs::create_dir_all(&layout.state).unwrap();
    fs::write(layout.state.join("agent.crt"), b"crt").unwrap();
    assert!(!start_after_setup(false, &config).unwrap());
    fs::write(layout.state.join("agent.key"), b"key").unwrap();
    // Enrolled: started, unless asked not to.
    assert!(start_after_setup(false, &config).unwrap());
    assert!(!start_after_setup(true, &config).unwrap());
}

/// The invitation of the portal (ADR-0061) for `core`, saved in `dir`.
fn invitation(
    dir: &Dir,
    core: &ostena_tunnel::testing::TestCore,
    token: &ostena_tunnel::enroll::EnrollmentToken,
) -> PathBuf {
    let pem = ostena_crypto::pki::pem_certificate(core.trust_anchor().certificate());
    // SECRET-EXPOSURE: test only, the file the portal would write.
    #[expect(clippy::disallowed_methods)]
    let token = String::from_utf8(token.to_text().expose_secret().to_vec()).unwrap();
    let text = serde_json::json!({
        "ostena_invitation": 1,
        "gateway": "Site A",
        "core_address": core.addr().to_string(),
        "enrollment_address": core.enrollment_addr().to_string(),
        "gateway_group": GROUP,
        "serve": ["vnc"],
        "reach": ["10.0.0.0/8"],
        "own_host": false,
        "root_certificate": pem,
        "token": token,
        "expires_at": 4_000_000_000_u64,
    });
    dir.file("site.ostena", &text.to_string())
}

#[test]
fn an_invitation_is_enough_and_a_failed_one_leaves_nothing() {
    use ostena_tunnel::Limits;
    use ostena_tunnel::testing::{Behaviour, TestCore};
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = Dir::new("invited");
    let layout = dir.layout();
    let start =
        || runtime.block_on(async { TestCore::start(Limits::default(), Behaviour::default()) });
    let hour = std::time::Duration::from_secs(3600);
    let group = ostena_tunnel::Uuid::parse(GROUP).unwrap();
    let core = start().unwrap();
    let token = runtime.block_on(core.issue_token(group, hour)).unwrap();
    // The listener stays open with a second token: the refusal is one of
    // the core, of a token it does not know.
    let args = |file| SetupArgs {
        config: dir.config(),
        invitation: Some(file),
        timeout: 5,
        ..SetupArgs::default()
    };
    let unknown = ostena_tunnel::enroll::EnrollmentToken::generate().unwrap();
    let error = run(&args(invitation(&dir, &core, &unknown)), &layout)
        .0
        .unwrap_err();
    assert!(error.contains("TUN-E0"), "{error}");
    assert!(!dir.config().exists() && !layout.root.exists());

    let mut args = args(invitation(&dir, &core, &token));
    let (result, said) = run(&args, &layout);
    result.unwrap();
    assert!(said.iter().any(|m| m.contains("Agent enrôlé")), "{said:?}");
    assert!(!said.iter().any(|m| m.contains("ostena-enroll-v1")));
    let agent = agent::read(&dir.config()).unwrap().agent.unwrap();
    assert!(agent.vnc.is_some() && agent.tls_certificate.exists());

    // Opened again: already joined, nothing is asked to the core.
    let (result, said) = run(&args, &layout);
    result.unwrap();
    assert!(said.iter().any(|m| m.contains("déjà enrôlé")), "{said:?}");

    // The fingerprint of the ceremony record, if given, decides.
    args.root_fingerprint = Some("ab".repeat(32));
    assert!(run(&args, &layout).0.unwrap_err().contains("AGT-E011"));
}

#[test]
fn a_package_opened_by_hand_leaves_a_new_machine_to_the_window() {
    let dir = Dir::new("by-hand");
    let mut args = SetupArgs {
        config: dir.config(),
        assistant: Some("1".into()),
        ..SetupArgs::default()
    };
    assert!(args.left_to_the_assistant());
    args.core_address = Some("core.example.test:8443".into());
    assert!(!args.left_to_the_assistant());
    // An upgrade: the configuration in place is set up again.
    args.core_address = None;
    fs::create_dir_all(dir.config().parent().unwrap()).unwrap();
    fs::write(dir.config(), "").unwrap();
    assert!(!args.left_to_the_assistant());
}
