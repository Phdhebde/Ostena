use ostena_common::config::scope::AllowRuleSpec;
use ostena_crypto::p256::SigningKey;
use proptest::prelude::*;

use super::*;

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";

fn hello() -> AgentMessage {
    AgentMessage::Hello {
        protocol: PROTOCOL_VERSION,
        agent_version: "0.1.0".into(),
        gateway_group: GROUP.into(),
        config_fingerprint: format!("sha256:{}", "ab".repeat(32)),
        term: Some(0),
        messages: Some(MESSAGES_VERSION),
    }
}

fn grant_key() -> GrantKey {
    let key = SigningKey::generate().unwrap().0.verifying_key();
    GrantKey {
        kid: Kid::of(&key).to_string(),
        public_key: URL_SAFE_NO_PAD.encode(key.to_bytes()),
        retire_at: None,
    }
}

fn policy() -> PolicySpec {
    PolicySpec {
        gateway_group: GROUP.into(),
        allow: vec![AllowRuleSpec {
            label: Some("admin".into()),
            networks: vec!["10.0.0.0/24".into()],
            ports: vec!["22".into(), "3389".into()],
        }],
        ..PolicySpec::default()
    }
}

fn valid_core_messages() -> Vec<CoreMessage> {
    vec![
        CoreMessage::HelloAck {
            protocol: PROTOCOL_VERSION,
            core_version: "0.1.0".into(),
            heartbeat_secs: 10,
            term: Some(1 << 40),
            messages: Some(MESSAGES_VERSION),
        },
        CoreMessage::Ping { seq: 1 },
        CoreMessage::Pong { seq: 1 },
        CoreMessage::Policy {
            version: 3,
            policy: policy(),
        },
        CoreMessage::KeySet {
            version: 2,
            keys: vec![grant_key(), grant_key()],
            hybrid_keys: vec![],
        },
        CoreMessage::SessionParams {
            request_id: 7,
            session_id: GROUP.into(),
            protocol: SessionProtocol::Rdp,
            host: "srv-01.example.test".into(),
            port: 3389,
            max_session_secs: 3600,
            account: None,
            target_p256_public: None,
            rdp: Some(serde_json::json!({"mode": "restricted_admin", "width": 1280})),
            login_session: None,
            web: None,
            vnc: None,
            vault: false,
            vault_grant: None,
        },
        CoreMessage::SessionRefused {
            request_id: 7,
            code: "GRT-E010".into(),
            message: "grant déjà utilisé".into(),
        },
        CoreMessage::Certificate {
            certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
            not_before: 1,
            not_after: 2,
        },
        CoreMessage::Shutdown {
            reason: "maintenance".into(),
        },
        CoreMessage::VaultAnswer {
            request_id: 8,
            answer: r#"{"type":"done"}"#.into(),
        },
        CoreMessage::AssertionAnswer {
            request_id: 9,
            url: "https://app.example/cb?code=x&state=y".into(),
            form: None,
        },
        CoreMessage::AssertionAnswer {
            request_id: 10,
            url: "https://app.example/acs".into(),
            form: Some("SAMLResponse=PHg%2BPA%3D%3D&RelayState=r".into()),
        },
    ]
}

fn payload<M: Message>(m: &M) -> Vec<u8> {
    encode(m).unwrap()[4..].to_vec()
}

fn refused_core(m: &CoreMessage) -> bool {
    matches!(m.validate(), Err(TunnelError::Protocol(_)))
}

#[test]
fn every_valid_core_message_round_trips() {
    for m in valid_core_messages() {
        assert_eq!(decode::<CoreMessage>(&payload(&m)), Ok(m.clone()), "{m:?}");
    }
}

#[test]
fn every_valid_agent_message_round_trips() {
    let grant = "A".repeat(246);
    let messages = [
        hello(),
        AgentMessage::Ping { seq: 9 },
        AgentMessage::Pong { seq: 9 },
        AgentMessage::VaultRequest {
            request_id: 2,
            request: r#"{"for":"release"}"#.into(),
        },
        AgentMessage::AssertionRequest {
            request_id: 3,
            session_id: GROUP.into(),
            post: false,
            parameters: "client_id=x&state=y".into(),
        },
        AgentMessage::SessionRequest {
            request_id: 1,
            grant,
        },
        AgentMessage::SessionClosed {
            report_id: 7,
            session_id: GROUP.into(),
            reason: "fin normale".into(),
            bytes_to_target: 10,
            bytes_from_target: 20,
            closed_at: 1_800_000_000,
            redirected_to: Some("rdsh1.corp.example".into()),
        },
        AgentMessage::ReportsLost {
            report_id: 8,
            count: 3,
            first_at: 1_800_000_000,
            last_at: 1_800_000_060,
            unreadable: false,
        },
        AgentMessage::Renew {
            request: URL_SAFE_NO_PAD.encode([1u8; 100]),
        },
    ];
    for m in messages {
        assert_eq!(decode::<AgentMessage>(&payload(&m)), Ok(m.clone()), "{m:?}");
    }
}

#[test]
fn frame_has_a_big_endian_length_prefix() {
    let frame = encode(&CoreMessage::Ping { seq: 1 }).unwrap();
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    assert_eq!(len, frame.len() - 4);
}

#[test]
fn unknown_type_and_unknown_field_are_refused() {
    for json in [
        r#"{"type":"reboot"}"#,
        r#"{"type":"ping","seq":1,"extra":true}"#,
        r#"{"seq":1}"#,
        r#"{"type":"ping"}"#,
        r#"{"type":"ping","seq":-1}"#,
        "[]",
        "",
    ] {
        assert!(
            matches!(
                decode::<CoreMessage>(json.as_bytes()),
                Err(TunnelError::Protocol(_))
            ),
            "{json}"
        );
    }
    let policy_with_extra = r#"{"type":"policy","version":1,"policy":{"allow":[],"backdoor":1}}"#;
    assert!(decode::<CoreMessage>(policy_with_extra.as_bytes()).is_err());
}

#[test]
fn other_protocol_versions_are_refused() {
    let ack = CoreMessage::HelloAck {
        protocol: 2,
        core_version: "x".into(),
        heartbeat_secs: 10,
        term: None,
        messages: None,
    };
    assert_eq!(ack.validate(), Err(TunnelError::Version(2)));
    let AgentMessage::Hello {
        agent_version,
        gateway_group,
        config_fingerprint,
        ..
    } = hello()
    else {
        unreachable!()
    };
    let old = AgentMessage::Hello {
        protocol: 0,
        agent_version,
        gateway_group,
        config_fingerprint,
        term: None,
        messages: None,
    };
    assert_eq!(old.validate(), Err(TunnelError::Version(0)));
}

/// An agent from before the term sends none and refuses unknown fields:
/// what it sends and receives has not changed by a byte.
#[test]
fn the_term_is_invisible_to_an_older_agent() {
    let old = format!(
        r#"{{"type":"hello","protocol":1,"agent_version":"0.1.0","gateway_group":"{GROUP}","config_fingerprint":"sha256:{}"}}"#,
        "ab".repeat(32)
    );
    let decoded = decode::<AgentMessage>(old.as_bytes()).unwrap();
    assert!(matches!(decoded, AgentMessage::Hello { term: None, .. }));
    assert_eq!(serde_json::to_string(&decoded).unwrap(), old);
    let answer = |term| CoreMessage::HelloAck {
        protocol: 1,
        core_version: "0.1.0".into(),
        heartbeat_secs: 10,
        term,
        messages: None,
    };
    assert_eq!(
        serde_json::to_string(&answer(None)).unwrap(),
        r#"{"type":"hello_ack","protocol":1,"core_version":"0.1.0","heartbeat_secs":10}"#
    );
    assert!(answer(Some(0)).validate().is_err());
    assert!(answer(Some(1)).validate().is_ok());
}

/// The first message of a more recent peer is read, whatever it adds; it
/// then speaks our version. Nothing else is tolerated.
#[test]
fn only_the_opening_ignores_unknown_fields() {
    let with = |json: String| json.replacen('{', r#"{"added_later":{"a":[1]},"#, 1);
    let recent = with(serde_json::to_string(&hello()).unwrap());
    assert_eq!(
        decode_opening::<AgentMessage>(recent.as_bytes()).unwrap(),
        hello()
    );
    assert!(decode::<AgentMessage>(recent.as_bytes()).is_err());
    for message in valid_core_messages() {
        let json = serde_json::to_string(&message).unwrap();
        assert_eq!(
            decode_opening::<CoreMessage>(json.as_bytes()).unwrap(),
            message
        );
        let opening = matches!(message, CoreMessage::HelloAck { .. });
        let read = decode_opening::<CoreMessage>(with(json).as_bytes());
        assert_eq!(read.is_ok(), opening, "{message:?}");
    }
    // The known fields are checked all the same.
    let invalid = recent.replace(GROUP, "x");
    assert!(decode_opening::<AgentMessage>(invalid.as_bytes()).is_err());
    assert!(decode_opening::<AgentMessage>(b"[]").is_err());
}

/// What serde says it expects instead of an unknown name.
fn expected<M: Message>(json: &str) -> Vec<String> {
    let error = serde_json::from_str::<M>(json).err().unwrap().to_string();
    let (_, expected) = error.split_once("expected").unwrap();
    expected
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// `type: fields` of every message, as the strict decoder knows them.
fn schema<M: Message>() -> Vec<String> {
    let types = expected::<M>(r#"{"type":"?"}"#);
    let line = |name: String| {
        let fields = expected::<M>(&format!(r#"{{"type":"{name}","?":0}}"#));
        format!("{name}: {}", fields.join(" "))
    };
    types.into_iter().map(line).collect()
}

/// The same line for the first message, as the tolerant reading knows it.
fn opening<M: Message>() -> String {
    let (name, fields) = M::OPENING;
    assert_eq!(fields[0], "type");
    format!("{name}: {}", fields[1..].join(" "))
}

/// The messages of [`MESSAGES_VERSION`], frozen: a peer of that version
/// closes the tunnel on anything else. To add a message or a field, raise
/// the version, give it that number in [`Message::since`], send it only to
/// a peer that knows it, then update this list.
#[test]
fn the_messages_of_this_version_are_frozen() {
    assert_eq!(MESSAGES_VERSION, 12);
    assert_eq!(
        schema::<CoreMessage>(),
        [
            "hello_ack: protocol core_version heartbeat_secs term messages",
            "ping: seq",
            "pong: seq",
            "policy: version policy",
            "key_set: version keys hybrid_keys",
            "session_params: request_id session_id protocol host port max_session_secs account \
             target_p256_public rdp login_session web vnc vault \
             vault_grant",
            "vault_answer: request_id answer",
            "assertion_answer: request_id url form",
            "session_refused: request_id code message",
            "certificate: certificate not_before not_after",
            "shutdown: reason",
            "ssh_trust: version user_ca_p256_public host_ca_p256_public host_certificate",
            "ssh_grant: request_id grant",
            "login_revoked: login_session",
            "rdp_direct_grant: account target grant expires_at",
            "rdp_listener_certificate: certificate not_after",
            "session_deadline: session_id deadline_secs code",
            "session_cut: session_id",
            "session_message: session_id text",
            "session_observed: session_id observers",
            "report_ack: report_id",
            "notice: banner",
            "target_probe: request_id probe",
            "update_offer: serial manifest signature description",
            "update_chunk: serial name offset data",
        ]
    );
    assert_eq!(
        schema::<AgentMessage>(),
        [
            "hello: protocol agent_version gateway_group config_fingerprint term messages",
            "ping: seq",
            "pong: seq",
            "session_request: request_id grant",
            "session_closed: report_id session_id reason bytes_to_target bytes_from_target \
             closed_at redirected_to",
            "reports_lost: report_id count first_at last_at unreadable",
            "renew: request",
            "ssh_host_key: p256_public proof",
            "ssh_grant_request: request_id subject login_session certificate_sha256 account \
             resource client_address",
            "rdp_listener_key: p256_public proof names",
            "vault_request: request_id request",
            "assertion_request: request_id session_id post parameters",
            "probe_report: request_id report",
            "update_status: status",
            "update_fetch: serial name offset",
            "update_progress: serial step code detail",
        ]
    );
    // The tolerant reading of the first message keeps every field we know.
    assert_eq!(opening::<CoreMessage>(), schema::<CoreMessage>()[0]);
    assert_eq!(opening::<AgentMessage>(), schema::<AgentMessage>()[0]);
}

#[test]
fn oversized_messages_are_refused() {
    let big = CoreMessage::Shutdown {
        reason: "x".repeat(MAX_MESSAGE),
    };
    assert!(encode(&big).is_err());
    let raw = format!(
        r#"{{"type":"shutdown","reason":"{}"}}"#,
        "x".repeat(MAX_MESSAGE)
    );
    assert!(decode::<CoreMessage>(raw.as_bytes()).is_err());
    assert!(decode::<CoreMessage>(&vec![b' '; MAX_FRAME + 1]).is_err());
}

#[test]
fn hello_fields_are_checked() {
    let with = |edit: fn(&mut AgentMessage)| {
        let mut m = hello();
        edit(&mut m);
        m.validate()
    };
    let cases: [fn(&mut AgentMessage); 4] = [
        |m| {
            if let AgentMessage::Hello { gateway_group, .. } = m {
                *gateway_group = "not-a-uuid".into();
            }
        },
        |m| {
            if let AgentMessage::Hello {
                config_fingerprint, ..
            } = m
            {
                *config_fingerprint = format!("md5:{}", "a".repeat(32));
            }
        },
        |m| {
            if let AgentMessage::Hello {
                config_fingerprint, ..
            } = m
            {
                *config_fingerprint = format!("sha256:{}", "A".repeat(64));
            }
        },
        |m| {
            if let AgentMessage::Hello { agent_version, .. } = m {
                *agent_version = "1.0\n[INFO] faux".into();
            }
        },
    ];
    for edit in cases {
        assert!(matches!(with(edit), Err(TunnelError::Protocol(_))));
    }
}

#[test]
fn assertion_messages_are_checked() {
    let asked = |session: &str, parameters: String| {
        let m = AgentMessage::AssertionRequest {
            request_id: 1,
            session_id: session.to_owned(),
            post: true,
            parameters,
        };
        m.validate().is_ok()
    };
    assert!(asked(GROUP, "x".repeat(MAX_ASSERTION)));
    assert!(!asked("not-a-uuid", "x".into()));
    assert!(!asked(GROUP, "x".repeat(MAX_ASSERTION + 1)));
    assert!(!asked(GROUP, "a\nb".into()));
    let answered = |url: &str, form: Option<String>| CoreMessage::AssertionAnswer {
        request_id: 1,
        url: url.to_owned(),
        form,
    };
    for bad in [
        answered("http://app.example/cb", None),
        answered("https://app.example/\r\n", None),
        answered(
            "https://app.example/acs",
            Some("x".repeat(MAX_ASSERTION + 1)),
        ),
    ] {
        assert!(refused_core(&bad), "{bad:?}");
    }
    assert_eq!(
        answered("https://a.example/", None).since(),
        ASSERTIONS_SINCE
    );
}

#[test]
fn grant_and_renewal_are_checked() {
    for grant in ["", "short", &"*".repeat(246)] {
        let m = AgentMessage::SessionRequest {
            request_id: 1,
            grant: grant.to_owned(),
        };
        assert!(m.validate().is_err(), "{grant}");
    }
    for request in ["not base64!", &"A".repeat(1025)] {
        let m = AgentMessage::Renew {
            request: request.to_owned(),
        };
        assert!(m.validate().is_err());
    }
}

#[test]
fn key_set_is_checked() {
    let mut wrong_kid = grant_key();
    wrong_kid.kid = "0000000000000000".into();
    let mut off_curve = grant_key();
    let mut raw = URL_SAFE_NO_PAD.decode(&off_curve.public_key).unwrap();
    raw[64] ^= 1;
    off_curve.public_key = URL_SAFE_NO_PAD.encode(raw);
    let mut short = grant_key();
    short.public_key = URL_SAFE_NO_PAD.encode([4u8; 33]);
    let dup = grant_key();
    for keys in [
        vec![],
        vec![wrong_kid],
        vec![off_curve],
        vec![short],
        vec![dup.clone(), dup],
        (0..=MAX_KEYS).map(|_| grant_key()).collect(),
    ] {
        assert!(refused_core(&CoreMessage::KeySet {
            version: 1,
            keys,
            hybrid_keys: vec![]
        }));
    }
    assert!(refused_core(&CoreMessage::KeySet {
        version: 0,
        keys: vec![grant_key()],
        hybrid_keys: vec![]
    }));
}

#[test]
fn pushed_policy_is_compiled_as_for_production() {
    let mut bad_network = policy();
    bad_network.allow[0].networks = vec!["10.0.0.0/33".into()];
    assert!(refused_core(&CoreMessage::Policy {
        version: 1,
        policy: bad_network
    }));
    let mut short_names = policy();
    short_names.allow_short_names = true;
    assert!(refused_core(&CoreMessage::Policy {
        version: 1,
        policy: short_names
    }));
    let mut floor = policy();
    floor.floor_exceptions = vec![ostena_common::config::scope::FloorExceptionSpec {
        network: "127.0.0.1/32".into(),
        reason: "x".repeat(30),
    }];
    assert!(refused_core(&CoreMessage::Policy {
        version: 1,
        policy: floor
    }));
}

#[test]
fn own_host_is_for_an_agent_that_knows_it() {
    let message = |own_host: bool| CoreMessage::Policy {
        version: 1,
        policy: PolicySpec {
            own_host,
            ..policy()
        },
    };
    assert_eq!(message(true).since(), OWN_HOST_SINCE);
    assert!(message(true).validate().is_ok());
    assert_eq!(message(false).since(), 0);
    let text = String::from_utf8(encode(&message(false)).unwrap()).unwrap();
    assert!(!text.contains("own_host"), "{text}");
}

#[test]
fn session_params_are_checked() {
    let params = |host: &str, port: u16, max: u32, id: &str| CoreMessage::SessionParams {
        request_id: 1,
        session_id: id.into(),
        protocol: SessionProtocol::Ssh,
        host: host.into(),
        port,
        max_session_secs: max,
        account: Some("root".into()),
        target_p256_public: Some(point()),
        rdp: None,
        login_session: None,
        web: None,
        vnc: None,
        vault: false,
        vault_grant: None,
    };
    assert!(params("10.0.0.1", 22, 60, GROUP).validate().is_ok());
    assert!(refused_core(&params("", 22, 60, GROUP)));
    assert!(refused_core(&params("bad host", 22, 60, GROUP)));
    assert!(refused_core(&params("10.0.0.1", 0, 60, GROUP)));
    assert!(refused_core(&params("10.0.0.1", 22, 0, GROUP)));
    assert!(refused_core(&params("10.0.0.1", 22, 60, "x")));
}

#[test]
fn refusal_code_and_certificate_are_checked() {
    for code in [
        "",
        "GRT-E01",
        "grt-e010",
        "GRT_E010",
        "GRT-E01x",
        "GRTT-E010",
    ] {
        assert!(refused_core(&CoreMessage::SessionRefused {
            request_id: 1,
            code: code.into(),
            message: "x".into()
        }));
    }
    assert!(refused_core(&CoreMessage::Certificate {
        certificate: "MIIB".into(),
        not_before: 1,
        not_after: 2,
    }));
    assert!(refused_core(&CoreMessage::Certificate {
        certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        not_before: 2,
        not_after: 2,
    }));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode::<CoreMessage>(&data);
        let _ = decode::<AgentMessage>(&data);
    }

    #[test]
    fn prop_ping_round_trip(seq in any::<u64>()) {
        let m = CoreMessage::Ping { seq };
        prop_assert_eq!(decode::<CoreMessage>(&payload(&m)), Ok(m));
    }
}

fn point() -> String {
    URL_SAFE_NO_PAD.encode(SigningKey::generate().unwrap().0.verifying_key().to_bytes())
}

/// A blob that passes the structural check of a host certificate.
fn host_certificate_blob() -> String {
    let name = b"ecdsa-sha2-nistp256-cert-v01@openssh.com";
    let mut blob = u32::try_from(name.len()).unwrap().to_be_bytes().to_vec();
    blob.extend_from_slice(name);
    blob.extend_from_slice(&[0u8; 200]);
    URL_SAFE_NO_PAD.encode(blob)
}

fn ssh_grant_request() -> AgentMessage {
    AgentMessage::SshGrantRequest {
        request_id: 3,
        subject: GROUP.into(),
        login_session: "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".into(),
        certificate_sha256: "ab".repeat(32),
        account: "admin@corp.local".into(),
        resource: "srv-lab01".into(),
        client_address: "10.1.2.3:51000".into(),
    }
}

#[test]
fn ssh_messages_round_trip() {
    let agent = [
        ssh_grant_request(),
        crate::ssh::host_key_message(&SigningKey::generate().unwrap().0, &[1; 32]).unwrap(),
    ];
    for m in agent {
        assert_eq!(decode::<AgentMessage>(&payload(&m)), Ok(m.clone()), "{m:?}");
    }
    let core = [
        CoreMessage::SshTrust {
            version: 1,
            user_ca_p256_public: vec![point(), point()],
            host_ca_p256_public: vec![point()],
            host_certificate: Some(host_certificate_blob()),
        },
        CoreMessage::SshTrust {
            version: 2,
            user_ca_p256_public: vec![point()],
            host_ca_p256_public: vec![point(), point(), point(), point()],
            host_certificate: None,
        },
        CoreMessage::SshGrant {
            request_id: 3,
            grant: "A".repeat(246),
        },
        CoreMessage::LoginRevoked {
            login_session: GROUP.into(),
        },
        CoreMessage::SessionDeadline {
            session_id: GROUP.into(),
            deadline_secs: 0,
            code: "POL-E001".into(),
        },
        CoreMessage::SessionDeadline {
            session_id: GROUP.into(),
            deadline_secs: MAX_DEADLINE_SECS,
            code: "POL-E007".into(),
        },
        CoreMessage::SessionCut {
            session_id: GROUP.into(),
        },
        CoreMessage::SessionMessage {
            session_id: GROUP.into(),
            text: "Merci d'enregistrer : coupure à 18 h.".into(),
        },
        CoreMessage::SessionObserved {
            session_id: GROUP.into(),
            observers: 1,
        },
        CoreMessage::ReportAck { report_id: 7 },
        CoreMessage::Notice {
            banner: ostena_common::config::Notice::template().banner(),
        },
        CoreMessage::SessionParams {
            request_id: 3,
            session_id: GROUP.into(),
            protocol: SessionProtocol::Ssh,
            host: "10.0.0.1".into(),
            port: 22,
            max_session_secs: 60,
            account: Some("root".into()),
            target_p256_public: Some(point()),
            rdp: None,
            login_session: None,
            web: None,
            vnc: None,
            vault: false,
            vault_grant: None,
        },
    ];
    for m in core {
        assert_eq!(decode::<CoreMessage>(&payload(&m)), Ok(m.clone()), "{m:?}");
    }
    // Absent optional fields are not written.
    let json = String::from_utf8(payload(&valid_core_messages()[5])).unwrap();
    assert!(!json.contains("account"), "{json}");
}

/// Account, resource and client address of an SSH grant request.
fn field(m: &mut AgentMessage) -> (&mut String, &mut String, &mut String) {
    let AgentMessage::SshGrantRequest {
        account,
        resource,
        client_address,
        ..
    } = m
    else {
        unreachable!()
    };
    (account, resource, client_address)
}

#[test]
fn ssh_grant_request_values_are_checked() {
    let refused = |change: fn(&mut AgentMessage)| {
        let mut m = ssh_grant_request();
        change(&mut m);
        matches!(m.validate(), Err(TunnelError::Protocol(_)))
    };
    assert!(ssh_grant_request().validate().is_ok());
    assert!(refused(|m| *field(m).0 = String::new()));
    assert!(refused(|m| *field(m).0 = " root".into()));
    assert!(refused(|m| *field(m).0 = "ro\not".into()));
    assert!(refused(|m| *field(m).0 = "x".repeat(257)));
    assert!(refused(|m| *field(m).1 = "Srv".into()));
    assert!(refused(|m| *field(m).1 = "a".repeat(64)));
    assert!(refused(|m| *field(m).1 = "-srv".into()));
    assert!(refused(|m| *field(m).2 = "10.1.2.3".into()));
    assert!(refused(|m| {
        let AgentMessage::SshGrantRequest { subject, .. } = m else {
            unreachable!()
        };
        *subject = "root".into();
    }));
    assert!(refused(|m| {
        let AgentMessage::SshGrantRequest {
            certificate_sha256, ..
        } = m
        else {
            unreachable!()
        };
        *certificate_sha256 = "AB".repeat(32);
    }));
}

#[test]
fn the_orders_of_a_supervisor_are_checked() {
    assert!(refused_core(&CoreMessage::SessionCut {
        session_id: "x".into()
    }));
    for (session_id, text) in [
        ("x", "a"),
        (GROUP, ""),
        (GROUP, "a\nb"),
        (GROUP, "a\u{1b}[2Jb"),
        (GROUP, "a\u{202E}b"),
        (GROUP, &"a".repeat(201)),
    ] {
        assert!(
            refused_core(&CoreMessage::SessionMessage {
                session_id: session_id.into(),
                text: text.into(),
            }),
            "{session_id} {text:?}"
        );
    }
}

#[test]
fn ssh_trust_and_host_key_are_checked() {
    let trust = |cas: Vec<String>, certificate: Option<String>| CoreMessage::SshTrust {
        version: 1,
        user_ca_p256_public: cas,
        host_ca_p256_public: vec![point()],
        host_certificate: certificate,
    };
    let host = |cas: Vec<String>| CoreMessage::SshTrust {
        version: 1,
        user_ca_p256_public: vec![point()],
        host_ca_p256_public: cas,
        host_certificate: None,
    };
    let h = point();
    assert!(host(vec![h.clone()]).validate().is_ok());
    assert!(refused_core(&host(vec![])));
    assert!(refused_core(&host(vec![point(); 5])));
    assert!(refused_core(&host(vec![h.clone(), h])));
    assert!(refused_core(&host(vec![URL_SAFE_NO_PAD.encode([4u8; 65])])));
    // The field is required.
    let json = format!(
        r#"{{"type":"ssh_trust","version":1,"user_ca_p256_public":["{}"]}}"#,
        point()
    );
    assert!(matches!(
        decode::<CoreMessage>(json.as_bytes()),
        Err(TunnelError::Protocol(_))
    ));
    let p = point();
    assert!(refused_core(&trust(vec![], None)));
    assert!(refused_core(&trust(vec![point(); 5], None)));
    assert!(refused_core(&trust(vec![p.clone(), p], None)));
    assert!(refused_core(&trust(
        vec![URL_SAFE_NO_PAD.encode([4u8; 65])],
        None
    )));
    assert!(refused_core(&trust(vec![point()], Some("AAAA".into()))));
    assert!(refused_core(&trust(
        vec![point()],
        Some(URL_SAFE_NO_PAD.encode([0u8; 5000]))
    )));
    assert!(refused_core(&CoreMessage::SshTrust {
        version: 0,
        user_ca_p256_public: vec![point()],
        host_ca_p256_public: vec![point()],
        host_certificate: None,
    }));
    assert!(refused_core(&CoreMessage::LoginRevoked {
        login_session: "x".into()
    }));
    for (session_id, deadline_secs, code) in [
        ("x", 0, "POL-E001"),
        (GROUP, MAX_DEADLINE_SECS + 1, "POL-E001"),
        (GROUP, 10, "POL-E004"),
        (GROUP, 10, "ACC-E006"),
        (GROUP, 10, ""),
    ] {
        assert!(
            refused_core(&CoreMessage::SessionDeadline {
                session_id: session_id.into(),
                deadline_secs,
                code: code.into(),
            }),
            "{session_id} {deadline_secs} {code}"
        );
    }
    for banner in [
        String::new(),
        "a\u{1b}[2Jb".into(),
        "a\r\nb".into(),
        "a\u{202E}b".into(),
        "a".repeat(ostena_common::config::notice::BANNER_MAX_BYTES + 1),
    ] {
        assert!(refused_core(&CoreMessage::Notice { banner }));
    }
    assert!(refused_core(&CoreMessage::SshGrant {
        request_id: 1,
        grant: "x".into()
    }));
    for (p256_public, proof) in [
        (point(), URL_SAFE_NO_PAD.encode([1u8; 63])),
        ("AAAA".to_owned(), URL_SAFE_NO_PAD.encode([1u8; 64])),
    ] {
        let m = AgentMessage::SshHostKey { p256_public, proof };
        assert!(matches!(m.validate(), Err(TunnelError::Protocol(_))));
    }
}

#[test]
fn ssh_session_params_need_account_and_host_key() {
    let params =
        |protocol, account: Option<&str>, target: Option<String>| CoreMessage::SessionParams {
            request_id: 1,
            session_id: GROUP.into(),
            protocol,
            host: "10.0.0.1".into(),
            port: 22,
            max_session_secs: 60,
            account: account.map(str::to_owned),
            target_p256_public: target,
            rdp: None,
            login_session: None,
            web: None,
            vnc: None,
            vault: false,
            vault_grant: None,
        };
    assert!(
        params(SessionProtocol::Ssh, Some("root"), Some(point()))
            .validate()
            .is_ok()
    );
    assert!(refused_core(&params(
        SessionProtocol::Ssh,
        None,
        Some(point())
    )));
    assert!(refused_core(&params(
        SessionProtocol::Ssh,
        Some("root"),
        None
    )));
    assert!(refused_core(&params(
        SessionProtocol::Ssh,
        Some(" root"),
        Some(point())
    )));
    assert!(refused_core(&params(
        SessionProtocol::Ssh,
        Some("root"),
        Some(URL_SAFE_NO_PAD.encode([4u8; 65]))
    )));
    assert!(refused_core(&params(
        SessionProtocol::Rdp,
        Some("root"),
        Some(point())
    )));
    // RDP without its parameters: refused (rdp_session_params_are_an_object).
    assert!(refused_core(&params(SessionProtocol::Rdp, None, None)));
    // A missing field decodes as absent, then is refused for SSH.
    let json = br#"{"type":"session_params","request_id":1,"session_id":"2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6","protocol":"ssh","host":"10.0.0.1","port":22,"max_session_secs":60}"#;
    assert!(matches!(
        decode::<CoreMessage>(json),
        Err(TunnelError::Protocol(_))
    ));
}

#[test]
fn rdp_session_params_are_an_object_for_rdp_only() {
    let params = |protocol, rdp: Option<serde_json::Value>| CoreMessage::SessionParams {
        request_id: 1,
        session_id: GROUP.into(),
        protocol,
        host: "srv-01.example.test".into(),
        port: 3389,
        max_session_secs: 60,
        account: None,
        target_p256_public: None,
        rdp,
        login_session: None,
        web: None,
        vnc: None,
        vault: false,
        vault_grant: None,
    };
    let object = serde_json::json!({"account": "CORP\\admin", "mode": "restricted_admin"});
    assert!(
        params(SessionProtocol::Rdp, Some(object.clone()))
            .validate()
            .is_ok()
    );
    assert!(refused_core(&params(SessionProtocol::Rdp, None)));
    assert!(refused_core(&params(
        SessionProtocol::Rdp,
        Some(serde_json::json!("x"))
    )));
    assert!(refused_core(&params(SessionProtocol::Ssh, Some(object))));
    let big = serde_json::json!({ "account": "a".repeat(MAX_RDP_PARAMS) });
    assert!(refused_core(&params(SessionProtocol::Rdp, Some(big))));
    let decoded = decode::<CoreMessage>(&payload(&params(
        SessionProtocol::Rdp,
        Some(serde_json::json!({"width": 1280})),
    )))
    .unwrap();
    assert!(matches!(
        decoded,
        CoreMessage::SessionParams { rdp: Some(_), .. }
    ));
}

#[test]
fn web_session_params_are_an_object_for_web_only() {
    let params = |protocol, web: Option<serde_json::Value>| CoreMessage::SessionParams {
        request_id: 1,
        session_id: GROUP.into(),
        protocol,
        host: "bmc.example.test".into(),
        port: 443,
        max_session_secs: 60,
        account: None,
        target_p256_public: None,
        rdp: None,
        login_session: None,
        web,
        vnc: None,
        vault: false,
        vault_grant: None,
    };
    let object = WebTargetParams {
        account: "admin".into(),
        site: "abcdefghijklmnopqrstuvwxyz".into(),
        apps_domain: "apps.example".into(),
        public_port: 443,
        origins: vec!["https://bmc.example.test".into()],
        spki_sha256: vec![],
        tls12: false,
        paths: vec![],
        auth: ostena_common::api::portal::WebAuth::Header {
            name: "X-Api-Key".into(),
            prefix: String::new(),
        },
        isolated: false,
        assertion_url: None,
    }
    .to_value();
    assert!(!object.as_object().unwrap().contains_key("assertion_url"));
    assert!(!object.as_object().unwrap().contains_key("paths"));
    let back: WebTargetParams = serde_json::from_value(object.clone()).unwrap();
    assert_eq!(back.auth.kind(), "header");
    let mut without = object.clone();
    without.as_object_mut().unwrap().remove("auth");
    let back: WebTargetParams = serde_json::from_value(without).unwrap();
    assert_eq!(back.auth.kind(), "none", "an older core plays nothing");
    assert!(
        params(SessionProtocol::Web, Some(object.clone()))
            .validate()
            .is_ok()
    );
    assert!(refused_core(&params(SessionProtocol::Web, None)));
    assert!(refused_core(&params(
        SessionProtocol::Rdp,
        Some(object.clone())
    )));
    let back: WebTargetParams = serde_json::from_value(object).unwrap();
    assert_eq!(back.public_port, 443);
    assert!(
        serde_json::from_value::<WebTargetParams>(serde_json::json!({"account": "a", "x": 1}))
            .is_err()
    );
}

#[test]
fn vnc_session_params_are_an_object_for_vnc_only() {
    use ostena_common::api::portal::{VncCredentials, VncLegacy, VncSecurity};
    let params = |protocol, vnc: Option<serde_json::Value>| CoreMessage::SessionParams {
        request_id: 1,
        session_id: GROUP.into(),
        protocol,
        host: "kvm01.example.test".into(),
        port: 5900,
        max_session_secs: 60,
        account: None,
        target_p256_public: None,
        rdp: None,
        login_session: Some(GROUP.into()),
        web: None,
        vnc,
        vault: false,
        vault_grant: None,
    };
    let object = VncTargetParams {
        account: "vnc".into(),
        resource: "kvm01".into(),
        security: VncSecurity::Legacy,
        target_name: None,
        certificate_sha256: None,
        legacy: vec![VncLegacy::VncAuth],
        credentials: VncCredentials::Password,
    }
    .to_value();
    assert!(!object.as_object().unwrap().contains_key("target_name"));
    assert_eq!(object["legacy"], serde_json::json!(["vnc_auth"]));
    assert!(
        params(SessionProtocol::Vnc, Some(object.clone()))
            .validate()
            .is_ok()
    );
    assert!(refused_core(&params(SessionProtocol::Vnc, None)));
    assert!(refused_core(&params(
        SessionProtocol::Vnc,
        Some(serde_json::json!("vnc"))
    )));
    assert!(refused_core(&params(
        SessionProtocol::Rdp,
        Some(object.clone())
    )));
    let back: VncTargetParams = serde_json::from_value(object).unwrap();
    assert_eq!(back.credentials, VncCredentials::Password);
    assert!(
        serde_json::from_value::<VncTargetParams>(serde_json::json!({
            "account": "a", "resource": "r", "security": "vencrypt",
            "credentials": "none", "password": "x"
        }))
        .is_err()
    );
}

/// ADR-0038: the source of the secret is told only when it is the vault, to
/// an agent that knows it, and with the login session the vault checks.
#[test]
fn a_secret_of_the_vault_is_asked_with_its_login_session() {
    let params = |vault, login: Option<&str>| CoreMessage::SessionParams {
        request_id: 1,
        session_id: GROUP.into(),
        protocol: SessionProtocol::Rdp,
        host: "srv-01.example.test".into(),
        port: 3389,
        max_session_secs: 60,
        account: None,
        target_p256_public: None,
        rdp: Some(serde_json::json!({})),
        login_session: login.map(str::to_owned),
        web: None,
        vnc: None,
        vault,
        vault_grant: None,
    };
    assert!(params(true, Some(GROUP)).validate().is_ok());
    assert!(refused_core(&params(true, None)));
    assert_eq!(params(true, Some(GROUP)).since(), 2);
    // An agent that would look for the secret of an application in a file is
    // never told of it.
    let CoreMessage::SessionParams {
        request_id,
        session_id,
        host,
        port,
        max_session_secs,
        ..
    } = params(true, Some(GROUP))
    else {
        panic!("session_params");
    };
    let web = CoreMessage::SessionParams {
        request_id,
        session_id,
        protocol: SessionProtocol::Web,
        host,
        port,
        max_session_secs,
        account: None,
        target_p256_public: None,
        rdp: None,
        login_session: Some(GROUP.into()),
        web: None,
        vnc: None,
        vault: true,
        vault_grant: None,
    };
    assert_eq!(web.since(), 3);
    assert_eq!(params(false, None).since(), 0);
    let local = serde_json::to_string(&params(false, None)).unwrap();
    assert!(!local.contains("vault"), "{local}");
    let answer = |answer: String| CoreMessage::VaultAnswer {
        request_id: 1,
        answer,
    };
    // JSON in JSON: escaped quotes included, the largest one fits.
    let largest = "\"abcdef\"".repeat(MAX_VAULT_MESSAGE / 8);
    assert!(encode(&answer(largest)).is_ok());
    assert!(refused_core(&answer("x".repeat(MAX_VAULT_MESSAGE + 1))));
    assert!(refused_core(&answer(String::new())));
}

/// The form of the core of `SessionParams.rdp`: optional fields left out,
/// the mode in snake case, and strict decoding.
#[test]
fn rdp_target_params_round_trip() {
    use ostena_common::api::portal::RdpMode;
    let params = RdpTargetParams {
        account: r"CORP\adm".into(),
        target_name: Some("win01.corp.example".into()),
        certificate_sha256: None,
        mode: RdpMode::RestrictedAdmin,
        width: 1280,
        height: 720,
        farm: None,
        laps: false,
        remote_app: None,
        target_ends_sessions: false,
    };
    let value = params.to_value();
    assert_eq!(
        value,
        serde_json::json!({
            "account": "CORP\\adm",
            "target_name": "win01.corp.example",
            "mode": "restricted_admin",
            "width": 1280,
            "height": 720,
        })
    );
    assert_eq!(
        serde_json::from_value::<RdpTargetParams>(value).unwrap(),
        params
    );
    // LAPS (ADR-0049): said only when it is so, which a former agent refuses.
    let laps = RdpTargetParams {
        laps: true,
        ..params.clone()
    };
    assert_eq!(laps.to_value()["laps"], true);
    // An application (ADR-0048), as `ostena-rdp` reads it.
    let app = |program: &str, arguments: Option<&str>| RdpRemoteAppParams {
        program: program.into(),
        arguments: arguments.map(Into::into),
    };
    let with_app = RdpTargetParams {
        remote_app: Some(app("||mmc", Some("/s"))),
        target_ends_sessions: false,
        ..params
    };
    assert_eq!(
        with_app.to_value()["remote_app"],
        serde_json::json!({ "program": "||mmc", "arguments": "/s" })
    );
    assert!(app(&"é".repeat(260), Some(&"a".repeat(2048))).is_valid());
    for refused in [
        app(" ", None),
        app(&"a".repeat(261), None),
        app("a\u{7}", None),
        app("a", Some("")),
        app("a", Some(&"a".repeat(2049))),
    ] {
        assert!(!refused.is_valid(), "{refused:?}");
    }
    assert!(
        serde_json::from_value::<RdpTargetParams>(serde_json::json!({
            "account": "a", "mode": "delegation", "width": 1, "height": 1, "x": 1
        }))
        .is_err()
    );
}

/// The farm of the target (ADR-0042): the JSON object the driver of the
/// agent reads (`ostena-rdp`, `the_farm_of_the_core_is_read`, reads this
/// same text), strict, and the largest one within the bound of the tunnel.
#[test]
fn the_farm_travels_with_the_rdp_parameters() {
    let json = r#"{"account":"CORP\\adm","mode":"restricted_admin","width":1280,"height":720,"farm":{"members":[{"name":"rdsh1.corp.example","certificate_sha256":"abababababababababababababababababababababababababababababababab"},{"name":"rdsh2.corp.example"}],"load_balance_info":"tsv://MS Terminal Services Plugin.1.Admins"}}"#;
    let member = |name: &str, certificate_sha256| RdpFarmMemberParams {
        name: name.into(),
        certificate_sha256,
    };
    let params = RdpTargetParams {
        account: r"CORP\adm".into(),
        target_name: None,
        certificate_sha256: None,
        mode: ostena_common::api::portal::RdpMode::RestrictedAdmin,
        width: 1280,
        height: 720,
        farm: Some(RdpFarmParams {
            members: vec![
                member("rdsh1.corp.example", Some("ab".repeat(32))),
                member("rdsh2.corp.example", None),
            ],
            load_balance_info: Some("tsv://MS Terminal Services Plugin.1.Admins".into()),
        }),
        laps: false,
        remote_app: None,
        target_ends_sessions: false,
    };
    assert_eq!(serde_json::to_string(&params).unwrap(), json);
    assert_eq!(
        serde_json::from_str::<RdpTargetParams>(json).unwrap(),
        params
    );
    let unknown = json.replace(r#""farm":{"#, r#""farm":{"any":true,"#);
    assert!(serde_json::from_str::<RdpTargetParams>(&unknown).is_err());

    // 64 names of 253 bytes, pinned, and every other field at its longest.
    let name = |n: usize| {
        let label = "a".repeat(63);
        format!(
            "{n:02}{}.{label}.{label}.{}",
            "a".repeat(61),
            "a".repeat(61)
        )
    };
    assert_eq!(name(1).len(), 253);
    let largest = RdpTargetParams {
        account: "a".repeat(256),
        target_name: Some(name(0)),
        certificate_sha256: Some("ab".repeat(32)),
        farm: Some(RdpFarmParams {
            members: (0..MAX_FARM_MEMBERS)
                .map(|n| member(&name(n), Some("ab".repeat(32))))
                .collect(),
            load_balance_info: Some("\"".repeat(MAX_LOAD_BALANCE_INFO)),
        }),
        ..params
    };
    rdp_session_fields(SessionProtocol::Rdp, Some(&largest.to_value())).unwrap();

    for (info, valid) in [
        ("tsv://x", true),
        (" ", true),
        ("", false),
        ("a\r\n", false),
        ("é", false),
    ] {
        assert_eq!(is_load_balance_info(info), valid, "{info:?}");
    }
    assert!(!is_load_balance_info(
        &"x".repeat(MAX_LOAD_BALANCE_INFO + 1)
    ));
}

/// The report of a session with and without the final host (ADR-0042): an
/// older agent does not send it, an older core never sees the field of a
/// session that was not redirected, and the name is bounded.
#[test]
fn the_final_host_of_a_report_is_optional_and_checked() {
    let older = format!(
        r#"{{"type":"session_closed","report_id":7,"session_id":"{GROUP}","reason":"fin","bytes_to_target":1,"bytes_from_target":2,"closed_at":1800000000}}"#
    );
    let message = decode::<AgentMessage>(older.as_bytes()).unwrap();
    assert_eq!(serde_json::to_string(&message).unwrap(), older);
    let with = |host: &str| {
        let host = serde_json::to_string(host).unwrap();
        decode::<AgentMessage>(
            older
                .replace('}', &format!(r#","redirected_to":{host}}}"#))
                .as_bytes(),
        )
    };
    assert!(matches!(
        with("rdsh1.corp.example"),
        Ok(AgentMessage::SessionClosed { redirected_to: Some(h), .. }) if h == "rdsh1.corp.example"
    ));
    for bad in [
        "",
        "a b",
        "a\n",
        "rdsh_1.example",
        "é.example",
        &"a.".repeat(127),
    ] {
        assert_eq!(with(bad).unwrap_err().code(), "TUN-E010", "{bad:?}");
    }
}

/// REG-SEC-03: an SSH session whose parameters would loosen the host key
/// verification of the target is refused. There is no way to ask for it:
/// the pinned key is mandatory (no key means no session, never "accept
/// what the target presents"), and any extra field, such as a request to
/// skip or relax the check, is refused by the strict decoding. Then the
/// driver compares the key exactly (`driver_pins_the_target_host_key_and_
/// authenticates_with_the_agent_key`, `SSH-E014`), and the core issues no
/// grant for a resource without a pinned key (`INV-E004`).
#[test]
fn reg_sec_03_session_params_cannot_loosen_the_host_key_check() {
    let base = r#"{"type":"session_params","request_id":1,"session_id":"2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6","protocol":"ssh","host":"10.0.0.1","port":22,"max_session_secs":60,"account":"root""#;
    let pinned = format!(r#"{base},"target_p256_public":"{}""#, point());
    assert!(decode::<CoreMessage>(format!("{pinned}}}").as_bytes()).is_ok());
    for json in [
        // No pinned key, or an empty one.
        format!("{base}}}"),
        format!(r#"{base},"target_p256_public":null}}"#),
        format!(r#"{base},"target_p256_public":""}}"#),
        // A pinned key plus a request to relax the check.
        format!(r#"{pinned},"strict_host_key_checking":false}}"#),
        format!(r#"{pinned},"host_key_check":"accept-new"}}"#),
        format!(r#"{pinned},"known_hosts":"none"}}"#),
    ] {
        assert!(
            matches!(
                decode::<CoreMessage>(json.as_bytes()),
                Err(TunnelError::Protocol(_))
            ),
            "{json}"
        );
    }
}

#[test]
fn ssh_field_names_are_not_redacted() {
    for name in [
        "p256_public",
        "proof",
        "subject",
        "login_session",
        "certificate_sha256",
        "account",
        "resource",
        "client_address",
        "user_ca_p256_public",
        "host_ca_p256_public",
        "host_authorities",
        "host_certificate",
        "target_p256_public",
        "authorities",
    ] {
        assert!(
            !ostena_common::logging::is_sensitive_field(name),
            "{name} would be redacted"
        );
    }
}

fn direct_grant(account: &str, target: &str) -> CoreMessage {
    CoreMessage::RdpDirectGrant {
        account: account.into(),
        target: target.into(),
        grant: "A".repeat(246),
        expires_at: 1_800_000_000,
    }
}

#[test]
fn native_rdp_messages_round_trip_and_are_checked() {
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for m in [
        direct_grant("CORP\\admin", "srv01"),
        CoreMessage::RdpListenerCertificate {
            certificate: format!("{pem}{pem}"),
            not_after: 1_800_000_000,
        },
    ] {
        m.validate().unwrap();
        let back: CoreMessage = decode(&payload(&m)).unwrap();
        assert_eq!(back, m);
    }
    // A `#` in the account would make `account#target` ambiguous.
    assert!(refused_core(&direct_grant("adm#in", "srv01")));
    assert!(refused_core(&direct_grant("admin", "SRV 01")));
    assert!(refused_core(&CoreMessage::RdpDirectGrant {
        account: "admin".into(),
        target: "srv01".into(),
        grant: "x".into(),
        expires_at: 1,
    }));
    assert!(refused_core(&CoreMessage::RdpListenerCertificate {
        certificate: "not a certificate".into(),
        not_after: 1,
    }));
    let key = |names: Vec<String>| AgentMessage::RdpListenerKey {
        p256_public: point(),
        proof: URL_SAFE_NO_PAD.encode([1u8; 64]),
        names,
    };
    key(vec!["gw01.corp.example".into()]).validate().unwrap();
    for names in [
        vec![],
        vec!["-bad.example".into()],
        vec!["a b".into()],
        vec!["x.example".into(); 9],
    ] {
        assert!(key(names).validate().is_err());
    }
}

fn ssh_probe() -> Probe {
    Probe {
        protocol: SessionProtocol::Ssh,
        host: "srv.example.test".into(),
        port: 22,
        tls_name: None,
        expected: Some(point()),
        account: Some("root".into()),
        tls12: false,
        vencrypt: false,
    }
}

#[test]
fn the_tests_of_a_destination_are_checked() {
    let sent = |edit: fn(&mut Probe)| {
        let mut probe = ssh_probe();
        edit(&mut probe);
        let message = CoreMessage::TargetProbe {
            request_id: 1,
            probe,
        };
        assert_eq!(message.since(), PROBES_SINCE);
        let frame = encode(&message).unwrap();
        decode::<CoreMessage>(&frame[4..]).map(|back| assert_eq!(back, message))
    };
    assert!(sent(|_| {}).is_ok());
    assert!(
        sent(|p| {
            p.account = None;
            p.expected = None;
        })
        .is_ok()
    );
    let refused: [fn(&mut Probe); 8] = [
        |p| p.port = 0,
        |p| p.host = "a b".into(),
        |p| p.tls_name = Some("-x".into()),
        |p| p.expected = Some("a".repeat(64)),
        // An account is only tried on the expected target.
        |p| p.expected = None,
        |p| p.account = Some(" root".into()),
        |p| {
            p.protocol = SessionProtocol::Rdp;
            p.expected = Some("a".repeat(64));
        },
        |p| {
            p.protocol = SessionProtocol::Web;
            p.account = None;
        },
    ];
    for (i, edit) in refused.into_iter().enumerate() {
        assert!(sent(edit).is_err(), "{i}");
    }
    assert!(
        sent(|p| {
            p.protocol = SessionProtocol::Web;
            p.account = None;
            p.expected = Some("a".repeat(64));
        })
        .is_ok()
    );
}

#[test]
fn the_reports_of_a_test_are_checked() {
    let told = |edit: fn(&mut ProbeReport)| {
        let mut report = ProbeReport::stopped(ProbeStep::Connect, "refus\u{1b}[31m");
        edit(&mut report);
        let message = AgentMessage::ProbeReport {
            request_id: 1,
            report,
        };
        assert_eq!(message.since(), PROBES_SINCE);
        let frame = encode(&message).unwrap();
        decode::<AgentMessage>(&frame[4..]).map(|back| assert_eq!(back, message))
    };
    assert!(told(|r| assert_eq!(r.detail, "refus[31m")).is_ok());
    assert!(told(|r| r.presented = Some("0".repeat(64))).is_ok());
    assert!(
        told(|r| {
            r.presented = Some(point());
            r.agent_key = Some(point());
        })
        .is_ok()
    );
    assert!(told(|r| r.detail = "a\nb".into()).is_err());
    assert!(told(|r| r.detail = "x".repeat(MAX_PROBE_DETAIL + 1)).is_err());
    assert!(told(|r| r.presented = Some("<b>".into())).is_err());
    assert!(told(|r| r.agent_key = Some("0".repeat(64))).is_err());
    // Cut on a character, whatever the target answered.
    let long = ProbeReport::stopped(ProbeStep::Protocol, &"é".repeat(400));
    assert_eq!(long.detail.len(), MAX_PROBE_DETAIL);
}

fn update_status() -> UpdateStatus {
    UpdateStatus {
        version: Some("1.2.0~rc.1".into()),
        serial: Some(1_798_000_000),
        platform: Some("debian-amd64".into()),
        code: None,
        detail: String::new(),
        last: Some(UpdateOutcome {
            serial: Some(1_798_000_000),
            code: Some("AGU-E010".into()),
            detail: "pas relié".into(),
            finished_at: 1_798_000_100,
        }),
    }
}

/// Whether the peer accepts `message`, which must be of the version 12.
fn carried<M: Message + PartialEq + std::fmt::Debug>(message: &M) -> bool {
    assert_eq!(message.since(), UPDATES_SINCE);
    let frame = encode(message).unwrap();
    decode::<M>(&frame[4..]).is_ok_and(|back| {
        assert_eq!(back, *message);
        true
    })
}

#[test]
fn what_an_agent_says_of_its_updates_is_checked() {
    let told = |edit: fn(&mut UpdateStatus)| {
        let mut status = update_status();
        edit(&mut status);
        carried(&AgentMessage::UpdateStatus { status })
    };
    assert!(told(|_| {}));
    assert!(told(|s| {
        s.version = None;
        s.serial = None;
        s.code = Some("AGU-E007".into());
        s.last = None;
    }));
    let refused: [fn(&mut UpdateStatus); 6] = [
        |s| s.version = Some("1\n2".into()),
        |s| s.serial = Some(0),
        |s| s.serial = Some(u64::MAX),
        |s| s.code = Some("AGU-E1".into()),
        |s| s.code = Some("AGU-Eé0".into()),
        |s| s.detail = "x".repeat(MAX_UPDATE_DETAIL + 1),
    ];
    for (i, edit) in refused.into_iter().enumerate() {
        assert!(!told(edit), "{i}");
    }
    let fetch = |name: &str, offset| {
        carried(&AgentMessage::UpdateFetch {
            serial: 1,
            name: name.into(),
            offset,
        })
    };
    assert!(fetch("ostena_1.0~rc.1_amd64.deb", 3 * UPDATE_CHUNK as u64));
    assert!(!fetch("ostena.deb", 1));
    assert!(!fetch("../ostena.deb", 0));
    assert!(!fetch("", 0));
    assert!(carried(&AgentMessage::UpdateProgress {
        serial: 1,
        step: UpdateStep::Refused,
        code: Some("AGU-E003".into()),
        detail: update_detail(&format!("a\n{}", "é".repeat(MAX_UPDATE_DETAIL))),
    }));
}

#[test]
fn an_offer_and_its_pieces_are_checked() {
    let offer = |signature: &str| {
        carried(&CoreMessage::UpdateOffer {
            serial: 1,
            manifest: "a\nb\n".into(),
            signature: signature.into(),
            description: "c\n".into(),
        })
    };
    assert!(offer("s\n"));
    assert!(!offer(""));
    assert!(!offer("\u{1b}[2J"));
    let chunk = |data: String| {
        carried(&CoreMessage::UpdateChunk {
            serial: 1,
            name: "ostena.deb".into(),
            offset: 0,
            data,
        })
    };
    // The largest piece holds in a message.
    assert!(chunk(encode_chunk(&vec![7; UPDATE_CHUNK])));
    assert!(chunk(String::new()));
    assert!(!chunk(encode_chunk(&vec![7; UPDATE_CHUNK + 1])));
    assert!(!chunk("%".into()));
}
