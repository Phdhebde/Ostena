//! End-to-end tests of the inner connection of an RD Gateway channel
//! (ADR-0028 section 2): an IronRDP client connector with TLS alone
//! (`PROTOCOL_SSL`, what a `.rdp` file with `enablecredsspsupport:i:0`
//! asks), in memory, against [`accept_inner`] on the listener profile.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::net::SocketAddr;
use std::time::Duration;

use ironrdp_connector::{
    ClientConnector, ConnectionResult, Credentials, DesktopSize, Sequence as _,
};
use ironrdp_core::WriteBuf;
use ironrdp_pdu::gcc;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::ServerName;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_crypto::tls::target::{TargetTrust, target_client_config};
use ostena_grant::Rights;
use ostena_rdp::RdpError;
use ostena_rdp::server::accept::{ListenerSettings, accept_inner};
use ostena_rdp::server::login;
use ostena_rdp::transport::{MAX_PDU, Transport, read_pdu};

const NAME: &str = "gw01.corp.example.test";

fn peer() -> SocketAddr {
    "192.0.2.7:51000".parse().unwrap()
}

fn config(nla_only: bool) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        desktop_size: DesktopSize {
            width: 1280,
            height: 800,
        },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: !nla_only,
        enable_credssp: nla_only,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username: "adm".into(),
            password: String::new(),
        },
        domain: None,
        client_build: 0,
        client_name: "ADMIN-WS".into(),
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    }
}

async fn read_hinted(
    transport: &mut Transport,
    hint: &dyn ironrdp_pdu::PduHint,
) -> Result<Vec<u8>, RdpError> {
    loop {
        let pdu = read_pdu(transport, MAX_PDU, |b| {
            hint.find_size(b)
                .map(|f| f.map(|(_, size)| size))
                .map_err(|e| RdpError::Protocol(e.to_string()))
        })
        .await?;
        if matches!(hint.find_size(&pdu), Ok(Some((true, _)))) {
            return Ok(pdu);
        }
    }
}

/// The client side: X.224, TLS against the pinned listener certificate,
/// then the connection sequence.
async fn client(
    mut transport: Transport,
    fingerprint: [u8; 32],
    nla_only: bool,
) -> Result<ConnectionResult, RdpError> {
    let err = |e: ironrdp_connector::ConnectorError| RdpError::Protocol(e.to_string());
    let mut connector = ClientConnector::new(config(nla_only), peer());
    let mut buf = WriteBuf::new();
    connector.step_no_input(&mut buf).map_err(err)?;
    transport.write_all(buf.filled()).await?;
    let hint = connector.next_pdu_hint().unwrap();
    let confirm = read_hinted(&mut transport, hint).await?;
    buf.clear();
    connector.step(&confirm, None, &mut buf).map_err(err)?;
    assert!(connector.should_perform_security_upgrade());
    let (tls, check) = target_client_config(&TargetTrust::Pinned(fingerprint)).unwrap();
    transport
        .start_tls(tls, ServerName::try_from(NAME.to_owned()).unwrap(), &check)
        .await?;
    connector.mark_security_upgrade_as_done();
    assert!(!connector.should_perform_credssp());
    loop {
        if let Some(outcome) = connector.state.take_outcome() {
            return match outcome {
                ironrdp_connector::ConnectionOutcome::Connected(result) => Ok(result),
                ironrdp_connector::ConnectionOutcome::Redirected(_) => Err(RdpError::Redirected),
            };
        }
        buf.clear();
        if connector.should_perform_multitransport() {
            connector.skip_multitransport(&mut buf).map_err(err)?;
        } else if let Some(hint) = connector.next_pdu_hint() {
            let pdu = read_hinted(&mut transport, hint).await?;
            connector.step(&pdu, None, &mut buf).map_err(err)?;
        } else {
            connector.step_no_input(&mut buf).map_err(err)?;
        }
        if !buf.filled().is_empty() {
            transport.write_all(buf.filled()).await?;
        }
    }
}

fn settings() -> (ListenerSettings, [u8; 32]) {
    let pki = TestPki::new("inner").unwrap();
    let identity = pki.server(&[NAME]).unwrap();
    let fingerprint = ostena_crypto::tls::fingerprint(identity.certificate());
    (
        ListenerSettings {
            tls: native_listener_config(&identity, NativeVersions::Tls13).unwrap(),
            public_key: listener_public_key(&identity).unwrap(),
            login_grace: Duration::from_secs(10),
        },
        fingerprint,
    )
}

#[tokio::test]
async fn the_inner_connection_is_accepted_with_tls_alone() {
    let (settings, fingerprint) = settings();
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let login = login::parse("CORP\\adm#srv01", None).unwrap();
    let server = tokio::spawn(async move {
        accept_inner(
            Transport::memory(theirs, peer()),
            &settings,
            login,
            "tunnel-session",
            Rights::NONE,
        )
        .await
    });
    let connected = tokio::time::timeout(
        Duration::from_secs(20),
        client(Transport::memory(ours, peer()), fingerprint, false),
    )
    .await
    .expect("client within 20 s")
    .unwrap();
    let accepted = server.await.unwrap().unwrap();
    assert_eq!(accepted.protocol, SecurityProtocol::SSL);
    assert_eq!(accepted.verified, "tunnel-session");
    assert_eq!(accepted.login.target(), "srv01");
    assert_eq!(accepted.tls_version, "TLSv1_3");
    assert_eq!(accepted.peer, peer());
    assert_eq!(accepted.credssp_rounds, 0);
    assert_eq!(
        (
            accepted.client.desktop_width,
            accepted.client.desktop_height
        ),
        (1280, 800)
    );
    assert_eq!(connected.desktop_size.width, 1280);
}

#[tokio::test]
async fn a_client_that_requires_nla_inside_is_refused() {
    let (settings, fingerprint) = settings();
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let login = login::parse("adm#srv01", None).unwrap();
    let server = tokio::spawn(async move {
        let refused = accept_inner(
            Transport::memory(theirs, peer()),
            &settings,
            login,
            (),
            Rights::NONE,
        )
        .await;
        // The inner connection ends with the refusal.
        refused.map(|_| ())
    });
    // A client that offers NLA only (not supported on the inner connection
    // at M3) is refused before TLS.
    let client = tokio::time::timeout(
        Duration::from_secs(20),
        client(Transport::memory(ours, peer()), fingerprint, true),
    )
    .await
    .expect("client within 20 s");
    assert!(client.is_err());
    assert_eq!(server.await.unwrap().unwrap_err().code(), "RDP-E027");
}
