//! A published application instead of the desktop, end to end (ADR-0048):
//! the driver joins `rail`, opens the program, keeps its window maximised
//! and says why when the target refuses it.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::DisconnectedSessions;
use ostena_common::secret::SecretString;
use ostena_crypto::hmac::HmacKey;
use ostena_frame::DecoderCapabilities;
use ostena_rdp::RdpError;
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::driver::{
    Ended, Graphics, NativeGraphics, RdpDriver, RdpMode, RdpPolicy, RdpSessionParams, SecretSource,
    TargetParams, Validation,
};
use ostena_rdp::profile::to_hex;
use ostena_rdp::remote_app::RemoteApp;
use ostena_rdp::session::{BrowserLink, SessionEnd};
use ostena_session::Driver;
use support::{Options, PASSWORD, Script, Target, UNPUBLISHED, USER, loopback, scope};
use tokio::sync::mpsc;

struct Password;

impl SecretSource for Password {
    fn password(&self, _account: &str) -> Result<SecretString, RdpError> {
        Ok(SecretString::from(PASSWORD.to_owned()))
    }
}

fn driver() -> RdpDriver {
    RdpDriver::new(
        Arc::new(RdpPolicy {
            production: false,
            validation: Validation::Pinned,
            password_delegation: false,
            ntlm_fallback: true,
            realms: Vec::new(),
            identity_key: HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            workstation: "GW01".into(),
            disconnected_sessions: DisconnectedSessions::Keep,
        }),
        Arc::new(Password),
        Arc::new(scope(&[3389])),
    )
}

/// Opens `program` on `target`, for a browser or a native client, up to the
/// end of the session.
async fn play(target: &Target, program: &str, native: bool) -> Result<Ended, RdpError> {
    let (to_browser, mut relayed) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let params = TargetParams {
        session: RdpSessionParams {
            account: USER.into(),
            target_name: Some("srv01.example.test".into()),
            certificate_sha256: Some(to_hex(&target.fingerprint())),
            mode: RdpMode::RestrictedAdmin,
            width: 1280,
            height: 720,
            profile: None,
            farm: None,
            laps: false,
            remote_app: Some(RemoteApp {
                program: program.into(),
                arguments: Some("/s srv-01".into()),
            }),
            target_ends_sessions: false,
        },
        keyboard: ostena_rdp::keyboard::KeyboardLayout::UNSPECIFIED,
        label: "admin@srv01".into(),
        graphics: Some(Graphics {
            decoder: DecoderCapabilities::TILES,
            avc444: false,
            link: BrowserLink {
                to_browser,
                acks,
                clipboard: None,
                drives: None,
            },
            observer: None,
            clipboard: ClipboardPolicy::DENIED,
            native: native.then(|| NativeGraphics {
                graphics: false,
                versions: Vec::new(),
                pointer_cache: 32,
            }),
        }),
        entra: None,
    };
    let pinned = loopback(target.addr.port()).await;
    let connection = driver()
        .connect(&pinned, params, Duration::from_secs(20))
        .await?;
    // The window orders are for the agent, never for the client.
    assert!(relayed.recv().await.is_none());
    drop(acks_tx);
    Ok(connection.ended().await.unwrap())
}

fn target(script: Script) -> Target {
    Target::start(Options {
        restricted_admin: true,
        script,
        ..Options::default()
    })
}

#[tokio::test]
async fn the_application_is_opened_and_its_window_kept_in_view() {
    for native in [false, true] {
        let target = target(Script::RemoteApp);
        let ended = play(&target, "||mmc", native).await.unwrap();
        assert_eq!(ended.end, SessionEnd::Closed, "native {native}");
        let seen = target.join();
        assert_eq!(seen.error, None);
        let kinds: Vec<u8> = seen.rail.iter().map(|m| m[0]).collect();
        assert_eq!(kinds, [5, 0x0b, 3, 1, 4, 4]);
        // SC_MAXIMIZE, then SC_RESTORE, for window 9.
        assert_eq!(seen.rail[4], [4, 0, 10, 0, 9, 0, 0, 0, 0x30, 0xf0]);
        assert_eq!(seen.rail[5], [4, 0, 10, 0, 9, 0, 0, 0, 0x20, 0xf1]);
    }
}

#[tokio::test]
async fn a_refused_application_ends_the_session_with_its_cause() {
    let refusing = target(Script::RemoteApp);
    let ended = play(&refusing, UNPUBLISHED, false).await.unwrap();
    let SessionEnd::Failed(error) = ended.end else {
        panic!("{:?}", ended.end);
    };
    assert_eq!(error.code(), "RDP-E040");
    assert!(error.to_string().contains("non publiée"), "{error}");
    // A target without the capability: refused while connecting, never the
    // whole desktop instead.
    let plain = target(Script::Graphics);
    let error = play(&plain, "||mmc", false).await.unwrap_err();
    assert_eq!(error.code(), "RDP-E040", "{error}");
}
