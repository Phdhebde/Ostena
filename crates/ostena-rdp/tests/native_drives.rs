//! The drives of a native client end to end (ADR-0028 section 4,
//! `REG-RDP-05`): a native client joins `rdpdr` and announces a drive and
//! a printer; the agent joins the channel only because the grant carries
//! the drive redirection, announces the drive alone to the test target,
//! answers for the printer, serves the read of a file (file-upload granted),
//! refuses its write (file-download absent) with a complete error response,
//! and completes the truncated error response of the client.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers outside #[test] functions"
)]

mod support;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::DesktopSize;
use ironrdp_core::decode;
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::rdp::vc::ChannelPduHeader;
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::{Action, find_size};
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_crypto::tls::target::TargetTrust;
use ostena_frame::DecoderCapabilities;
use ostena_grant::Rights;
use ostena_rdp::RdpError;
use ostena_rdp::channels::{StaticChannels, encode_static};
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::connect::{ConnectParams, establish};
use ostena_rdp::credssp::{Authentication, Mechanism};
use ostena_rdp::egfx::Egfx;
use ostena_rdp::rdpdr::{self, device_type, major, packet, status};
use ostena_rdp::server::accept::{GrantCheck, ListenerSettings, accept};
use ostena_rdp::server::admission::{Admission, AdmissionBounds};
use ostena_rdp::server::drive::DrivePolicy;
use ostena_rdp::server::login::{self, DirectLogin};
use ostena_rdp::server::pending::PendingGrants;
use ostena_rdp::server::relay::{NativeClient, NativeDriveLink, RelayEnd, RelayLink};
use ostena_rdp::session::{BrowserLink, DriveLink, SessionEnd, SessionLoop};
use ostena_rdp::transport::Transport;
use support::{DRIVE_FILE, Options, PASSWORD, Script, Target, USER, rdpdr_pdu};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

const NAME: &str = "gw01.corp.example.test";
const GRANT: &str = "v2.test-grant-of-the-direct-door.signature";
const LOGIN: &str = "CORP\\admin#srv01";
const CONTENT: &[u8] = b"the report of the workstation";

/// Drive redirection and file-upload, no file-download, no clipboard.
fn granted() -> Rights {
    Rights::DRIVE_REDIRECTION.with(Rights::FILE_UPLOAD)
}

struct Accept(Rights);

impl GrantCheck for Accept {
    type Verified = ();

    fn verify<'a>(
        &'a self,
        _login: &'a DirectLogin,
        _grant: &'a SecretString,
        _client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<(), RdpError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn rights(&self, _verified: &()) -> Rights {
        self.0
    }
}

fn connect_params(server: &str, trust: TargetTrust, auth: Authentication) -> ConnectParams {
    ConnectParams {
        server_name: server.into(),
        trust,
        auth: auth.into(),
        desktop: DesktopSize {
            width: 1280,
            height: 720,
        },
        keyboard: ostena_rdp::keyboard::KeyboardLayout::UNSPECIFIED,
        client_name: "ADMIN-WS".into(),
        hardware_id: [1, 2, 3, 4],
        profile: None,
        licenses: ostena_rdp::license::Licenses::new(None),
        label: "native".into(),
        graphics: false,
        clipboard: false,
        drives: true,
        remote_app: None,
    }
}

/// The agent: accepts, opens the target with `rdpdr`, relays.
async fn agent(
    listener: TcpListener,
    settings: ListenerSettings,
    pending: Arc<PendingGrants>,
    target: Arc<Target>,
    (rights, limit): (Rights, Option<u64>),
) -> (RelayEnd, SessionEnd) {
    let admission = Admission::new(AdmissionBounds {
        max_unauthenticated: 4,
        max_unauthenticated_per_source: 2,
    });
    let (tcp, peer) = listener.accept().await.unwrap();
    let slot = admission.admit(peer.ip()).unwrap();
    let accepted = accept(tcp, slot, &settings, &pending, &Accept(rights))
        .await
        .unwrap();
    let mut client = NativeClient::open(accepted.transport, &accepted.result)
        .await
        .unwrap();
    let (clip, drives) = client.serve_channels(
        ClipboardPolicy::new(rights, 1024),
        DrivePolicy::new(rights, limit),
        "admin@srv01",
    );
    assert!(!clip && drives);
    let (_, _, native) = client.graphics().unwrap();
    let mut params = connect_params(
        "target.example.test",
        TargetTrust::Pinned(target.fingerprint()),
        Authentication {
            username: USER.into(),
            password: SecretString::from(PASSWORD.to_owned()),
            spn: "TERMSRV/target.example.test".into(),
            mechanism: Mechanism::Ntlm,
            restricted_admin: false,
            workstation: "OST-AGENT".into(),
        },
    );
    params.graphics = true;
    let established = establish(target.addr, params).await.unwrap();
    let (to_client, relayed) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let (inputs_tx, inputs) = mpsc::channel(16);
    let (drive_to_client, drive_from_target) = mpsc::channel(16);
    let (drive_to_target, drive_from_client) = mpsc::channel(16);
    let session = SessionLoop::new(established.transport, established.result)
        .with_native_graphics(
            Egfx::new(DecoderCapabilities::TILES, false),
            BrowserLink {
                to_browser: to_client,
                acks,
                clipboard: None,
                drives: Some(DriveLink {
                    to_client: drive_to_client,
                    from_client: drive_from_client,
                }),
            },
            native.graphics,
            native.pointer_cache,
        )
        .unwrap()
        .with_drives();
    let (_stop, stop_rx) = watch::channel(false);
    let looped = tokio::spawn(session.run(inputs, stop_rx, None));
    let end = client
        .relay(RelayLink {
            relayed,
            acks: acks_tx,
            inputs: inputs_tx,
            clipboard: None,
            drives: Some(NativeDriveLink {
                to_target: drive_to_target,
                from_target: drive_from_target,
            }),
        })
        .await;
    let (session_end, _) = looped.await.unwrap();
    (end, session_end)
}

/// The next complete `rdpdr` message of the agent, `None` when the agent
/// disconnects.
async fn next_rdpdr(
    transport: &mut Transport,
    channel: u16,
    pending: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    loop {
        let Ok(Some(info)) = find_size(transport.pending()) else {
            transport.fill().await.ok()?;
            continue;
        };
        if transport.pending().len() < info.length {
            transport.fill().await.ok()?;
            continue;
        }
        let frame = transport.consume(info.length);
        if info.action != Action::X224 {
            continue;
        }
        match decode::<X224<McsMessage<'_>>>(&frame) {
            Ok(X224(McsMessage::SendDataIndication(data))) if data.channel_id == channel => {
                let header: ChannelPduHeader = decode(&data.user_data[..8]).unwrap();
                pending.extend_from_slice(&data.user_data[8..]);
                if header
                    .flags
                    .contains(ironrdp_pdu::rdp::vc::ChannelControlFlags::FLAG_LAST)
                {
                    return Some(std::mem::take(pending));
                }
            }
            Ok(X224(McsMessage::DisconnectProviderUltimatum(_))) => return None,
            _ => {}
        }
    }
}

fn device(kind: u32, id: u32, name: [u8; 8]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&kind.to_le_bytes());
    d.extend_from_slice(&id.to_le_bytes());
    d.extend_from_slice(&name);
    d.extend_from_slice(&0u32.to_le_bytes());
    d
}

fn response(device: u32, completion: u32, io_status: u32, tail: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [device, completion, io_status] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(tail);
    rdpdr_pdu(packet::DEVICE_IOCOMPLETION, &b)
}

/// What a session under `rights` and `limit` gave: the requests the client
/// got, the end of the relay, the answers the target got.
async fn session(
    rights: Rights,
    limit: Option<u64>,
) -> (Vec<&'static str>, RelayEnd, Vec<(u32, Vec<u8>)>) {
    let target = Arc::new(Target::start(Options {
        script: Script::Drives,
        ..Options::default()
    }));
    let pki = TestPki::new("native").unwrap();
    let identity = pki.server(&[NAME]).unwrap();
    let fingerprint = ostena_crypto::tls::fingerprint(identity.certificate());
    let settings = ListenerSettings {
        tls: native_listener_config(&identity, NativeVersions::Tls13).unwrap(),
        public_key: listener_public_key(&identity).unwrap(),
        login_grace: Duration::from_secs(10),
    };
    let pending = Arc::new(PendingGrants::new());
    pending
        .push(
            login::parse(LOGIN, None).unwrap().key(),
            SecretString::from(GRANT.to_owned()),
            Duration::from_secs(60),
            Instant::now(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let agent = tokio::spawn(agent(
        listener,
        settings,
        pending,
        target.clone(),
        (rights, limit),
    ));

    // The native client joins `rdpdr` only, and plays its side by hand.
    let established = establish(
        addr,
        connect_params(
            NAME,
            TargetTrust::Pinned(fingerprint),
            Authentication {
                username: LOGIN.into(),
                password: SecretString::from(GRANT.to_owned()),
                spn: format!("TERMSRV/{NAME}"),
                mechanism: Mechanism::Ntlm,
                restricted_admin: false,
                workstation: "ADMIN-WS".into(),
            },
        ),
    )
    .await
    .unwrap();
    let user = established.result.user_channel_id;
    let channel = StaticChannels::from_set(&established.result.static_channels)
        .id_of(rdpdr::CHANNEL)
        .expect("rdpdr joined: the grant allows the drives");
    let mut transport = established.transport;
    let mut buffer = Vec::new();
    let mut printer_refused = false;
    let mut served = Vec::new();
    let client = async {
        while let Some(message) = tokio::time::timeout(
            Duration::from_secs(20),
            next_rdpdr(&mut transport, channel, &mut buffer),
        )
        .await
        .expect("rdpdr within 20 s")
        {
            let (header, _) = rdpdr::header(&message).unwrap();
            let mut replies = Vec::new();
            match header.packet {
                packet::SERVER_ANNOUNCE => {
                    replies.push(rdpdr_pdu(packet::CLIENTID_CONFIRM, &message[4..]));
                    let mut name = 0u32.to_le_bytes().to_vec(); // ASCII
                    name.extend_from_slice(&0u32.to_le_bytes());
                    name.extend_from_slice(&3u32.to_le_bytes());
                    name.extend_from_slice(b"WS\0");
                    replies.push(rdpdr_pdu(packet::CLIENT_NAME, &name));
                }
                packet::SERVER_CAPABILITY => {
                    replies.push(rdpdr_pdu(packet::CLIENT_CAPABILITY, &[0, 0, 0, 0]));
                }
                packet::CLIENTID_CONFIRM => {
                    let mut list = 2u32.to_le_bytes().to_vec();
                    list.extend_from_slice(&device(
                        device_type::FILESYSTEM,
                        1,
                        *b"C\0\0\0\0\0\0\0",
                    ));
                    list.extend_from_slice(&device(device_type::PRINT, 2, *b"PRN1\0\0\0\0"));
                    replies.push(rdpdr_pdu(packet::DEVICELIST_ANNOUNCE, &list));
                }
                packet::DEVICE_REPLY => {
                    let id = u32::from_le_bytes(message[4..8].try_into().unwrap());
                    let result = u32::from_le_bytes(message[8..12].try_into().unwrap());
                    if id == 2 {
                        assert_eq!(result, status::NOT_SUPPORTED);
                        printer_refused = true;
                    }
                }
                packet::DEVICE_IOREQUEST => {
                    let request = rdpdr::io_request(&message).unwrap();
                    served.push(request.request.name());
                    let reply = match request.request {
                        rdpdr::Request::Create { ref path, .. } => {
                            assert_eq!(path, DRIVE_FILE);
                            response(1, request.completion, 0, &[5, 0, 0, 0, 0])
                        }
                        rdpdr::Request::Read { length, offset } => {
                            assert_eq!((length, offset), (4096, 0));
                            let mut tail =
                                u32::try_from(CONTENT.len()).unwrap().to_le_bytes().to_vec();
                            tail.extend_from_slice(CONTENT);
                            response(1, request.completion, 0, &tail)
                        }
                        // A truncated error response: no Length.
                        rdpdr::Request::QueryInformation => {
                            response(1, request.completion, status::ACCESS_DENIED, &[])
                        }
                        rdpdr::Request::Write { length, .. } => {
                            let mut tail = length.to_le_bytes().to_vec();
                            tail.push(0);
                            response(1, request.completion, 0, &tail)
                        }
                        rdpdr::Request::Close => response(1, request.completion, 0, &[0; 4]),
                        ref other => panic!("never forwarded: {other:?}"),
                    };
                    replies.push(reply);
                }
                other => panic!("rdpdr inattendu : {other:#x}"),
            }
            for reply in replies {
                let frame = encode_static(user, channel, &reply).unwrap();
                transport.write_all(&frame).await.unwrap();
            }
        }
    };
    client.await;
    assert!(printer_refused);
    let (end, session_end) = tokio::time::timeout(Duration::from_secs(20), agent)
        .await
        .expect("agent within 20 s")
        .unwrap();
    assert_eq!(session_end, SessionEnd::Closed);
    assert_eq!(end.error, None);

    let target = Arc::try_unwrap(target).ok().expect("one owner left");
    let seen = target.join();
    assert_eq!(seen.error, None);
    assert!(seen.rdpdr_joined);
    // The target saw the drive only.
    assert_eq!(seen.drive_devices, [(device_type::FILESYSTEM, 1)]);
    (served, end, seen.drive_responses.clone())
}

#[tokio::test]
async fn the_drive_of_the_client_is_served_under_the_functions_of_the_grant() {
    let (served, end, responses) = session(granted(), None).await;
    // The write never reached the client.
    assert_eq!(served, ["create", "read", "query_information", "close"]);
    assert_eq!(end.drives.drives, 1);
    assert_eq!(end.drives.refused, 2, "the printer and the write");
    assert_eq!(end.drives.completed, 1);
    assert_eq!(end.drives.bytes_read, CONTENT.len() as u64);

    let by = |completion: u32| {
        responses
            .iter()
            .find(|(c, _)| *c == completion)
            .map(|(_, m)| m.clone())
            .unwrap()
    };
    // The read: the data of the client.
    assert!(by(2).ends_with(CONTENT));
    // The write: refused by the agent, Length and padding present.
    let write = by(3);
    assert_eq!(
        rdpdr::io_response(&write).unwrap().0.io_status,
        status::ACCESS_DENIED
    );
    assert_eq!(write.len(), 21);
    // The query: the truncated error of the client completed (REG-RDP-05).
    let query = by(4);
    assert_eq!(
        rdpdr::io_response(&query).unwrap().0.io_status,
        status::ACCESS_DENIED
    );
    assert_eq!(query.len(), 20);
    let _ = major::CLOSE;
}

/// The size of the files limited, with both functions: the read and the
/// write that go past it are refused in full, and the session goes on.
#[tokio::test]
async fn files_past_the_limit_do_not_cross_the_agent() {
    let rights = granted().with(Rights::FILE_DOWNLOAD);
    let status_of = |responses: &[(u32, Vec<u8>)], completion: u32| {
        let (_, message) = responses.iter().find(|(c, _)| *c == completion).unwrap();
        (
            rdpdr::io_response(message).unwrap().0.io_status,
            message.len(),
        )
    };
    let whole = CONTENT.len() as u64;
    // Room for both.
    let (served, end, responses) = session(rights, Some(whole)).await;
    assert_eq!(
        served,
        ["create", "read", "write", "query_information", "close"]
    );
    assert_eq!(end.drives.bytes_read, whole);
    assert_eq!(status_of(&responses, 2).0, status::SUCCESS);
    // For neither.
    let (served, end, responses) = session(rights, Some(1)).await;
    assert_eq!(served, ["create", "read", "query_information", "close"]);
    assert_eq!((end.drives.bytes_read, end.drives.bytes_written), (0, 0));
    assert_eq!(status_of(&responses, 2), (status::FILE_TOO_LARGE, 20));
    assert_eq!(status_of(&responses, 3), (status::FILE_TOO_LARGE, 21));
}
