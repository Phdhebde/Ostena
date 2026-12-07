//! Replays the cargo-fuzz corpora (`fuzz/corpus/rdp_*`) on the stable
//! toolchain, so that every input the fuzzer kept is a regression test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "test helpers outside #[test] functions; scenario list"
)]

mod support;

use std::path::PathBuf;

fn replay(target: &str, run: fn(&[u8])) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).expect("corpus directory must exist") {
        let data = std::fs::read(entry.expect("entry").path()).expect("corpus file");
        run(&data);
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}

#[test]
fn replay_rdp_smb_negotiate_corpus() {
    replay("rdp_smb_negotiate", ostena_rdp::fuzz::smb_negotiate);
}

#[test]
fn replay_rdp_x224_corpus() {
    replay("rdp_x224", ostena_rdp::fuzz::x224);
}

#[test]
fn replay_rdp_mcs_gcc_corpus() {
    replay("rdp_mcs_gcc", ostena_rdp::fuzz::mcs_gcc);
}

#[test]
fn replay_rdp_tsrequest_corpus() {
    replay("rdp_tsrequest", ostena_rdp::fuzz::ts_request);
}

#[test]
fn replay_rdp_license_corpus() {
    replay("rdp_license", ostena_rdp::fuzz::license);
}

#[test]
fn replay_rdp_session_corpus() {
    replay("rdp_session", ostena_rdp::fuzz::session);
}

/// The session seeds go through the frame handling, not only the framing:
/// the logoff of the target ends the session as the loop would.
#[test]
fn session_seed_reaches_the_demultiplexer() {
    use ostena_rdp::session::{Demux, SessionEnd};

    let seed = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/rdp_session/seed-logoff-stream"),
    )
    .expect("seed");
    let mut demux = Demux::new(1003, Some(1003 + u16::from(seed[0])), 1002);
    let end = demux.feed(&seed[2..]).expect("no protocol error");
    assert_eq!(end, Some(SessionEnd::Closed));
    assert!(demux.counters().frames > 1);
}

#[test]
fn replay_rdp_egfx_corpus() {
    replay("rdp_egfx", ostena_rdp::fuzz::egfx);
}

#[test]
fn replay_rdp_drdynvc_corpus() {
    replay("rdp_drdynvc", ostena_rdp::fuzz::drdynvc);
}

/// The seed of `rdp_drdynvc` goes through the whole pipeline: both
/// graphics messages are relayed.
#[test]
fn drdynvc_seed_reaches_the_graphics_pipeline() {
    use ostena_frame::DecoderCapabilities;
    use ostena_rdp::channels::{DRDYNVC, StaticChannels};
    use ostena_rdp::egfx::Egfx;
    use ostena_rdp::pipeline::{GraphicsPipeline, Output};

    let data = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/rdp_drdynvc/seed-open-frames-close"),
    )
    .unwrap();
    let mut pipeline = GraphicsPipeline::with_channels(
        1002,
        StaticChannels::with(&[(DRDYNVC, 1004)]),
        Egfx::new(
            DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES),
            false,
        ),
    )
    .unwrap();
    let mut rest = &data[..];
    let mut out = Output::default();
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        pipeline.feed(1004, &rest[2..2 + len], &mut out).unwrap();
        rest = &rest[2 + len..];
    }
    assert_eq!(out.to_browser.len(), 2);
    assert_eq!(out.to_browser[1].end_frames, [1]);
}

#[test]
fn replay_rdp_cliprdr_corpus() {
    replay("rdp_cliprdr", ostena_rdp::fuzz::cliprdr);
}

/// The clipboard seeds, built by [`clipboard_seed`], go through the whole
/// exchange: the text of the target reaches the browser, the text of the
/// browser is served to the target.
#[test]
fn cliprdr_seed_reaches_the_clipboard() {
    use ostena_common::secret::SecretString;
    use ostena_rdp::channels::{DRDYNVC, StaticChannels};
    use ostena_rdp::cliprdr::{CHANNEL, Clipboard, ClipboardPolicy};
    use ostena_rdp::egfx::Egfx;
    use ostena_rdp::pipeline::{GraphicsPipeline, Output};

    let data = clipboard_seed();
    let stored = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/rdp_cliprdr/seed-copy-paste"),
    )
    .unwrap();
    assert_eq!(stored, data, "seed out of date: run write_clipboard_seeds");
    let mut pipeline = GraphicsPipeline::with_channels(
        1002,
        StaticChannels::with(&[(DRDYNVC, 1004), (CHANNEL, 1005)]),
        Egfx::new(ostena_frame::DecoderCapabilities::TILES, false),
    )
    .unwrap();
    assert!(pipeline.set_clipboard(Clipboard::new(
        ClipboardPolicy {
            to_target: true,
            from_target: true,
            max_size: 256,
        },
        "seed",
    )));
    let mut rest = &data[1..];
    let mut copied = 0;
    while rest.len() >= 2 {
        let prefix = u16::from_le_bytes([rest[0], rest[1]]);
        let len = usize::from(prefix & 0x7fff);
        let record = &rest[2..2 + len];
        if prefix & 0x8000 != 0 {
            let text = String::from_utf8(record.to_vec()).unwrap();
            let pdus = pipeline
                .clipboard_from_browser(SecretString::from(text))
                .unwrap();
            assert_ne!(pdus.len(), 0, "the text is offered to the target");
        } else {
            let mut out = Output::default();
            pipeline.feed(1005, record, &mut out).unwrap();
            copied += usize::from(out.clipboard.is_some());
        }
        rest = &rest[2 + len..];
    }
    assert_eq!(copied, 1);
    let counters = pipeline.clipboard_counters().unwrap();
    assert_eq!((counters.from_target, counters.to_target), (1, 1));
}

/// The clipboard seed: the functions both ways, the capabilities and
/// Monitor Ready of the target, a copy on the target (text and image) and
/// its data, a text of the browser, a paste on the target, a file stream
/// request and a lock.
fn clipboard_seed() -> Vec<u8> {
    use ironrdp_cliprdr::pdu::{
        Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
        ClipboardPdu, ClipboardProtocolVersion, FileContentsFlags, FileContentsRequest,
        FormatDataRequest, FormatDataResponse, FormatList, LockDataId,
    };
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
    use ostena_rdp::cliprdr::encode_unicode_text;

    let chunk = |pdu: &ClipboardPdu<'_>| {
        let message = encode_vec(pdu).unwrap();
        let mut out = encode_vec(&ChannelPduHeader {
            length: u32::try_from(message.len()).unwrap(),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        })
        .unwrap();
        out.extend_from_slice(&message);
        out
    };
    let records: Vec<(bool, Vec<u8>)> = vec![
        (
            false,
            chunk(&ClipboardPdu::Capabilities(Capabilities::new(
                ClipboardProtocolVersion::V2,
                ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
            ))),
        ),
        (false, chunk(&ClipboardPdu::MonitorReady)),
        (
            false,
            chunk(&ClipboardPdu::FormatList(
                FormatList::new_unicode(
                    &[
                        ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                        ClipboardFormat::new(ClipboardFormatId::CF_DIB),
                    ],
                    true,
                )
                .unwrap(),
            )),
        ),
        (
            false,
            chunk(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(encode_unicode_text("ipconfig /all")),
            )),
        ),
        (true, b"Get-ChildItem C:\\".to_vec()),
        (
            false,
            chunk(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            })),
        ),
        (
            false,
            chunk(&ClipboardPdu::FileContentsRequest(FileContentsRequest {
                stream_id: 1,
                index: 0,
                flags: FileContentsFlags::RANGE,
                position: 0,
                requested_size: 4096,
                data_id: None,
            })),
        ),
        (false, chunk(&ClipboardPdu::LockData(LockDataId(1)))),
    ];
    let mut out = vec![3u8];
    for (browser, record) in records {
        let mut prefix = u16::try_from(record.len()).unwrap();
        if browser {
            prefix |= 0x8000;
        }
        out.extend_from_slice(&prefix.to_le_bytes());
        out.extend_from_slice(&record);
    }
    out
}

/// Writes the clipboard seed:
/// `cargo test -p ostena-rdp --test fuzz_corpus -- --ignored`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_clipboard_seeds() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/rdp_cliprdr");
    std::fs::create_dir_all(&dir).unwrap();
    let seed = clipboard_seed();
    std::fs::write(dir.join("seed-copy-paste"), &seed).unwrap();
    // The same exchange with one direction, then none.
    for (name, functions) in [("seed-to-target-only", 1u8), ("seed-denied", 0)] {
        let mut other = seed.clone();
        other[0] = functions;
        std::fs::write(dir.join(name), other).unwrap();
    }
}

/// Regenerates the seeds of the graphics corpora from the generators of
/// the tests: `cargo test -p ostena-rdp --test fuzz_corpus -- --ignored`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_graphics_seeds() {
    use ironrdp_core::encode_vec;
    use ironrdp_dvc::pdu::{
        CapabilitiesRequestPdu, CapsVersion, ClosePdu, CreateRequestPdu, DataFirstPdu, DataPdu,
        DrdynvcDataPdu, DrdynvcServerPdu,
    };
    use ironrdp_egfx::pdu::{CapabilitiesV81Flags, CapabilitySet};
    use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
    use ostena_rdp::testing::egfx::{avc420_wire, confirm, create, end, start, wrap};

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let prefixed = |messages: &[Vec<u8>]| {
        let mut out = Vec::new();
        for m in messages {
            out.extend_from_slice(&u16::try_from(m.len()).unwrap().to_le_bytes());
            out.extend_from_slice(m);
        }
        out
    };
    let set = CapabilitySet::V8_1 {
        flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
    };
    let setup = wrap(&[confirm(&set), create(1, 64, 64)]).0;
    let frame = wrap(&[start(1), avc420_wire(1, 64, 64), end(1)]).0;
    let mut egfx = vec![0b101];
    egfx.extend_from_slice(&prefixed(&[setup.clone(), frame.clone()]));
    std::fs::create_dir_all(dir.join("rdp_egfx")).unwrap();
    std::fs::write(dir.join("rdp_egfx/seed-avc420-frame"), &egfx).unwrap();

    let chunk = |pdu: &DrdynvcServerPdu| {
        let message = encode_vec(pdu).unwrap();
        let mut out = encode_vec(&ChannelPduHeader {
            length: u32::try_from(message.len()).unwrap(),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        })
        .unwrap();
        out.extend_from_slice(&message);
        out
    };
    let gfx = ironrdp_egfx::CHANNEL_NAME;
    let mut chunks = vec![
        chunk(&DrdynvcServerPdu::Capabilities(
            CapabilitiesRequestPdu::new(CapsVersion::V2, Some([0; 4])),
        )),
        chunk(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
            5,
            gfx.into(),
        ))),
        chunk(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
            6,
            "cliprdr".into(),
        ))),
        chunk(&DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            5, setup,
        )))),
    ];
    // The frame in two fragments.
    let half = frame.len() / 2;
    chunks.push(chunk(&DrdynvcServerPdu::Data(DrdynvcDataPdu::DataFirst(
        DataFirstPdu::new(
            5,
            u32::try_from(frame.len()).unwrap(),
            frame[..half].to_vec(),
        ),
    ))));
    chunks.push(chunk(&DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(
        DataPdu::new(5, frame[half..].to_vec()),
    ))));
    chunks.push(chunk(&DrdynvcServerPdu::Close(ClosePdu::new(6))));
    std::fs::create_dir_all(dir.join("rdp_drdynvc")).unwrap();
    std::fs::write(
        dir.join("rdp_drdynvc/seed-open-frames-close"),
        prefixed(&chunks),
    )
    .unwrap();
}

#[test]
fn replay_rdp_server_x224_corpus() {
    replay("rdp_server_x224", ostena_rdp::fuzz::server_x224);
}

#[test]
fn replay_rdp_server_mcs_corpus() {
    replay("rdp_server_mcs", ostena_rdp::fuzz::server_mcs);
}

#[test]
fn replay_rdp_server_relay_corpus() {
    replay("rdp_server_relay", ostena_rdp::fuzz::server_relay);
}

#[test]
fn replay_rdp_server_credssp_corpus() {
    replay("rdp_server_credssp", ostena_rdp::fuzz::server_credssp);
}

/// Regenerates the seeds of the native server (ADR-0028) from what the test
/// target reads from the driver, which plays the native client: the X.224
/// request, the `TSRequest`s of CredSSP, and the client side of the
/// sequence after NLA:
/// `cargo test -p ostena-rdp --test fuzz_corpus -- --ignored write_server_seed_corpus`.
#[tokio::test]
#[ignore = "writes files; run on demand"]
async fn write_server_seed_corpus() {
    use std::time::Duration;

    use ironrdp_connector::DesktopSize;
    use ostena_common::secret::SecretString;
    use ostena_crypto::tls::target::TargetTrust;
    use ostena_rdp::connect::{ConnectParams, establish};
    use ostena_rdp::credssp::{Authentication, Mechanism};
    use support::{Options, PASSWORD, Target, USER};

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let write = |target: &str, name: &str, data: &[u8]| {
        std::fs::write(dir.join(target).join(format!("seed-{name}")), data).expect("write");
    };
    for (scenario, graphics) in [("plain", false), ("graphics", true)] {
        let target = Target::start(Options::default());
        let params = ConnectParams {
            server_name: "target.example.test".into(),
            trust: TargetTrust::Pinned(target.fingerprint()),
            auth: Authentication {
                username: USER.into(),
                password: SecretString::from(PASSWORD.to_owned()),
                spn: "TERMSRV/target.example.test".into(),
                mechanism: Mechanism::Ntlm,
                restricted_admin: false,
                workstation: "ADMIN-WS".into(),
            },
            desktop: DesktopSize {
                width: 1600,
                height: 900,
            },
            client_name: "ADMIN-WS".into(),
            hardware_id: [1, 2, 3, 4],
            profile: None,
            license: None,
            label: "seed".into(),
            graphics,
            clipboard: false,
        };
        let established =
            tokio::time::timeout(Duration::from_secs(20), establish(target.addr, params))
                .await
                .expect("sequence within 20 s");
        drop(established);
        let seen = target.join();
        let mut credssp = Vec::new();
        let mut sequence = Vec::new();
        for (i, pdu) in seen.received_pdus.iter().enumerate() {
            if i == 0 {
                write("rdp_server_x224", scenario, pdu);
            } else if pdu.first() == Some(&0x30) {
                credssp.extend_from_slice(pdu);
            } else {
                sequence.extend_from_slice(pdu);
            }
        }
        write("rdp_server_credssp", scenario, &credssp);
        write("rdp_server_mcs", scenario, &sequence);
    }
    for (name, bytes) in [
        (
            "ssl-only",
            &[
                3u8, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0,
            ][..],
        ),
        (
            "restricted-admin",
            &[
                3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 1, 8, 0, 0x0a, 0, 0, 0,
            ][..],
        ),
    ] {
        write("rdp_server_x224", name, bytes);
    }
}

/// Regenerates the seed inputs (identical files are then removed by hand) from what the test target sends, in clear,
/// over a few scenarios:
/// `cargo test -p ostena-rdp --test fuzz_corpus -- --ignored`.
#[tokio::test]
#[ignore = "writes files; run on demand"]
async fn write_seed_corpus() {
    use std::time::Duration;

    use ironrdp_connector::DesktopSize;
    use ironrdp_core::decode;
    use ironrdp_pdu::mcs::McsMessage;
    use ironrdp_pdu::x224::X224;
    use ostena_common::secret::SecretString;
    use ostena_crypto::tls::target::TargetTrust;
    use ostena_rdp::connect::{ConnectParams, establish};
    use ostena_rdp::credssp::{Authentication, Mechanism};
    use ostena_rdp::session::SessionLoop;
    use support::{Misbehave, Options, PASSWORD, Script, Target, USER};
    use tokio::sync::{mpsc, watch};

    let scenarios = [
        ("logoff", Options::default()),
        (
            "autodetect",
            Options {
                script: Script::AutoDetect,
                ..Options::default()
            },
        ),
        (
            "error-info",
            Options {
                script: Script::ServerError,
                ..Options::default()
            },
        ),
        (
            "licence-error",
            Options {
                misbehave: Misbehave::LicenseError,
                ..Options::default()
            },
        ),
        (
            "access-denied",
            Options {
                misbehave: Misbehave::AccessDenied,
                ..Options::default()
            },
        ),
        (
            "restricted-admin",
            Options {
                restricted_admin: true,
                ..Options::default()
            },
        ),
    ];
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let write = |target: &str, name: String, data: &[u8]| {
        std::fs::write(dir.join(target).join(format!("seed-{name}")), data).expect("write");
    };
    for (scenario, options) in scenarios {
        let restricted_admin = options.restricted_admin;
        let target = Target::start(options);
        let params = ConnectParams {
            server_name: "target.example.test".into(),
            trust: TargetTrust::Pinned(target.fingerprint()),
            auth: Authentication {
                username: USER.into(),
                password: SecretString::from(PASSWORD.to_owned()),
                spn: "TERMSRV/target.example.test".into(),
                mechanism: Mechanism::Ntlm,
                restricted_admin,
                workstation: "OST-AGENT".into(),
            },
            desktop: DesktopSize {
                width: 1280,
                height: 720,
            },
            client_name: "OST-0123456789".into(),
            hardware_id: [1, 2, 3, 4],
            profile: None,
            license: None,
            label: "seed".into(),
            graphics: false,
            clipboard: false,
        };
        let established =
            tokio::time::timeout(Duration::from_secs(20), establish(target.addr, params))
                .await
                .expect("sequence within 20 s");
        if let Ok(established) = established {
            let (_inputs, rx) = mpsc::channel(4);
            let (_stop, stop_rx) = watch::channel(false);
            let looped =
                SessionLoop::new(established.transport, established.result).run(rx, stop_rx, None);
            drop(tokio::time::timeout(Duration::from_secs(20), looped).await);
        }
        let seen = target.join();
        let sent = seen.sent;
        let session_start = seen.session_start.unwrap_or(usize::MAX);
        let mut stream = Vec::new();
        let mut head = 1u8;
        for (i, pdu) in sent.iter().enumerate() {
            let name = format!("{scenario}-{i:02}");
            if i == 0 {
                write("rdp_x224", name, pdu);
            } else if pdu.first() != Some(&0x03) {
                // TSRequest (DER) or Early User Authorization Result.
                write("rdp_tsrequest", name, pdu);
            } else if let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(pdu) {
                let licence =
                    decode::<ironrdp_pdu::rdp::server_license::LicensePdu>(indication.user_data)
                        .is_ok();
                if licence {
                    write("rdp_license", name, pdu);
                } else if i >= session_start {
                    if indication.channel_id != 1003 {
                        head =
                            u8::try_from(indication.channel_id.saturating_sub(1003)).unwrap_or(1);
                    }
                    stream.extend_from_slice(pdu);
                } else {
                    // Activation (Demand Active, finalisation): one seed
                    // each, a reactivation for the loop.
                    let mut input = vec![1, 0];
                    input.extend_from_slice(pdu);
                    write("rdp_session", name, &input);
                }
            } else if decode::<X224<McsMessage<'_>>>(pdu).is_ok() {
                // Join confirms, ultimatum (also in the session corpus).
                write("rdp_mcs_gcc", name, pdu);
                if i >= session_start {
                    stream.extend_from_slice(pdu);
                }
            } else {
                // Connect Response with the server GCC blocks.
                write("rdp_mcs_gcc", name, pdu);
            }
        }
        if !stream.is_empty() {
            let mut input = vec![head, 0];
            input.extend_from_slice(&stream);
            write("rdp_session", format!("{scenario}-stream"), &input);
        }
    }
}
