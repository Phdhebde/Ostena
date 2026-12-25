//! Entry points for `cargo fuzz` (the `fuzz/` workspace) and for the stable
//! tests that replay their corpora (ADR-0019 section 7). Each one takes
//! arbitrary bytes from the target and must never panic.
//!
//! The answers of a KDC are not fuzzed here: `sspi` 0.23.0 panics on an
//! empty encryption type list (`unwrap()` on KDC data, reported upstream),
//! which a fuzzer finds at once. In the agent that panic is contained to
//! the task of the connection (`RDP-E099`).

use ironrdp_core::decode;
use ironrdp_pdu::mcs::McsMessage;
use ironrdp_pdu::nego::ConnectionConfirm;
use ironrdp_pdu::rdp::server_license::LicensePdu;
use ironrdp_pdu::x224::X224;
use sspi::credssp::{EarlyUserAuthResult, TsRequest};

use crate::session::Demux;
use crate::{credssp, guard, profile};

/// X.224 Connection Confirm, negotiation response or failure, through the
/// guard in every mode.
pub fn x224(data: &[u8]) {
    let _ = decode::<X224<ConnectionConfirm>>(data);
    for required in [
        guard::Required::Nla,
        guard::Required::RestrictedAdmin,
        guard::Required::Entra,
    ] {
        let _ = guard::check_connection_confirm(data, required);
    }
}

/// MCS Connect Response with the server GCC blocks, channel join confirms
/// and other MCS messages; the guard on a Connect Initial.
pub fn mcs_gcc(data: &[u8]) {
    let _ = profile::server_settings(data);
    let _ = decode::<X224<McsMessage<'_>>>(data);
    let _ = guard::early_capabilities_of(data);
    let _ = guard::rewrite_connect_initial(data, guard::allowed_early_capabilities());
}

/// `TSRequest` (DER), with its SPNEGO tokens checked for NTLM, and the
/// Early User Authorization Result.
pub fn ts_request(data: &[u8]) {
    if let Ok(Some(size)) = credssp::ts_request_size(data)
        && let Some(bytes) = data.get(..size)
        && let Ok(request) = TsRequest::from_buffer(bytes)
    {
        for token in [
            &request.nego_tokens,
            &request.pub_key_auth,
            &request.auth_info,
        ]
        .into_iter()
        .flatten()
        {
            let _ = credssp::carries_ntlm(token);
        }
    }
    let _ = EarlyUserAuthResult::from_buffer(data);
}

/// Licensing PDUs (request, platform challenge, new or upgraded licence,
/// error), raw and inside an MCS indication.
pub fn license(data: &[u8]) {
    let _ = decode::<LicensePdu>(data);
    if let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(data) {
        let _ = decode::<LicensePdu>(indication.user_data);
    }
}

/// The body of the file that keeps a licence, and the fields of a licence a
/// server issued (ADR-0042 section 8): what is accepted is read back the
/// same. The first three bytes cut the fields.
///
/// The decoder of `ironrdp-pdu` 0.11.0 is left out: it panics on a licence
/// cut after its scope, which a fuzzer finds at once. Only a target whose
/// certificate is validated can send one, and in the agent that panic is
/// contained to the task of the connection (`RDP-E099`).
///
/// # Panics
///
/// When a licence is not read back as it was written: the finding.
pub fn license_file(data: &[u8]) {
    use crate::license::StoredLicense;
    if let Some(read) = StoredLicense::decode(data) {
        assert_eq!(read.encode(), data);
    }
    let Some((cuts, mut rest)) = data.split_first_chunk::<3>() else {
        return;
    };
    let mut text = |cut: u8| {
        let (head, tail) = rest.split_at(usize::from(cut).min(rest.len()));
        rest = tail;
        String::from_utf8_lossy(head).into_owned()
    };
    let info = ironrdp_pdu::rdp::server_license::LicenseInformation {
        version: u32::from(cuts[0]),
        scope: text(cuts[0]),
        company_name: text(cuts[1]),
        product_id: text(cuts[2]),
        license_info: rest.to_vec(),
    };
    if let Some(issued) = StoredLicense::from_issued(&info) {
        assert_eq!(StoredLicense::decode(&issued.encode()), Some(issued));
    }
}

/// The Server Redirection PDU (ADR-0042), as the user data of the I/O
/// channel and inside an MCS indication.
pub fn redirection(data: &[u8]) {
    let _ = crate::redirect::decode(data);
    if let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(data) {
        let _ = crate::redirect::decode(indication.user_data);
    }
}

/// `RemoteApp` (ADR-0048): what the target sends on `rail` and its window
/// orders, in records of one byte (channel message, fast-path frame, bare
/// orders) and a length on two bytes (little-endian).
pub fn remote_app(data: &[u8]) {
    let app = crate::remote_app::RemoteApp {
        program: "||app".into(),
        arguments: None,
    };
    let mut client = crate::remote_app::RemoteAppClient::new(app, 1280, 720);
    let mut rest = data;
    let mut out = Vec::new();
    while let Some(([kind, a, b], tail)) = rest.split_first_chunk::<3>() {
        let end = usize::from(u16::from_le_bytes([*a, *b])).min(tail.len());
        let (record, next) = tail.split_at(end);
        rest = next;
        let read = match kind % 3 {
            0 => client.message(record, &mut out),
            1 => client.frame(record, &mut out),
            _ => client.orders(record, &mut out),
        };
        if read.is_err() {
            return;
        }
        out.clear();
    }
}

/// The session demultiplexer: fast-path and slow-path frames, I/O channel
/// (error information, deactivation, redirection), message channel
/// (Auto-Detect), bitmap updates of the tile fallback. The first two bytes
/// choose the channels.
pub fn session(data: &[u8]) {
    let (head, frames) = data.split_at(data.len().min(2));
    let io = 1003;
    let message = head.first().map(|b| 1003 + u16::from(*b % 4));
    let mut demux = Demux::new(io, message, 1002).with_bitmaps(1280, 720);
    let _ = demux.feed(frames);
}

/// The SMB 2 NEGOTIATE response read by the signing probe (ADR-0026).
pub fn smb_negotiate(data: &[u8]) {
    let _ = crate::smb::signing_required(data);
}

/// The graphics pipeline in passthrough: the first byte chooses what the
/// browser decodes (bits 0 to 2) and whether `AVC444` is admitted (bit 7),
/// then each message of the graphics channel is prefixed by its length on
/// two bytes (little endian): ZGFX, PDU validation, acknowledgements.
pub fn egfx(data: &[u8]) {
    crate::egfx::fuzz_messages(data);
}

/// The dynamic channels and the switch of the virtual channels: each chunk
/// of the `drdynvc` static channel (`CHANNEL_PDU_HEADER` and data) is
/// prefixed by its length on two bytes (little endian); the capabilities,
/// openings, data, fragments and closings reach the graphics pipeline.
pub fn drdynvc(data: &[u8]) {
    use crate::channels::{DRDYNVC, StaticChannels};
    use crate::pipeline::{GraphicsPipeline, Output};

    let decoder =
        ostena_frame::DecoderCapabilities::AVC420.union(ostena_frame::DecoderCapabilities::TILES);
    let Ok(mut pipeline) = GraphicsPipeline::with_channels(
        1002,
        StaticChannels::with(&[(DRDYNVC, 1004)]),
        crate::egfx::Egfx::new(decoder, false),
    ) else {
        return;
    };
    let mut rest = data;
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let end = (2 + len).min(rest.len());
        let mut out = Output::default();
        if pipeline.feed(1004, &rest[2..end], &mut out).is_err() {
            return;
        }
        rest = &rest[end..];
    }
}

/// The clipboard (`cliprdr`) through the switch of the channels: the first
/// byte chooses the functions of the right (bit 0: to the target, bit 1:
/// from the target); then each record is prefixed by its length on two
/// bytes (little endian), whose high bit marks a text of the browser
/// (UTF-8, lossy) instead of a chunk of the `cliprdr` static channel
/// (`CHANNEL_PDU_HEADER` and data).
pub fn cliprdr(data: &[u8]) {
    use crate::channels::{DRDYNVC, StaticChannels};
    use crate::cliprdr::{CHANNEL, Clipboard, ClipboardPolicy};
    use crate::pipeline::{GraphicsPipeline, Output};

    let Some((&head, mut rest)) = data.split_first() else {
        return;
    };
    let decoder = ostena_frame::DecoderCapabilities::TILES;
    let Ok(mut pipeline) = GraphicsPipeline::with_channels(
        1002,
        StaticChannels::with(&[(DRDYNVC, 1004), (CHANNEL, 1005)]),
        crate::egfx::Egfx::new(decoder, false),
    ) else {
        return;
    };
    let policy = ClipboardPolicy {
        to_target: head & 1 != 0,
        from_target: head & 2 != 0,
        max_size: 256,
    };
    if !pipeline.set_clipboard(Clipboard::new(policy, "fuzz")) {
        return;
    }
    while rest.len() >= 2 {
        let prefix = u16::from_le_bytes([rest[0], rest[1]]);
        let len = usize::from(prefix & 0x7fff);
        let end = (2 + len).min(rest.len());
        let record = &rest[2..end];
        if prefix & 0x8000 != 0 {
            let text = String::from_utf8_lossy(record).into_owned();
            if pipeline
                .clipboard_from_browser(ostena_common::secret::SecretString::from(text))
                .is_err()
            {
                return;
            }
        } else {
            let mut out = Output::default();
            if pipeline.feed(1005, record, &mut out).is_err() {
                return;
            }
        }
        rest = &rest[end..];
    }
}

/// Native server (ADR-0028): the X.224 Connection Request of a client,
/// through the checks of the server and the acceptor (routing token,
/// cookie, negotiation request, correlation information).
pub fn server_x224(data: &[u8]) {
    use ironrdp_connector::Sequence as _;

    let _ = crate::server::accept::check_connection_request(data);
    let mut acceptor = crate::server::accept::fuzz_acceptor();
    let mut buf = ironrdp_core::WriteBuf::new();
    if acceptor.step(data, None, &mut buf).is_ok() {
        let _ = acceptor.step_no_input(&mut buf);
    }
}

/// Native server: the client side of MCS after NLA, the acceptor placed
/// past CredSSP; each PDU is cut by the size its hint gives (Connect
/// Initial and its GCC blocks, Erect Domain, Attach User, Channel Joins,
/// Client Info, licences, Confirm Active, finalization), and the client
/// settings are read from every PDU.
pub fn server_mcs(data: &[u8]) {
    crate::server::accept::fuzz_sequence(data);
}

/// Native server: what the relay reads from the client (`drdynvc`,
/// graphics acknowledgements, MCS and fast-path input frames) and from the
/// target (fast-path output), see
/// [`crate::server::relay::fuzz_relay`].
pub fn server_relay(data: &[u8]) {
    crate::server::relay::fuzz_relay(data);
}

/// Native server: the drive redirection filter (`rdpdr`), messages of the
/// target and of the client through the policy of the grant, see
/// [`crate::server::drive::fuzz_drive`].
pub fn server_rdpdr(data: &[u8]) {
    crate::server::drive::fuzz_drive(data);
}

/// Native server: the clipboard server of the client (`cliprdr`), see
/// [`crate::server::clip::fuzz_clipboard`].
pub fn server_cliprdr(data: &[u8]) {
    crate::server::clip::fuzz_clipboard(data);
}

/// Native server: CredSSP on the server side. Each `TSRequest` of the
/// client (DER, its length in its header) goes through the checks of the
/// server (version, name of the `AUTHENTICATE_MESSAGE`) and `CredSspServer`
/// with one pending grant, until the exchange ends or fails.
pub fn server_credssp(data: &[u8]) {
    crate::server::nla::fuzz_exchange(data);
}
