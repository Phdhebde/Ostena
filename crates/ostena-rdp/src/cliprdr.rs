//! The clipboard of a browser session ([MS-RDPECLIP], ADR-0019 section
//! 11), under the functions of the right: the agent is the clipboard client
//! of the target, the browser holds the user's clipboard.
//!
//! - **Refused by default**: the `cliprdr` channel is declared to the target
//!   only when the grant carries a clipboard function; without one, the
//!   target is never offered the channel.
//! - **Direction**: `clipboard-to-target` (grant bit 0) lets the text of the
//!   browser be offered to the target, `clipboard-from-target` (bit 1) lets
//!   the agent fetch what the target copies. A direction not granted is
//!   never served, whatever either side sends.
//! - **Formats**: text only (`CF_UNICODETEXT`). The agent offers no other
//!   format and requests no other; images, HTML, files (`FileGroupDescriptorW`
//!   and the file streams) are never exchanged.
//! - **Size**: at most `max_size` bytes of UTF-8 text per transfer
//!   (`[rdp] clipboard_max_size`).
//! - **Journal**: each transfer (`rdp.clipboard_transfer`: direction, size,
//!   SHA-256 of the UTF-8 text) and each refusal (`rdp.clipboard_refused`,
//!   `RDP-E025`). The content is never logged.
//!
//! The module has no I/O: it turns the messages of the target and the text
//! of the browser into the PDUs to send and the text to relay. A malformed
//! message of the target ends the session (`RDP-E024`), like the other
//! channels.

use ironrdp_cliprdr::pdu::{
    Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
    ClipboardPdu, ClipboardProtocolVersion, FileContentsResponse, FormatDataRequest,
    FormatDataResponse, FormatList, FormatListResponse,
};
use ironrdp_core::{decode, encode_vec};
use ostena_common::secret::SecretString;
use ostena_frame::SessionFunctions;
use ostena_grant::Rights;

use crate::error::RdpError;

/// Name of the clipboard static channel.
pub const CHANNEL: &str = "cliprdr";

/// Default bound of a transfer, in bytes of UTF-8 text.
pub const DEFAULT_MAX_SIZE: u32 = 64 * 1024;

/// Highest bound admitted by the configuration: the text travels in UTF-16
/// in one static channel message, reassembled up to 1 MiB
/// ([`crate::channels::MAX_STATIC_MESSAGE`]).
pub const MAX_SIZE: u32 = 256 * 1024;

/// What the functions of the right allow on the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardPolicy {
    /// From the browser to the target (`clipboard-to-target`).
    pub to_target: bool,
    /// From the target to the browser (`clipboard-from-target`).
    pub from_target: bool,
    /// Largest transfer, in bytes of UTF-8 text.
    pub max_size: u32,
}

impl ClipboardPolicy {
    /// Nothing allowed: the channel is not offered.
    pub const DENIED: Self = Self {
        to_target: false,
        from_target: false,
        max_size: DEFAULT_MAX_SIZE,
    };

    /// The policy of a session: the directions from the rights of the
    /// verified grant, the bound from the configuration of the agent
    /// (capped at [`MAX_SIZE`]).
    pub fn new(rights: Rights, max_size: u32) -> Self {
        Self {
            to_target: rights.contains(Rights::CLIPBOARD_TO_TARGET),
            from_target: rights.contains(Rights::CLIPBOARD_FROM_TARGET),
            max_size: max_size.clamp(1, MAX_SIZE),
        }
    }

    /// Whether a direction is allowed: the channel is offered.
    pub fn any(&self) -> bool {
        self.to_target || self.from_target
    }

    /// The functions announced to the browser (`HelloAck`, v2).
    pub fn functions(&self) -> SessionFunctions {
        let mut f = SessionFunctions::NONE;
        if self.to_target {
            f = f.union(SessionFunctions::CLIPBOARD_TO_TARGET);
        }
        if self.from_target {
            f = f.union(SessionFunctions::CLIPBOARD_FROM_TARGET);
        }
        f
    }

    fn bound(self) -> usize {
        usize::try_from(self.max_size).unwrap_or(usize::MAX)
    }
}

/// The direction of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the browser to the target.
    ToTarget,
    /// From the target to the browser.
    FromTarget,
}

impl Direction {
    /// Its name in the events.
    pub fn name(self) -> &'static str {
        match self {
            Self::ToTarget => "to_target",
            Self::FromTarget => "from_target",
        }
    }
}

/// What the clipboard counted, for the end of the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardCounters {
    /// Transfers to the target (each paste on the target).
    pub to_target: u64,
    /// Transfers from the target.
    pub from_target: u64,
    /// Transfers refused.
    pub refused: u64,
    /// Bytes of text to the target.
    pub bytes_to_target: u64,
    /// Bytes of text from the target.
    pub bytes_from_target: u64,
}

/// What one message or one text gave.
#[derive(Default)]
pub struct ClipOutput {
    /// CLIPRDR PDUs for the target, each one message of the channel.
    pub to_target: Vec<Vec<u8>>,
    /// Text for the browser.
    pub to_browser: Option<SecretString>,
}

impl std::fmt::Debug for ClipOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipOutput")
            .field("to_target", &self.to_target.len())
            .field("to_browser", &self.to_browser.is_some())
            .finish()
    }
}

/// The clipboard of one session.
pub struct Clipboard {
    policy: ClipboardPolicy,
    label: String,
    long_names: bool,
    ready: bool,
    /// The text of the browser, offered to the target until replaced.
    offered: Option<SecretString>,
    /// A data request towards the target is pending.
    requested: bool,
    counters: ClipboardCounters,
}

impl std::fmt::Debug for Clipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clipboard")
            .field("policy", &self.policy)
            .field("ready", &self.ready)
            .field("offered", &self.offered.is_some())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

fn pdu(pdu: &ClipboardPdu<'_>) -> Result<Vec<u8>, RdpError> {
    encode_vec(pdu).map_err(|e| RdpError::Channel(format!("cliprdr : {e}")))
}

/// The lowercase hexadecimal form of `bytes`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `CF_UNICODETEXT` data: UTF-16LE up to the first NUL ([MS-RDPECLIP]
/// 2.2.5.2). `None` for an odd length or invalid UTF-16.
pub fn decode_unicode_text(data: &[u8]) -> Option<String> {
    if !data.len().is_multiple_of(2) {
        return None;
    }
    let units = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0);
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

/// `CF_UNICODETEXT` data of `text`, NUL terminated.
pub fn encode_unicode_text(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

impl Clipboard {
    /// The clipboard of a session whose target is named `label` in the
    /// events.
    pub fn new(policy: ClipboardPolicy, label: impl Into<String>) -> Self {
        Self {
            policy,
            label: label.into(),
            long_names: false,
            ready: false,
            offered: None,
            requested: false,
            counters: ClipboardCounters::default(),
        }
    }

    /// The policy applied.
    pub fn policy(&self) -> ClipboardPolicy {
        self.policy
    }

    /// What was counted.
    pub fn counters(&self) -> ClipboardCounters {
        self.counters
    }

    fn transferred(&mut self, direction: Direction, text: &str) {
        let size = text.len();
        let digest = ostena_crypto::sha256::digest(text.as_bytes());
        let bytes = u64::try_from(size).unwrap_or(u64::MAX);
        match direction {
            Direction::ToTarget => {
                self.counters.to_target += 1;
                self.counters.bytes_to_target = self.counters.bytes_to_target.saturating_add(bytes);
            }
            Direction::FromTarget => {
                self.counters.from_target += 1;
                self.counters.bytes_from_target =
                    self.counters.bytes_from_target.saturating_add(bytes);
            }
        }
        tracing::info!(
            event = "rdp.clipboard_transfer",
            target = self.label,
            direction = direction.name(),
            size,
            sha256 = hex(&digest),
            "transfert de presse-papiers"
        );
    }

    fn refused(&mut self, direction: Direction, reason: &str) -> RdpError {
        self.counters.refused += 1;
        let error = RdpError::ClipboardRefused(reason.to_owned());
        tracing::info!(
            event = error.event(),
            code = error.code(),
            target = self.label,
            direction = direction.name(),
            reason,
            "transfert de presse-papiers refusé"
        );
        error
    }

    /// The Format List the agent announces: the text of the browser, if
    /// any and allowed.
    fn format_list(&self) -> Result<Vec<u8>, RdpError> {
        let formats: &[ClipboardFormat] = if self.policy.to_target && self.offered.is_some() {
            &[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            &[]
        };
        let list = FormatList::new_unicode(formats, self.long_names)
            .map_err(|e| RdpError::Channel(format!("cliprdr : {e}")))?;
        pdu(&ClipboardPdu::FormatList(list))
    }

    /// The target copied (its Format List): acknowledged, then its text
    /// fetched when `clipboard-from-target` is granted.
    fn target_copied(
        &mut self,
        formats: &[ClipboardFormat],
        out: &mut ClipOutput,
    ) -> Result<(), RdpError> {
        out.to_target.push(pdu(&ClipboardPdu::FormatListResponse(
            FormatListResponse::Ok,
        ))?);
        // The target owns its clipboard now: the text of the browser is no
        // longer offered.
        self.offered = None;
        self.requested = false;
        let text = formats.iter().any(|f| {
            matches!(
                f.id(),
                ClipboardFormatId::CF_UNICODETEXT
                    | ClipboardFormatId::CF_TEXT
                    | ClipboardFormatId::CF_OEMTEXT
            )
        });
        if !text {
            tracing::debug!(
                target = self.label,
                formats = formats.len(),
                "presse-papiers de la cible sans texte : ignoré"
            );
        } else if self.policy.from_target {
            out.to_target
                .push(pdu(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                    format: ClipboardFormatId::CF_UNICODETEXT,
                }))?);
            self.requested = true;
        } else {
            self.refused(
                Direction::FromTarget,
                "fonction clipboard-from-target absente du droit",
            );
        }
        Ok(())
    }

    /// The target pastes (its Format Data Request): the text of the
    /// browser when offered and asked as `CF_UNICODETEXT`, an error
    /// response otherwise.
    fn target_pastes(
        &mut self,
        request: &FormatDataRequest,
        out: &mut ClipOutput,
    ) -> Result<(), RdpError> {
        let offered = self.offered.take();
        let serve = self.policy.to_target && request.format == ClipboardFormatId::CF_UNICODETEXT;
        let response = match offered.as_ref().filter(|_| serve) {
            Some(secret) => {
                // SECRET-EXPOSURE: the text the user copied, encoded for the
                // target that pastes it and hashed for the journal; never logged.
                #[expect(clippy::disallowed_methods)]
                let text = secret.expose_secret();
                self.transferred(Direction::ToTarget, text);
                FormatDataResponse::new_data(encode_unicode_text(text))
            }
            None => FormatDataResponse::new_error(),
        };
        self.offered = offered;
        out.to_target
            .push(pdu(&ClipboardPdu::FormatDataResponse(response))?);
        Ok(())
    }

    /// Handles one complete message of the target.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] for a malformed message: the session ends.
    pub fn process(&mut self, message: &[u8], out: &mut ClipOutput) -> Result<(), RdpError> {
        let pdu_in: ClipboardPdu<'_> =
            decode(message).map_err(|e| RdpError::Channel(format!("cliprdr : {e}")))?;
        match pdu_in {
            ClipboardPdu::Capabilities(caps) => {
                self.long_names = caps
                    .flags()
                    .contains(ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES);
            }
            ClipboardPdu::MonitorReady => {
                if self.ready {
                    return Err(RdpError::Channel("cliprdr : Monitor Ready répété".into()));
                }
                self.ready = true;
                // Long format names only, never file streams nor locks.
                let flags = if self.long_names {
                    ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                } else {
                    ClipboardGeneralCapabilityFlags::empty()
                };
                out.to_target
                    .push(pdu(&ClipboardPdu::Capabilities(Capabilities::new(
                        ClipboardProtocolVersion::V2,
                        flags,
                    )))?);
                out.to_target.push(self.format_list()?);
            }
            ClipboardPdu::FormatList(list) => {
                let formats = list
                    .get_formats(self.long_names)
                    .map_err(|e| RdpError::Channel(format!("cliprdr : {e}")))?;
                self.target_copied(&formats, out)?;
            }
            ClipboardPdu::FormatDataResponse(response) => {
                if !std::mem::take(&mut self.requested) || response.is_error() {
                    return Ok(());
                }
                let Some(text) = decode_unicode_text(response.data()) else {
                    self.refused(Direction::FromTarget, "texte UTF-16 invalide");
                    return Ok(());
                };
                if text.len() > self.policy.bound() {
                    self.refused(Direction::FromTarget, "texte au-delà de la taille maximale");
                    return Ok(());
                }
                self.transferred(Direction::FromTarget, &text);
                out.to_browser = Some(SecretString::from(text));
            }
            ClipboardPdu::FormatDataRequest(request) => self.target_pastes(&request, out)?,
            ClipboardPdu::FileContentsRequest(request) => {
                // No file is ever announced.
                out.to_target.push(pdu(&ClipboardPdu::FileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ))?);
            }
            ClipboardPdu::FormatListResponse(_)
            | ClipboardPdu::LockData(_)
            | ClipboardPdu::UnlockData(_)
            | ClipboardPdu::TemporaryDirectory(_)
            | ClipboardPdu::FileContentsResponse(_) => {}
        }
        Ok(())
    }

    /// The text the browser copied, for the clipboard of the target.
    ///
    /// # Errors
    ///
    /// [`RdpError::ClipboardRefused`] (logged) when the direction is not
    /// granted or the text is over the bound; the session goes on.
    pub fn from_browser(
        &mut self,
        text: SecretString,
        out: &mut ClipOutput,
    ) -> Result<(), RdpError> {
        if !self.policy.to_target {
            return Err(self.refused(
                Direction::ToTarget,
                "fonction clipboard-to-target absente du droit",
            ));
        }
        // SECRET-EXPOSURE: only the length is read.
        #[expect(clippy::disallowed_methods)]
        let size = text.expose_secret().len();
        if size > self.policy.bound() {
            return Err(self.refused(Direction::ToTarget, "texte au-delà de la taille maximale"));
        }
        self.offered = Some(text);
        if self.ready {
            out.to_target.push(self.format_list()?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_cliprdr::pdu::LockDataId;
    use proptest::prelude::*;

    use super::*;

    fn reveal(text: &SecretString) -> String {
        // SECRET-EXPOSURE: test text, compared with what was sent.
        #[expect(clippy::disallowed_methods)]
        let text = text.expose_secret().to_owned();
        text
    }

    fn target(pdu: &ClipboardPdu<'_>) -> Vec<u8> {
        encode_vec(pdu).unwrap()
    }

    fn sent(out: &ClipOutput) -> Vec<ClipboardPdu<'_>> {
        out.to_target.iter().map(|b| decode(b).unwrap()).collect()
    }

    fn rights(to: bool, from: bool) -> Rights {
        let mut r = Rights::NONE;
        if to {
            r = r.with(Rights::CLIPBOARD_TO_TARGET);
        }
        if from {
            r = r.with(Rights::CLIPBOARD_FROM_TARGET);
        }
        r
    }

    /// A clipboard after the target's capabilities and Monitor Ready.
    fn ready(to: bool, from: bool, max: u32) -> Clipboard {
        let mut c = Clipboard::new(ClipboardPolicy::new(rights(to, from), max), "admin@srv");
        let mut out = ClipOutput::default();
        let caps = Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA,
        );
        c.process(&target(&ClipboardPdu::Capabilities(caps)), &mut out)
            .unwrap();
        c.process(&target(&ClipboardPdu::MonitorReady), &mut out)
            .unwrap();
        let pdus = sent(&out);
        let ClipboardPdu::Capabilities(mine) = &pdus[0] else {
            panic!("capabilities first");
        };
        // Long names only: no file stream, no lock, whatever the target has.
        assert_eq!(
            mine.flags(),
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
        );
        assert!(matches!(pdus[1], ClipboardPdu::FormatList(_)));
        c
    }

    fn formats_of(pdu: &ClipboardPdu<'_>) -> Vec<u32> {
        let ClipboardPdu::FormatList(list) = pdu else {
            panic!("format list expected: {pdu:?}");
        };
        list.get_formats(true)
            .unwrap()
            .iter()
            .map(|f| f.id().value())
            .collect()
    }

    fn target_copies(c: &mut Clipboard, formats: &[ClipboardFormat]) -> ClipOutput {
        let mut out = ClipOutput::default();
        let list = FormatList::new_unicode(formats, true).unwrap();
        c.process(&target(&ClipboardPdu::FormatList(list)), &mut out)
            .unwrap();
        out
    }

    fn text_format() -> ClipboardFormat {
        ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)
    }

    #[test]
    fn text_from_the_target_is_fetched_only_with_the_function() {
        let mut c = ready(false, true, 1024);
        let out = target_copies(
            &mut c,
            &[
                text_format(),
                ClipboardFormat::new(ClipboardFormatId::CF_DIB),
            ],
        );
        let pdus = sent(&out);
        assert!(matches!(
            pdus[0],
            ClipboardPdu::FormatListResponse(FormatListResponse::Ok)
        ));
        let ClipboardPdu::FormatDataRequest(request) = &pdus[1] else {
            panic!("request expected");
        };
        assert_eq!(request.format, ClipboardFormatId::CF_UNICODETEXT);
        let mut out = ClipOutput::default();
        let data = encode_unicode_text("Get-Process | Sort CPU");
        c.process(
            &target(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(data),
            )),
            &mut out,
        )
        .unwrap();
        assert_eq!(reveal(&out.to_browser.unwrap()), "Get-Process | Sort CPU");
        assert_eq!(c.counters().from_target, 1);
        assert_eq!(c.counters().bytes_from_target, 22);

        // Without the function: acknowledged, never requested.
        let mut c = ready(true, false, 1024);
        let out = target_copies(&mut c, &[text_format()]);
        let pdus = sent(&out);
        assert_eq!(pdus.len(), 1);
        assert_eq!(c.counters().refused, 1);
        // An unsolicited response is dropped.
        let mut out = ClipOutput::default();
        c.process(
            &target(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(encode_unicode_text("x")),
            )),
            &mut out,
        )
        .unwrap();
        assert!(out.to_browser.is_none());
    }

    #[test]
    fn only_text_is_requested_from_the_target() {
        let mut c = ready(true, true, 1024);
        let out = target_copies(
            &mut c,
            &[
                ClipboardFormat::new(ClipboardFormatId::CF_DIB),
                ClipboardFormat::new(ClipboardFormatId::new(0xc0a0))
                    .with_name(ironrdp_cliprdr::pdu::ClipboardFormatName::FILE_LIST),
            ],
        );
        assert_eq!(sent(&out).len(), 1, "list response only");
        assert_eq!(c.counters().refused, 0);
    }

    #[test]
    fn text_from_the_target_over_the_bound_is_refused() {
        let mut c = ready(false, true, 4);
        target_copies(&mut c, &[text_format()]);
        let mut out = ClipOutput::default();
        c.process(
            &target(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(encode_unicode_text("12345")),
            )),
            &mut out,
        )
        .unwrap();
        assert!(out.to_browser.is_none());
        assert_eq!(c.counters().refused, 1);
        // Odd length: not UTF-16.
        target_copies(&mut c, &[text_format()]);
        c.process(
            &target(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(vec![0x41, 0, 0x42]),
            )),
            &mut out,
        )
        .unwrap();
        assert!(out.to_browser.is_none());
        assert_eq!(c.counters().refused, 2);
    }

    #[test]
    fn text_of_the_browser_is_offered_then_served_on_request() {
        let mut c = ready(true, false, 16);
        let mut out = ClipOutput::default();
        c.from_browser(SecretString::from("dir C:\\".to_owned()), &mut out)
            .unwrap();
        assert_eq!(formats_of(&sent(&out)[0]), [13]);
        // Each paste on the target is a transfer.
        for n in 1..=2 {
            let mut out = ClipOutput::default();
            c.process(
                &target(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                    format: ClipboardFormatId::CF_UNICODETEXT,
                })),
                &mut out,
            )
            .unwrap();
            let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
                panic!("response expected");
            };
            assert!(!r.is_error());
            assert_eq!(decode_unicode_text(r.data()).unwrap(), "dir C:\\");
            assert_eq!(c.counters().to_target, n);
        }
        // Another format: error response.
        let mut out = ClipOutput::default();
        c.process(
            &target(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_DIB,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("response expected");
        };
        assert!(r.is_error());
        // The target copies: the browser text is no longer offered.
        target_copies(&mut c, &[text_format()]);
        let mut out = ClipOutput::default();
        c.process(
            &target(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("response expected");
        };
        assert!(r.is_error());
        assert_eq!(c.counters().to_target, 2);
    }

    #[test]
    fn text_of_the_browser_is_refused_without_the_function_or_over_the_bound() {
        let mut c = ready(false, true, 16);
        let mut out = ClipOutput::default();
        assert!(matches!(
            c.from_browser(SecretString::from("x".to_owned()), &mut out),
            Err(RdpError::ClipboardRefused(_))
        ));
        let mut c = ready(true, true, 4);
        assert!(matches!(
            c.from_browser(SecretString::from("12345".to_owned()), &mut out),
            Err(RdpError::ClipboardRefused(_))
        ));
        assert_eq!(out.to_target.len(), 0);
        assert_eq!(c.counters().refused, 1);
        // A request without an offer: error response, nothing transferred.
        c.process(
            &target(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("response expected");
        };
        assert!(r.is_error());
    }

    #[test]
    fn text_offered_before_monitor_ready_is_announced_with_it() {
        let mut c = Clipboard::new(ClipboardPolicy::new(rights(true, false), 64), "t");
        let mut out = ClipOutput::default();
        c.from_browser(SecretString::from("early".to_owned()), &mut out)
            .unwrap();
        assert_eq!(out.to_target.len(), 0);
        c.process(&target(&ClipboardPdu::MonitorReady), &mut out)
            .unwrap();
        // Short names: the target announced no capability.
        let pdus = sent(&out);
        assert_eq!(
            match &pdus[0] {
                ClipboardPdu::Capabilities(c) => c.flags(),
                _ => panic!("capabilities"),
            },
            ClipboardGeneralCapabilityFlags::empty()
        );
        let ClipboardPdu::FormatList(list) = &pdus[1] else {
            panic!("format list");
        };
        let ids: Vec<u32> = list
            .get_formats(false)
            .unwrap()
            .iter()
            .map(|f| f.id().value())
            .collect();
        assert_eq!(ids, [13]);
        // A second Monitor Ready breaks the protocol.
        assert!(
            c.process(&target(&ClipboardPdu::MonitorReady), &mut out)
                .is_err()
        );
    }

    #[test]
    fn file_streams_and_locks_are_never_served() {
        let mut c = ready(true, true, 64);
        let mut out = ClipOutput::default();
        for p in [
            ClipboardPdu::LockData(LockDataId(1)),
            ClipboardPdu::UnlockData(LockDataId(1)),
        ] {
            c.process(&target(&p), &mut out).unwrap();
        }
        assert_eq!(out.to_target.len(), 0);
        let request = ironrdp_cliprdr::pdu::FileContentsRequest {
            stream_id: 9,
            index: 0,
            flags: ironrdp_cliprdr::pdu::FileContentsFlags::RANGE,
            position: 0,
            requested_size: 1024,
            data_id: None,
        };
        c.process(
            &target(&ClipboardPdu::FileContentsRequest(request)),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FileContentsResponse(r) = &sent(&out)[0] else {
            panic!("file contents response");
        };
        assert_eq!(r.stream_id(), 9);
        assert!(r.is_error());
    }

    #[test]
    fn policy_follows_the_rights() {
        let p = ClipboardPolicy::new(Rights::NONE.with(Rights::DRIVE_REDIRECTION), 0);
        assert!(!p.any());
        assert_eq!(p.max_size, 1);
        let p = ClipboardPolicy::new(rights(true, true), u32::MAX);
        assert_eq!(p.max_size, MAX_SIZE);
        assert_eq!(p.functions().bits(), 3);
        assert_eq!(
            ClipboardPolicy::new(rights(false, true), 10).functions(),
            SessionFunctions::CLIPBOARD_FROM_TARGET
        );
        assert!(!ClipboardPolicy::DENIED.any());
    }

    proptest! {
        #[test]
        fn unicode_text_round_trips(text in "[^\u{0}]{0,64}") {
            let data = encode_unicode_text(&text);
            prop_assert_eq!(decode_unicode_text(&data), Some(text));
        }

        #[test]
        fn arbitrary_messages_never_panic(
            messages in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..64), 0..8)
        ) {
            let mut c = ready(true, true, 64);
            for m in messages {
                let mut out = ClipOutput::default();
                let _ = c.process(&m, &mut out);
            }
        }
    }
}
