//! The clipboard of a native client ([MS-RDPECLIP], ADR-0028 section 4):
//! the agent is the clipboard server of the client, as it is the clipboard
//! client of the target ([`crate::cliprdr`]); between the two, only text
//! goes, under the same policy as for the portal.
//!
//! - **Refused by default**: `cliprdr` is joined with the client only when
//!   the grant carries a clipboard function.
//! - **Client to target** (`clipboard-to-target`, bit 0): when the client
//!   copies text, the agent fetches it at once as `CF_UNICODETEXT` and
//!   hands it to the clipboard of the target, which offers it, bounds it
//!   and journals each paste (`rdp.clipboard_transfer`). Without the
//!   function, the text is never fetched (`rdp.clipboard_refused`).
//! - **Target to client** (`clipboard-from-target`, bit 1): the text the
//!   clipboard of the target fetched is offered to the client, which gets
//!   it when it pastes.
//! - No other format, no file stream, no lock: a file contents request of
//!   the client gets an error response.
//!
//! The module has no I/O. A malformed message of the client ends the
//! session (`RDP-E024`).

use ironrdp_cliprdr::pdu::{
    Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
    ClipboardPdu, ClipboardProtocolVersion, FileContentsResponse, FormatDataRequest,
    FormatDataResponse, FormatList, FormatListResponse,
};
use ironrdp_core::{decode, encode_vec};
use ostena_common::secret::SecretString;

use crate::cliprdr::{ClipboardPolicy, Direction, decode_unicode_text, encode_unicode_text};
use crate::error::RdpError;

/// What one message or one text gave.
#[derive(Default)]
pub struct NativeClipOut {
    /// CLIPRDR PDUs for the client, each one message of the channel.
    pub to_client: Vec<Vec<u8>>,
    /// Text the client copied, for the clipboard of the target.
    pub to_target: Option<SecretString>,
}

impl std::fmt::Debug for NativeClipOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeClipOut")
            .field("to_client", &self.to_client.len())
            .field("to_target", &self.to_target.is_some())
            .finish()
    }
}

/// The clipboard server of one native client.
pub struct NativeClipboard {
    policy: ClipboardPolicy,
    label: String,
    long_names: bool,
    /// The client sent its capabilities: format lists can be encoded.
    ready: bool,
    /// The text of the target, offered to the client until replaced.
    held: Option<SecretString>,
    /// A data request towards the client is pending.
    requested: bool,
}

impl std::fmt::Debug for NativeClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeClipboard")
            .field("policy", &self.policy)
            .field("ready", &self.ready)
            .field("held", &self.held.is_some())
            .finish_non_exhaustive()
    }
}

fn pdu(pdu: &ClipboardPdu<'_>) -> Result<Vec<u8>, RdpError> {
    encode_vec(pdu).map_err(|e| RdpError::Channel(format!("cliprdr client natif : {e}")))
}

fn is_text(format: &ClipboardFormat) -> bool {
    matches!(
        format.id(),
        ClipboardFormatId::CF_UNICODETEXT
            | ClipboardFormatId::CF_TEXT
            | ClipboardFormatId::CF_OEMTEXT
    )
}

impl NativeClipboard {
    /// The clipboard server of a session whose target is named `label` in
    /// the events.
    pub fn new(policy: ClipboardPolicy, label: impl Into<String>) -> Self {
        Self {
            policy,
            label: label.into(),
            long_names: false,
            ready: false,
            held: None,
            requested: false,
        }
    }

    /// What the server sends first: its capabilities (long format names
    /// only) and Monitor Ready.
    ///
    /// # Errors
    ///
    /// `RDP-E024` when the PDUs cannot be encoded.
    pub fn start(&self) -> Result<Vec<Vec<u8>>, RdpError> {
        Ok(vec![
            pdu(&ClipboardPdu::Capabilities(Capabilities::new(
                ClipboardProtocolVersion::V2,
                ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
            )))?,
            pdu(&ClipboardPdu::MonitorReady)?,
        ])
    }

    fn refused(&self, reason: &str) {
        let error = RdpError::ClipboardRefused(reason.to_owned());
        tracing::info!(
            event = error.event(),
            code = error.code(),
            target = self.label,
            direction = Direction::ToTarget.name(),
            reason,
            "transfert de presse-papiers refusé"
        );
    }

    fn format_list(&self) -> Result<Vec<u8>, RdpError> {
        let formats: &[ClipboardFormat] = if self.held.is_some() {
            &[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            &[]
        };
        let list = FormatList::new_unicode(formats, self.long_names)
            .map_err(|e| RdpError::Channel(format!("cliprdr client natif : {e}")))?;
        pdu(&ClipboardPdu::FormatList(list))
    }

    /// Handles one complete message of the client.
    ///
    /// # Errors
    ///
    /// `RDP-E024` for a malformed message: the session ends.
    pub fn process(&mut self, message: &[u8], out: &mut NativeClipOut) -> Result<(), RdpError> {
        let pdu_in: ClipboardPdu<'_> = decode(message)
            .map_err(|e| RdpError::Channel(format!("cliprdr client natif : {e}")))?;
        match pdu_in {
            ClipboardPdu::Capabilities(caps) => {
                self.long_names = caps
                    .flags()
                    .contains(ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES);
                let first = !self.ready;
                self.ready = true;
                if first && self.held.is_some() {
                    out.to_client.push(self.format_list()?);
                }
            }
            ClipboardPdu::FormatList(list) => {
                let formats = list
                    .get_formats(self.long_names)
                    .map_err(|e| RdpError::Channel(format!("cliprdr client natif : {e}")))?;
                out.to_client.push(pdu(&ClipboardPdu::FormatListResponse(
                    FormatListResponse::Ok,
                ))?);
                // The client owns its clipboard now.
                self.held = None;
                self.requested = false;
                if !formats.iter().any(is_text) {
                    tracing::debug!(
                        target = self.label,
                        formats = formats.len(),
                        "presse-papiers du client sans texte : ignoré"
                    );
                } else if self.policy.to_target {
                    out.to_client
                        .push(pdu(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                            format: ClipboardFormatId::CF_UNICODETEXT,
                        }))?);
                    self.requested = true;
                } else {
                    self.refused("fonction clipboard-to-target absente du droit");
                }
            }
            ClipboardPdu::FormatDataResponse(response) => {
                if !std::mem::take(&mut self.requested) || response.is_error() {
                    return Ok(());
                }
                match decode_unicode_text(response.data()) {
                    // Bounded and journaled by the clipboard of the target.
                    Some(text) => out.to_target = Some(SecretString::from(text)),
                    None => self.refused("texte UTF-16 invalide"),
                }
            }
            ClipboardPdu::FormatDataRequest(request) => {
                let serve =
                    self.policy.from_target && request.format == ClipboardFormatId::CF_UNICODETEXT;
                let response = match self.held.as_ref().filter(|_| serve) {
                    Some(secret) => {
                        // SECRET-EXPOSURE: the text the target copied, encoded
                        // for the client that pastes it; never logged.
                        #[expect(clippy::disallowed_methods)]
                        let text = secret.expose_secret();
                        FormatDataResponse::new_data(encode_unicode_text(text))
                    }
                    None => FormatDataResponse::new_error(),
                };
                out.to_client
                    .push(pdu(&ClipboardPdu::FormatDataResponse(response))?);
            }
            ClipboardPdu::FileContentsRequest(request) => {
                out.to_client.push(pdu(&ClipboardPdu::FileContentsResponse(
                    FileContentsResponse::new_error(request.stream_id),
                ))?);
            }
            ClipboardPdu::MonitorReady
            | ClipboardPdu::FormatListResponse(_)
            | ClipboardPdu::LockData(_)
            | ClipboardPdu::UnlockData(_)
            | ClipboardPdu::TemporaryDirectory(_)
            | ClipboardPdu::FileContentsResponse(_) => {}
        }
        Ok(())
    }

    /// The text the clipboard of the target fetched, offered to the client.
    ///
    /// # Errors
    ///
    /// `RDP-E024` when the PDU cannot be encoded.
    pub fn from_target(
        &mut self,
        text: SecretString,
        out: &mut NativeClipOut,
    ) -> Result<(), RdpError> {
        if !self.policy.from_target {
            // Never fetched by the clipboard of the target without it.
            return Ok(());
        }
        self.held = Some(text);
        if self.ready {
            out.to_client.push(self.format_list()?);
        }
        Ok(())
    }
}

/// What the clipboard server reads, on arbitrary input (fuzz target
/// `rdp_server_cliprdr`): messages prefixed by their length on two bytes.
#[doc(hidden)]
pub fn fuzz_clipboard(data: &[u8]) {
    let rights =
        ostena_grant::Rights::CLIPBOARD_TO_TARGET.with(ostena_grant::Rights::CLIPBOARD_FROM_TARGET);
    let mut clip = NativeClipboard::new(ClipboardPolicy::new(rights, 1024), "fuzz");
    let mut out = NativeClipOut::default();
    let _ = clip.from_target(SecretString::from("x".to_owned()), &mut out);
    let mut rest = data;
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let Some(message) = rest.get(2..2 + len) else {
            break;
        };
        rest = &rest[2 + len..];
        let _ = clip.process(message, &mut NativeClipOut::default());
    }
}

#[cfg(test)]
mod tests {
    use ostena_grant::Rights;
    use proptest::prelude::*;

    use super::*;

    fn reveal(text: &SecretString) -> String {
        // SECRET-EXPOSURE: test text, compared with what was sent.
        #[expect(clippy::disallowed_methods)]
        let text = text.expose_secret().to_owned();
        text
    }

    fn client(pdu: &ClipboardPdu<'_>) -> Vec<u8> {
        encode_vec(pdu).unwrap()
    }

    fn sent(out: &NativeClipOut) -> Vec<ClipboardPdu<'_>> {
        out.to_client.iter().map(|b| decode(b).unwrap()).collect()
    }

    fn clipboard(to: bool, from: bool) -> NativeClipboard {
        let mut r = Rights::NONE;
        if to {
            r = r.with(Rights::CLIPBOARD_TO_TARGET);
        }
        if from {
            r = r.with(Rights::CLIPBOARD_FROM_TARGET);
        }
        let mut c = NativeClipboard::new(ClipboardPolicy::new(r, 1024), "admin@srv");
        let start = c.start().unwrap();
        assert!(matches!(
            decode::<ClipboardPdu<'_>>(&start[1]).unwrap(),
            ClipboardPdu::MonitorReady
        ));
        let caps = Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED,
        );
        c.process(
            &client(&ClipboardPdu::Capabilities(caps)),
            &mut NativeClipOut::default(),
        )
        .unwrap();
        c
    }

    fn copies_text(c: &mut NativeClipboard) -> NativeClipOut {
        let list = FormatList::new_unicode(
            &[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)],
            true,
        )
        .unwrap();
        let mut out = NativeClipOut::default();
        c.process(&client(&ClipboardPdu::FormatList(list)), &mut out)
            .unwrap();
        out
    }

    #[test]
    fn the_text_of_the_client_goes_to_the_target_when_granted() {
        let mut c = clipboard(true, false);
        let out = copies_text(&mut c);
        let pdus = sent(&out);
        assert!(matches!(pdus[0], ClipboardPdu::FormatListResponse(_)));
        assert!(matches!(pdus[1], ClipboardPdu::FormatDataRequest(_)));
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(encode_unicode_text("hello")),
            )),
            &mut out,
        )
        .unwrap();
        assert_eq!(reveal(out.to_target.as_ref().unwrap()), "hello");
        // An unsolicited response gives nothing.
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FormatDataResponse(
                FormatDataResponse::new_data(encode_unicode_text("again")),
            )),
            &mut out,
        )
        .unwrap();
        assert!(out.to_target.is_none());
    }

    #[test]
    fn without_to_target_the_text_is_never_fetched() {
        let mut c = clipboard(false, true);
        let out = copies_text(&mut c);
        let pdus = sent(&out);
        assert_eq!(pdus.len(), 1);
        assert!(matches!(pdus[0], ClipboardPdu::FormatListResponse(_)));
    }

    #[test]
    fn the_text_of_the_target_is_served_when_granted() {
        let mut c = clipboard(false, true);
        let mut out = NativeClipOut::default();
        c.from_target(SecretString::from("from srv".to_owned()), &mut out)
            .unwrap();
        assert!(matches!(sent(&out)[0], ClipboardPdu::FormatList(_)));
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("data response");
        };
        assert_eq!(decode_unicode_text(r.data()).unwrap(), "from srv");
        // Another format: error.
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_DIB,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("data response");
        };
        assert!(r.is_error());
        // The client copies: the text of the target is no longer offered.
        copies_text(&mut c);
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FormatDataRequest(FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            })),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FormatDataResponse(r) = &sent(&out)[0] else {
            panic!("data response");
        };
        assert!(r.is_error());
    }

    #[test]
    fn without_from_target_nothing_is_offered() {
        let mut c = clipboard(true, false);
        let mut out = NativeClipOut::default();
        c.from_target(SecretString::from("x".to_owned()), &mut out)
            .unwrap();
        assert_eq!(out.to_client.len(), 0);
    }

    #[test]
    fn file_contents_are_refused() {
        let mut c = clipboard(true, true);
        let request = ironrdp_cliprdr::pdu::FileContentsRequest {
            stream_id: 3,
            index: 0,
            flags: ironrdp_cliprdr::pdu::FileContentsFlags::RANGE,
            position: 0,
            requested_size: 10,
            data_id: None,
        };
        let mut out = NativeClipOut::default();
        c.process(
            &client(&ClipboardPdu::FileContentsRequest(request)),
            &mut out,
        )
        .unwrap();
        let ClipboardPdu::FileContentsResponse(r) = &sent(&out)[0] else {
            panic!("file contents response");
        };
        assert!(r.is_error());
    }

    proptest! {
        #[test]
        fn the_clipboard_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            fuzz_clipboard(&data);
        }
    }
}
