//! Control messages v1 (ADR-0008): strict JSON, length-prefixed.
//!
//! Every message from the peer is untrusted. Decoding refuses unknown fields
//! and types, frames above the size limits, and then checks every value
//! ([`AgentMessage::validate`], [`CoreMessage::validate`]) before the message
//! is handed to the application.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::config::Mode;
use ostena_common::config::scope::PolicySpec;
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::{self, VerifyingKey};
use ostena_grant::{Format, Kid, SignedGrant};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::TunnelError;
use crate::ids::Uuid;

mod probe;
mod update;
pub use probe::{MAX_PROBE_DETAIL, Probe, ProbeReport, ProbeStep};
pub use update::{
    MAX_UPDATE_DETAIL, UPDATE_CHUNK, UpdateOutcome, UpdateStatus, UpdateStep, chunk_data,
    encode_chunk, update_detail,
};

/// Version of the control protocol.
pub const PROTOCOL_VERSION: u16 = 1;
/// Version of the set of messages this build knows (ADR-0041, section 10).
/// Each side announces its own in [`AgentMessage::Hello`] and
/// [`CoreMessage::HelloAck`], and is never sent anything more recent
/// ([`Message::since`]): an unknown type or field closes the tunnel.
///
/// - 0: announced by nobody; everything known before the announcement;
/// - 1: the announcement itself;
/// - 2: the secrets of the vault (ADR-0038): `vault_request`,
///   `vault_answer`, and `session_params` with `vault` true;
/// - 3: the same for a web application: an agent of version 2 would have
///   read its secret in a file;
/// - 4: no message, the openings of the browser streams that resume a
///   session ([`crate::browser::RESUMABLE_SINCE`]);
/// - 5: the grants in double signature (ADR-0004, v3): `hybrid_keys` of
///   `key_set` and `vault_grant` of `session_params`. An older agent is
///   sent grants v2 ([`HYBRID_GRANTS_SINCE`]);
/// - 6: the orders of a supervisor (ADR-0045): `session_cut` and
///   `session_message` ([`SUPERVISION_SINCE`]);
/// - 7: `session_observed` ([`OBSERVATION_SINCE`]);
/// - 8: no message, `isolated` in the settings of a web application
///   ([`ISOLATED_SINCE`]);
/// - 9: the assertions carried by the agent (ADR-0047):
///   `assertion_request`, `assertion_answer`, and `assertion_url` in the
///   settings of a web application ([`ASSERTIONS_SINCE`]);
/// - 10: the test of a destination (ADR-0054): `target_probe` and
///   `probe_report` ([`PROBES_SINCE`]);
/// - 11: `own_host` of `policy` (ADR-0062, [`OWN_HOST_SINCE`]). An older
///   agent is sent the policy without it: it refuses its own host;
/// - 12: the update of the agent (ADR-0063): `update_offer`,
///   `update_chunk`, `update_status`, `update_fetch` and `update_progress`
///   ([`UPDATES_SINCE`]).
///
/// A new message, or a new field of an existing one, raises it by one, and
/// takes that number in [`Message::since`].
pub const MESSAGES_VERSION: u16 = 12;
/// The version of the messages from which an agent verifies the grants in
/// double signature.
pub const HYBRID_GRANTS_SINCE: u16 = 5;
/// The version of the messages from which an agent follows the orders of a
/// supervisor.
pub const SUPERVISION_SINCE: u16 = 6;
/// The version of the messages from which an agent tells the user of a
/// session that a supervisor watches it.
pub const OBSERVATION_SINCE: u16 = 7;
/// The version of the messages from which an agent opens a web application
/// in its isolated browser.
pub const ISOLATED_SINCE: u16 = 8;
/// The version of the messages from which an agent carries the assertions
/// to the web applications that trust Ostena.
pub const ASSERTIONS_SINCE: u16 = 9;
/// The version of the messages from which an agent tests a destination.
pub const PROBES_SINCE: u16 = 10;
/// The version of the messages from which an agent reads `own_host` in a
/// policy.
pub const OWN_HOST_SINCE: u16 = 11;
/// The version of the messages from which an agent updates itself.
pub const UPDATES_SINCE: u16 = 12;
/// Largest request of an application, or answer to it, in an assertion
/// message.
pub const MAX_ASSERTION: usize = 32 * 1024;
/// Largest control message, policy excepted.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Largest request to the vault, or answer of it, carried by the core
/// (`ostena_vault_proto::frame::MAX_MESSAGE`).
pub const MAX_VAULT_MESSAGE: usize = 32 * 1024;
/// Largest policy message.
pub const MAX_POLICY_MESSAGE: usize = 1024 * 1024;
/// Largest grant key set.
pub const MAX_KEYS: usize = 16;
/// Most hybrid keys in a grant key set: 2.7 KiB each.
pub const MAX_HYBRID_KEYS: usize = 4;

/// Bounds of the heartbeat interval announced by the core, in seconds.
pub const HEARTBEAT_SECS: std::ops::RangeInclusive<u16> = 1..=60;

/// Messages from the agent to the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentMessage {
    /// First message of a tunnel.
    Hello {
        /// [`PROTOCOL_VERSION`].
        protocol: u16,
        /// Agent version.
        agent_version: String,
        /// Gateway group (UUID).
        gateway_group: String,
        /// `sha256:<hex>` of the configuration file.
        config_fingerprint: String,
        /// Highest term of a core this agent knows (ADR-0041), 0 for none.
        /// Present, the core answers with its own
        /// ([`CoreMessage::HelloAck`]); an older agent does not send it,
        /// and is never sent a field it would refuse.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        term: Option<u64>,
        /// [`MESSAGES_VERSION`] of the agent; absent: 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        messages: Option<u16>,
    },
    /// Heartbeat.
    Ping {
        /// Sequence number.
        seq: u64,
    },
    /// Heartbeat answer.
    Pong {
        /// Sequence number of the ping.
        seq: u64,
    },
    /// Parameters of a session, for a grant the agent verified (the core
    /// consumes its jti too, ADR-0004).
    SessionRequest {
        /// Correlates the answer.
        request_id: u64,
        /// The grant, text form.
        grant: String,
    },
    /// A session ended. Kept in the encrypted queue of the agent until the
    /// core acknowledges it ([`CoreMessage::ReportAck`], ADR-0012).
    SessionClosed {
        /// Identifies the report in the queue of the agent.
        report_id: u64,
        /// Session (UUID).
        session_id: String,
        /// Why.
        reason: String,
        /// Bytes sent to the target.
        bytes_to_target: u64,
        /// Bytes received from the target.
        bytes_from_target: u64,
        /// When it ended, Unix seconds (clock of the agent): the report may
        /// arrive later.
        closed_at: u64,
        /// RDP: the member of the farm the target redirected the session
        /// to, where it lived (ADR-0042). Absent otherwise, and from an
        /// older agent; an older core, which has no farm to redirect in,
        /// never receives it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redirected_to: Option<String>,
    },
    /// Reports dropped because the queue of the agent was full, or lost
    /// with an unreadable queue file (ADR-0012).
    ReportsLost {
        /// Identifies this notice in the queue of the agent.
        report_id: u64,
        /// Reports dropped (0 when unknown: unreadable queue).
        count: u64,
        /// First and last drop, Unix seconds (clock of the agent).
        first_at: u64,
        /// Last drop.
        last_at: u64,
        /// The queue file could not be read back: an unknown number of
        /// reports was lost.
        unreadable: bool,
    },
    /// Certificate renewal request (signed request, base64url).
    Renew {
        /// The request.
        request: String,
    },
    /// The public host key of the agent SSH server, for its host
    /// certificate (ADR-0010), with a proof of possession bound to the
    /// tunnel certificate ([`crate::ssh::host_key_message`]).
    SshHostKey {
        /// Uncompressed SEC1 point, base64url without padding.
        p256_public: String,
        /// Signature by that key, base64url without padding.
        proof: String,
    },
    /// A native SSH user asks for an access (ADR-0010): the core checks the
    /// login session and the right, then answers [`CoreMessage::SshGrant`]
    /// or [`CoreMessage::SessionRefused`].
    SshGrantRequest {
        /// Correlates the answer.
        request_id: u64,
        /// The user (UUID), principal of the certificate.
        subject: String,
        /// The `ostena login` session (UUID), key identifier of the
        /// certificate.
        login_session: String,
        /// SHA-256 of the certificate, 64 lowercase hexadecimal characters.
        certificate_sha256: String,
        /// Account on the target.
        account: String,
        /// Resource name, mapped by the core.
        resource: String,
        /// Address of the SSH client, `ip:port`.
        client_address: String,
    },
    /// The public key of the native RDP listener of the agent (ADR-0028),
    /// with a proof of possession bound to the tunnel certificate
    /// ([`crate::rdp::listener_key_message`]) and the DNS names it asks
    /// for: the core answers [`CoreMessage::RdpListenerCertificate`].
    RdpListenerKey {
        /// Uncompressed SEC1 point, base64url without padding.
        p256_public: String,
        /// Signature by that key, base64url without padding.
        proof: String,
        /// DNS names of the certificate (1 to [`MAX_LISTENER_NAMES`]).
        names: Vec<String>,
    },
    /// A request to the vault, that the core carries as it is (ADR-0038,
    /// section 6): the agent signed it, and the core can change nothing in
    /// it.
    VaultRequest {
        /// To match the answer.
        request_id: u64,
        /// The request, JSON of `ostena-vault-proto`.
        request: String,
    },
    /// The web application of an open session asks who is there (ADR-0047,
    /// section 5): the agent stopped the request before the browser of the
    /// person, and takes the answer back itself.
    AssertionRequest {
        /// To match the answer.
        request_id: u64,
        /// The session.
        session_id: String,
        /// Whether it came by `POST`.
        post: bool,
        /// Its parameters: the query, or the form.
        parameters: String,
    },
    /// Answer to [`CoreMessage::TargetProbe`].
    ProbeReport {
        /// That of the request.
        request_id: u64,
        /// How far it went.
        report: ProbeReport,
    },
    /// Where the agent stands about its updates (ADR-0063): sent once
    /// connected, then when it changes.
    UpdateStatus {
        /// The whole state.
        status: UpdateStatus,
    },
    /// Asks for a piece of a package of [`CoreMessage::UpdateOffer`].
    UpdateFetch {
        /// The serial of the release.
        serial: u64,
        /// The package.
        name: String,
        /// Where the piece starts: a multiple of [`UPDATE_CHUNK`].
        offset: u64,
    },
    /// The progress of an update.
    UpdateProgress {
        /// The serial of the release.
        serial: u64,
        /// Where it stands.
        step: UpdateStep,
        /// `AGU-E…`, for a refusal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        /// The same, in words.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
    },
}

/// Most DNS names of a listener certificate.
pub const MAX_LISTENER_NAMES: usize = 8;

/// A grant verification key pushed by the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantKey {
    /// Key identifier, 16 hexadecimal characters.
    pub kid: String,
    /// The public key, base64url without padding: an uncompressed SEC1
    /// point, or an encoded hybrid key in `hybrid_keys`.
    pub public_key: String,
    /// Retirement date (Unix seconds), if any.
    pub retire_at: Option<u64>,
}

/// Protocol of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[expect(missing_docs, reason = "protocol names")]
pub enum SessionProtocol {
    Ssh,
    Rdp,
    Vnc,
    Web,
}

/// Messages from the core to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoreMessage {
    /// Answer to [`AgentMessage::Hello`].
    HelloAck {
        /// [`PROTOCOL_VERSION`].
        protocol: u16,
        /// Core version.
        core_version: String,
        /// Heartbeat interval the agent uses, in seconds.
        heartbeat_secs: u16,
        /// The term of this core (ADR-0041): higher at every activation,
        /// on either node of a pair. Only for an agent that announced its
        /// own in [`AgentMessage::Hello`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        term: Option<u64>,
        /// [`MESSAGES_VERSION`] of the core, for an agent that announced
        /// its own; absent: 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        messages: Option<u16>,
    },
    /// Heartbeat.
    Ping {
        /// Sequence number.
        seq: u64,
    },
    /// Heartbeat answer.
    Pong {
        /// Sequence number of the ping.
        seq: u64,
    },
    /// Scope policy for this gateway group (intersected with the local one).
    Policy {
        /// Increases with every change.
        version: u64,
        /// The policy.
        policy: PolicySpec,
    },
    /// Grant verification keys.
    KeySet {
        /// Increases with every change; a lower version is refused.
        version: u64,
        /// The P-256 keys.
        keys: Vec<GrantKey>,
        /// The hybrid keys: one that is not being retired tells the agent
        /// to refuse the grants v2, but those of a password field.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hybrid_keys: Vec<GrantKey>,
    },
    /// Parameters of a session.
    SessionParams {
        /// The request answered.
        request_id: u64,
        /// Session (UUID).
        session_id: String,
        /// Protocol.
        protocol: SessionProtocol,
        /// Target host (checked again by the scope control).
        host: String,
        /// Target port.
        port: u16,
        /// Maximum session length, in seconds.
        max_session_secs: u32,
        /// Account on the target: required for SSH, absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        /// Pinned host key of the target (uncompressed SEC1 point,
        /// base64url): required for SSH, absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_p256_public: Option<String>,
        /// RDP parameters of the session (ADR-0019: account, DNS name of
        /// the target, pinned fingerprint, mode, desktop size): a JSON
        /// object, required for RDP, absent otherwise. Its fields are
        /// checked by the RDP driver of the agent, which refuses unknown
        /// ones.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rdp: Option<serde_json::Value>,
        /// The login session of the portal the grant is bound to, for a
        /// native RDP grant (ADR-0028): its revocation cuts the session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login_session: Option<String>,
        /// Web application parameters of the session (ADR-0030: account,
        /// public site, origins, trust, TLS versions, allowed paths): a
        /// JSON object, required for web, absent otherwise, checked by the
        /// web driver of the agent ([`WebTargetParams`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        web: Option<serde_json::Value>,
        /// VNC parameters of the session (ADR-0029: account, resource,
        /// security, trust, declared legacy types, credentials to play): a
        /// JSON object, required for VNC, absent otherwise, checked by the
        /// agent ([`VncTargetParams`]). Never a secret.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vnc: Option<serde_json::Value>,
        /// The secret of the account comes from the vault (ADR-0038,
        /// section 10), never from this agent; `login_session` is then
        /// given for every channel. Absent: from the agent.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        vault: bool,
        /// With `vault`, for a session opened by a grant v2 while the core
        /// signs in double signature: the same grant, in v3, that the
        /// agent shows to the vault.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_grant: Option<String>,
    },
    /// What the vault answered to [`AgentMessage::VaultRequest`], or the
    /// refusal of the core in the same form.
    VaultAnswer {
        /// The request answered.
        request_id: u64,
        /// The answer, JSON of `ostena-vault-proto`: a secret in it is
        /// encrypted to the agent.
        answer: String,
    },
    /// Answer to [`AgentMessage::AssertionRequest`]; a refusal is a
    /// [`CoreMessage::SessionRefused`], that leaves the session open.
    AssertionAnswer {
        /// The request answered.
        request_id: u64,
        /// The address of the application that takes it.
        url: String,
        /// The form to post there (SAML 2.0); absent: the address is asked
        /// as it is, the answer in its query.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form: Option<String>,
    },
    /// The session is refused.
    SessionRefused {
        /// The request answered.
        request_id: u64,
        /// Stable code, e.g. `GRT-E010`.
        code: String,
        /// Explanation.
        message: String,
    },
    /// A renewed agent certificate (PEM), with its validity, so that the
    /// agent schedules the next renewal without parsing X.509.
    Certificate {
        /// The certificate.
        certificate: String,
        /// Start of validity (Unix seconds).
        not_before: u64,
        /// End of validity (Unix seconds).
        not_after: u64,
    },
    /// The core closes the tunnel.
    Shutdown {
        /// Why.
        reason: String,
    },
    /// What the agent SSH server trusts and presents (ADR-0010).
    SshTrust {
        /// Increases with every change; a lower version is refused.
        version: u64,
        /// Authorities of the user certificates (1 to 4: rotation),
        /// uncompressed SEC1 points, base64url.
        user_ca_p256_public: Vec<String>,
        /// Authorities of the host certificates (1 to 4: rotation),
        /// uncompressed SEC1 points, base64url: the SSH server checks the
        /// signature of its own host certificate against them.
        host_ca_p256_public: Vec<String>,
        /// Host certificate of the agent (OpenSSH blob, base64url), once the
        /// core has certified its host key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_certificate: Option<String>,
    },
    /// Answer to [`AgentMessage::SshGrantRequest`]: a grant whose audience
    /// is the gateway group, consumed by the agent as any other.
    SshGrant {
        /// The request answered.
        request_id: u64,
        /// The grant, text form.
        grant: String,
    },
    /// An `ostena login` session was revoked: its SSH sessions are cut.
    LoginRevoked {
        /// The login session (UUID).
        login_session: String,
    },
    /// A direct grant of the native RDP server (ADR-0028, door 1): kept
    /// in memory by every agent of the audience group until it expires,
    /// one per `(account, target)`, never written to disk.
    RdpDirectGrant {
        /// Account on the target, as the client types it before `#`.
        account: String,
        /// The resource, after `#`.
        target: String,
        /// The grant, text form: the password the client presents.
        grant: String,
        /// End of validity of the grant, Unix seconds.
        expires_at: u64,
    },
    /// The certificate of the native RDP listener (ADR-0028), issued by
    /// the listener authority of the core for the key and the names of
    /// [`AgentMessage::RdpListenerKey`]: PEM, the certificate then the
    /// authority, with its end of validity.
    RdpListenerCertificate {
        /// The chain, PEM.
        certificate: String,
        /// End of validity (Unix seconds).
        not_after: u64,
    },
    /// The end of an open session is brought forward (ADR-0031): its right
    /// was revoked or shortened. The agent can only bring the end of a
    /// session forward, never push it back. Repeated by the core at every
    /// connection and every 5 s until the agent reports the end.
    SessionDeadline {
        /// The session (UUID).
        session_id: String,
        /// Seconds from the reception (no absolute clock between core and
        /// agent), at most [`MAX_DEADLINE_SECS`]; 0: the access is refused,
        /// the agent ends the session after its warning
        /// (`agent.sessions.end_warning_secs`, at most 25 s).
        deadline_secs: u32,
        /// Why: one of [`DEADLINE_CODES`].
        code: String,
    },
    /// A supervisor cuts an open session (ADR-0045): at once, without
    /// warning. Repeated by the core at every connection and every 5 s
    /// until the agent reports the end.
    SessionCut {
        /// The session (UUID).
        session_id: String,
    },
    /// A supervisor writes to the user of an open session (ADR-0045). Sent
    /// once, neither repeated nor acknowledged.
    SessionMessage {
        /// The session (UUID).
        session_id: String,
        /// The text, one line
        /// (`ostena_common::api::supervision::is_message`).
        text: String,
    },
    /// How many supervisors watch an open session (ADR-0045), 0 once the
    /// last one left. Repeated every 5 s while there is one.
    SessionObserved {
        /// The session (UUID).
        session_id: String,
        /// Supervisors.
        observers: u16,
    },
    /// A report of the agent ([`AgentMessage::SessionClosed`],
    /// [`AgentMessage::ReportsLost`]) is written: the agent drops it from
    /// its queue.
    ReportAck {
        /// The report.
        report_id: u64,
    },
    /// The information notice of the persons whose sessions are recorded
    /// (`[core.notice]`): the agent SSH server sends it as its
    /// authentication banner (`SSH_MSG_USERAUTH_BANNER`). Pushed at every
    /// connection, before the SSH trust; the last one received applies.
    Notice {
        /// The French text, then the English one if it differs, LF line
        /// endings, no other control character
        /// (`ostena_common::config::notice::is_banner`).
        banner: String,
    },
    /// An administrator tests a destination (ADR-0054): the agent reaches
    /// it, reads what it presents, and opens no session.
    TargetProbe {
        /// To match the answer.
        request_id: u64,
        /// What to try.
        probe: Probe,
    },
    /// Offers an update (ADR-0063): the signed head of the release, that
    /// the agent and then the installer of the machine verify.
    UpdateOffer {
        /// The serial it announces, that names the update from now on.
        serial: u64,
        /// The release manifest.
        manifest: String,
        /// Its signature line.
        signature: String,
        /// The description of the release.
        description: String,
    },
    /// Answer to [`AgentMessage::UpdateFetch`].
    UpdateChunk {
        /// That of the request.
        serial: u64,
        /// That of the request.
        name: String,
        /// That of the request.
        offset: u64,
        /// At most [`UPDATE_CHUNK`] bytes (base64url); empty when the core
        /// has nothing to give: the update is over for the agent.
        data: String,
    },
}

/// Longest deadline of [`CoreMessage::SessionDeadline`], in seconds: the
/// longest session (12 h, ADR-0022).
pub const MAX_DEADLINE_SECS: u32 = 43_200;

/// Codes of [`CoreMessage::SessionDeadline`]: no rule allows the access any
/// more (`POL-E001`), a refusal applies (`POL-E002`), no policy is in place
/// (`POL-E003`), outside the window (`POL-E007`).
pub const DEADLINE_CODES: [&str; 4] = ["POL-E001", "POL-E002", "POL-E003", "POL-E007"];

/// Most user certificate authorities pushed at once (rotation).
pub const MAX_USER_CAS: usize = 4;
/// Most host certificate authorities pushed at once (rotation).
pub const MAX_HOST_CAS: usize = 4;
/// Largest host certificate, in bytes (as `ostena_ssh::cert`).
pub const MAX_HOST_CERTIFICATE: usize = 4096;
/// Longest SSH account, in bytes (as `ostena_ssh::login`).
pub const MAX_ACCOUNT: usize = 256;

fn invalid(what: impl Into<String>) -> TunnelError {
    TunnelError::Protocol(what.into())
}

/// Printable text of at most `max` bytes, without control characters (they
/// would end up in logs).
fn text(field: &str, value: &str, max: usize) -> Result<(), TunnelError> {
    if value.len() > max || value.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{field} trop long ou avec des caractères de contrôle"
        )));
    }
    Ok(())
}

fn signature(field: &str, value: &str) -> Result<(), TunnelError> {
    if URL_SAFE_NO_PAD.decode(value).map(|s| s.len()) != Ok(p256::SIGNATURE_LEN) {
        return Err(invalid(format!(
            "{field} n'est pas une signature P-256 en base64url"
        )));
    }
    Ok(())
}

fn uuid(field: &str, value: &str) -> Result<(), TunnelError> {
    Uuid::parse(value)
        .map(|_| ())
        .ok_or_else(|| invalid(format!("{field} n'est pas un UUID canonique")))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An uncompressed SEC1 point on P-256, base64url without padding.
///
/// # Errors
///
/// [`TunnelError::Protocol`].
pub fn p256_point(field: &str, value: &str) -> Result<VerifyingKey, TunnelError> {
    let bytes: [u8; p256::PUBLIC_KEY_LEN] = URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| invalid(format!("{field} n'est pas un point P-256 en base64url")))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| invalid(format!("{field} hors de la courbe")))
}

/// An SSH account: 1 to [`MAX_ACCOUNT`] bytes, no control character, no
/// leading or trailing space (the rules of `ostena_ssh::login`).
fn account(value: &str) -> Result<(), TunnelError> {
    if value.is_empty()
        || value.len() > MAX_ACCOUNT
        || value.chars().any(char::is_control)
        || value.starts_with(char::is_whitespace)
        || value.ends_with(char::is_whitespace)
    {
        return Err(invalid("account invalide"));
    }
    Ok(())
}

/// One or more PEM certificates, at most `max` bytes.
fn pem_certificates(certificate: &str, max: usize) -> Result<(), TunnelError> {
    let pem_chars = certificate
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r'));
    if certificate.len() > max
        || !pem_chars
        || !certificate.starts_with("-----BEGIN CERTIFICATE-----")
        || !certificate
            .trim_end()
            .ends_with("-----END CERTIFICATE-----")
    {
        return Err(invalid("certificate n'est pas un certificat PEM"));
    }
    Ok(())
}

/// A DNS name: labels of letters, digits and dashes, at most 253 bytes.
pub(crate) fn dns_name(value: &str) -> Result<(), TunnelError> {
    let valid = !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(invalid("nom DNS invalide"))
    }
}

/// A resource name, `[a-z0-9][a-z0-9.-]{0,62}`.
fn resource(value: &str) -> Result<(), TunnelError> {
    let b = value.as_bytes();
    let valid = b
        .first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(invalid("resource invalide"))
    }
}

/// An OpenSSH host certificate blob of the frozen type, base64url. Its
/// content is checked by `ostena_ssh::cert` before the SSH server uses it.
///
/// # Errors
///
/// [`TunnelError::Protocol`].
pub fn host_certificate(value: &str) -> Result<Vec<u8>, TunnelError> {
    const TYPE: &[u8] = b"ecdsa-sha2-nistp256-cert-v01@openssh.com";
    let blob = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid("host_certificate n'est pas du base64url"))?;
    let typed = blob.len() > 4 + TYPE.len()
        && blob[..4] == u32::try_from(TYPE.len()).unwrap_or(0).to_be_bytes()
        && blob[4..4 + TYPE.len()] == *TYPE;
    if blob.len() > MAX_HOST_CERTIFICATE || !typed {
        return Err(invalid(
            "host_certificate n'est pas un certificat ecdsa-sha2-nistp256 d'au plus 4096 octets",
        ));
    }
    Ok(blob)
}

impl AgentMessage {
    /// Checks every value.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`] for the first invalid value,
    /// [`TunnelError::Version`] for another protocol version.
    #[allow(
        clippy::too_many_lines,
        reason = "one arm per message, without a wildcard"
    )]
    pub fn validate(&self) -> Result<(), TunnelError> {
        match self {
            Self::Hello {
                protocol,
                agent_version,
                gateway_group,
                config_fingerprint,
                // Any value: compared by the core, never trusted.
                term: _,
                // Any value: a more recent peer is sent what we know.
                messages: _,
            } => {
                if *protocol != PROTOCOL_VERSION {
                    return Err(TunnelError::Version(*protocol));
                }
                text("agent_version", agent_version, 32)?;
                uuid("gateway_group", gateway_group)?;
                let hex = config_fingerprint
                    .strip_prefix("sha256:")
                    .unwrap_or_default();
                if hex.len() != 64 || !is_lower_hex(hex) {
                    return Err(invalid("config_fingerprint n'est pas sha256:<64 hex>"));
                }
                Ok(())
            }
            Self::Ping { .. } | Self::Pong { .. } => Ok(()),
            Self::ReportsLost {
                first_at, last_at, ..
            } => {
                if last_at < first_at {
                    return Err(invalid("last_at antérieur à first_at"));
                }
                Ok(())
            }
            Self::SessionRequest { grant, .. } => SignedGrant::from_text(grant)
                .map(|_| ())
                .map_err(|e| invalid(format!("grant : {e}"))),
            Self::SessionClosed {
                session_id,
                reason,
                redirected_to,
                ..
            } => {
                uuid("session_id", session_id)?;
                text("reason", reason, 128)?;
                redirected_to.as_deref().map_or(Ok(()), dns_name)
            }
            Self::Renew { request } => {
                if request.len() > 1024 || URL_SAFE_NO_PAD.decode(request).is_err() {
                    return Err(invalid(
                        "request n'est pas du base64url d'au plus 1024 caractères",
                    ));
                }
                Ok(())
            }
            Self::VaultRequest { request, .. } => vault_message(request),
            Self::ProbeReport { report, .. } => probe::check_report(report),
            Self::UpdateStatus { .. } | Self::UpdateFetch { .. } | Self::UpdateProgress { .. } => {
                update::check_agent(self)
            }
            Self::AssertionRequest {
                session_id,
                parameters,
                ..
            } => {
                uuid("session_id", session_id)?;
                text("parameters", parameters, MAX_ASSERTION)
            }
            Self::SshHostKey { p256_public, proof } => {
                p256_point("p256_public", p256_public)?;
                signature("proof", proof)
            }
            Self::RdpListenerKey {
                p256_public,
                proof,
                names,
            } => {
                p256_point("p256_public", p256_public)?;
                signature("proof", proof)?;
                if names.is_empty() || names.len() > MAX_LISTENER_NAMES {
                    return Err(invalid("names : de 1 à 8 noms"));
                }
                names.iter().try_for_each(|n| dns_name(n))
            }
            Self::SshGrantRequest {
                subject,
                login_session,
                certificate_sha256,
                account: name,
                resource: target,
                client_address,
                ..
            } => {
                uuid("subject", subject)?;
                uuid("login_session", login_session)?;
                if certificate_sha256.len() != 64 || !is_lower_hex(certificate_sha256) {
                    return Err(invalid("certificate_sha256 n'est pas 64 hex"));
                }
                account(name)?;
                resource(target)?;
                client_address
                    .parse::<std::net::SocketAddr>()
                    .map(|_| ())
                    .map_err(|_| invalid("client_address n'est pas ip:port"))
            }
        }
    }
}

impl GrantKey {
    /// The key, after checking that it is on the curve and that `kid`
    /// matches it.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`].
    pub fn verifying_key(&self) -> Result<VerifyingKey, TunnelError> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|_| invalid("public_key n'est pas du base64url"))?;
        let bytes: [u8; p256::PUBLIC_KEY_LEN] = raw
            .try_into()
            .map_err(|_| invalid("public_key n'a pas 65 octets"))?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid("public_key invalide"))?;
        if Kid::of(&key).to_string() != self.kid {
            return Err(invalid("kid ne correspond pas à la clé"));
        }
        Ok(key)
    }

    /// The same, for a key of `hybrid_keys`.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`].
    pub fn hybrid_verifying_key(&self) -> Result<hybrid::VerifyingKey, TunnelError> {
        let raw = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|_| invalid("public_key n'est pas du base64url"))?;
        let key = hybrid::VerifyingKey::from_bytes(&raw)
            .map_err(|_| invalid("public_key n'est pas une clé hybride"))?;
        if Kid::of_hybrid(&key).to_string() != self.kid {
            return Err(invalid("kid ne correspond pas à la clé"));
        }
        Ok(key)
    }
}

/// Longest RDP parameters, serialized (a target profile and a licence
/// included).
pub const MAX_RDP_PARAMS: usize = 32 * 1024;

/// What the core sends of an RDP session in `SessionParams.rdp`
/// (ADR-0019): the driver of the Windows agent reads it as its
/// `RdpSessionParams`, which also admits a profile and a licence the core
/// does not keep yet. The core does not link the driver: this is its own
/// form of the same JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpTargetParams {
    /// Account on the target: `user`, `DOMAIN\user` or `user@realm`.
    pub account: String,
    /// DNS name of the target, when the inventory has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// Pinned SHA-256 of the DER certificate of the target, lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// Authentication mode.
    pub mode: ostena_common::api::portal::RdpMode,
    /// Desktop width asked by the portal.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// The farm behind the target (ADR-0042), when the inventory declares
    /// one: an agent older than it refuses the session (`RDP-E017`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub farm: Option<RdpFarmParams>,
    /// The agent reads the password of the account in Windows LAPS
    /// (ADR-0049): absent when not, and an agent older than it refuses the
    /// session (`RDP-E017`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub laps: bool,
    /// The application the agent opens instead of the desktop (ADR-0048):
    /// absent for a desktop, and an agent older than it refuses the session
    /// (`RDP-E017`), never opening the desktop instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app: Option<RdpRemoteAppParams>,
    /// The target ends its Windows sessions itself, by its own policy, and
    /// the agent does not (ADR-0026, section 8): absent when the agent does,
    /// and an agent older than it refuses the session (`RDP-E017`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub target_ends_sessions: bool,
}

/// The application of an RDP target (ADR-0048).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpRemoteAppParams {
    /// `||alias` of a published application, or a path on the target.
    pub program: String,
    /// Its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
}

impl RdpRemoteAppParams {
    /// Whether the driver of the agent accepts it: 1 to 260 UTF-16 units for
    /// the program, 1 to 2048 for the arguments, not blank, no control
    /// character.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let fits = |text: &str, max: usize| {
            !text.trim().is_empty()
                && text.encode_utf16().count() <= max
                && !text.chars().any(char::is_control)
        };
        fits(&self.program, 260) && self.arguments.as_deref().is_none_or(|a| fits(a, 2048))
    }
}

/// Most hosts in a farm (ADR-0042): with their names and fingerprints,
/// they fit in [`MAX_RDP_PARAMS`].
pub const MAX_FARM_MEMBERS: usize = 64;
/// Longest load balancing information, in bytes: the routing token of an
/// X.224 connection request.
pub const MAX_LOAD_BALANCE_INFO: usize = 238;

/// Whether the driver of the agent can present `info` as a routing token:
/// 1 to [`MAX_LOAD_BALANCE_INFO`] printable ASCII characters.
#[must_use]
pub fn is_load_balance_info(info: &str) -> bool {
    !info.is_empty()
        && info.len() <= MAX_LOAD_BALANCE_INFO
        && info.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// The hosts a redirection of the target may lead to (ADR-0042).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpFarmParams {
    /// The declared members, 1 to [`MAX_FARM_MEMBERS`], on the port of the
    /// target.
    pub members: Vec<RdpFarmMemberParams>,
    /// Presented in the first connection, for a broker of several
    /// collections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance_info: Option<String>,
}

/// One host of a farm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpFarmMemberParams {
    /// Its DNS name.
    pub name: String,
    /// Pinned SHA-256 of its DER certificate, lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

impl RdpTargetParams {
    /// The JSON object of `SessionParams.rdp`.
    pub fn to_value(&self) -> serde_json::Value {
        // A struct of strings and integers always serializes.
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// The web application part of `SessionParams` (ADR-0030), as the core
/// sends it and the web driver of the agent reads it (unknown fields
/// refused). Never a secret: the functions come from the verified grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebTargetParams {
    /// Account of the application (the authentication towards it comes
    /// with the secrets of the agent).
    pub account: String,
    /// Label of the public origin of the session: `https://<site>.<domain>`
    /// (26 base32 characters, drawn by the core).
    pub site: String,
    /// The domain of the web applications (`core.web.apps_domain`).
    pub apps_domain: String,
    /// Port of the public origins (the port of `core.web.origin`).
    pub public_port: u16,
    /// The allowed origins of the application, the first being the entry
    /// point.
    pub origins: Vec<String>,
    /// One SPKI pin per origin, lower-case hex; none: PKI of the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spki_sha256: Vec<String>,
    /// TLS 1.2 admitted towards the application.
    #[serde(default)]
    pub tls12: bool,
    /// Allowed path prefixes; none: every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// The authentication the agent plays, with `account` and its secret
    /// on the agent (PR 7b2); never the secret itself.
    #[serde(default)]
    pub auth: ostena_common::api::portal::WebAuth,
    /// Opened in the isolated browser of the agent (ADR-0013): `site`,
    /// `apps_domain` and `public_port` say nothing. Only for an agent that
    /// knows it ([`ISOLATED_SINCE`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
    /// Where the application sends its browser to know who is there, when
    /// it trusts Ostena (ADR-0047): the agent stops that request, and has
    /// the core answer it. Only for an agent that knows it
    /// ([`ASSERTIONS_SINCE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_url: Option<String>,
}

impl WebTargetParams {
    /// The JSON object of `SessionParams.web`.
    pub fn to_value(&self) -> serde_json::Value {
        // A struct of strings, integers and booleans always serializes.
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// The VNC part of `SessionParams` (ADR-0029), as the core sends it and
/// the agent reads it (unknown fields refused). Never a secret: the agent
/// reads the secret of the account itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VncTargetParams {
    /// Account on the target: the name played (ARD, X509Plain) and the
    /// name of its secret on the agent.
    pub account: String,
    /// The resource, by name: a native client may name it as its user
    /// name.
    pub resource: String,
    /// VeNCrypt X.509 or the declared legacy types.
    pub security: ostena_common::api::portal::VncSecurity,
    /// DNS name of the target (VeNCrypt), when the inventory has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// Pinned SHA-256 of the DER certificate of the target, lower-case hex
    /// (VeNCrypt); absent: the PKI of the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// The legacy types declared (legacy security only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy: Vec<ostena_common::api::portal::VncLegacy>,
    /// What the agent plays.
    pub credentials: ostena_common::api::portal::VncCredentials,
}

impl VncTargetParams {
    /// The JSON object of `SessionParams.vnc`.
    pub fn to_value(&self) -> serde_json::Value {
        // A struct of strings and enumerations always serializes.
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// A message of the vault, only carried here: its two ends check it.
fn vault_message(message: &str) -> Result<(), TunnelError> {
    if message.is_empty() || message.len() > MAX_VAULT_MESSAGE {
        return Err(invalid("message du coffre vide ou trop long"));
    }
    Ok(())
}

/// The VNC part of session parameters: a bounded JSON object for VNC,
/// nothing otherwise.
fn vnc_session_fields(
    protocol: SessionProtocol,
    vnc: Option<&serde_json::Value>,
) -> Result<(), TunnelError> {
    match (protocol, vnc) {
        (SessionProtocol::Vnc, Some(value @ serde_json::Value::Object(_))) => {
            if serde_json::to_vec(value).map_or(true, |v| v.len() > MAX_RDP_PARAMS) {
                return Err(invalid("paramètres VNC trop grands"));
            }
            Ok(())
        }
        (SessionProtocol::Vnc, _) => Err(invalid("vnc (objet) est requis pour VNC")),
        (_, None) => Ok(()),
        (_, Some(_)) => Err(invalid("vnc est réservé à VNC")),
    }
}

/// The web part of session parameters: a bounded JSON object for web,
/// nothing otherwise.
fn web_session_fields(
    protocol: SessionProtocol,
    web: Option<&serde_json::Value>,
) -> Result<(), TunnelError> {
    match (protocol, web) {
        (SessionProtocol::Web, Some(value @ serde_json::Value::Object(_))) => {
            if serde_json::to_vec(value).map_or(true, |v| v.len() > MAX_RDP_PARAMS) {
                return Err(invalid("paramètres web trop grands"));
            }
            Ok(())
        }
        (SessionProtocol::Web, _) => Err(invalid("web (objet) est requis pour le web")),
        (_, None) => Ok(()),
        (_, Some(_)) => Err(invalid("web est réservé au web")),
    }
}

/// The RDP parameters of session parameters: a bounded JSON object for RDP,
/// nothing otherwise.
fn rdp_session_fields(
    protocol: SessionProtocol,
    rdp: Option<&serde_json::Value>,
) -> Result<(), TunnelError> {
    match (protocol, rdp) {
        (SessionProtocol::Rdp, Some(value @ serde_json::Value::Object(_))) => {
            if serde_json::to_vec(value).map_or(true, |v| v.len() > MAX_RDP_PARAMS) {
                return Err(invalid("paramètres RDP trop grands"));
            }
            Ok(())
        }
        (SessionProtocol::Rdp, _) => Err(invalid("rdp (objet) est requis pour RDP")),
        (_, None) => Ok(()),
        (_, Some(_)) => Err(invalid("rdp est réservé à RDP")),
    }
}

fn key_set(version: u64, keys: &[GrantKey], hybrid: &[GrantKey]) -> Result<(), TunnelError> {
    if version == 0 || keys.is_empty() || keys.len() > MAX_KEYS || hybrid.len() > MAX_HYBRID_KEYS {
        return Err(invalid("jeu de clés vide, trop grand ou de version 0"));
    }
    let mut kids = std::collections::HashSet::new();
    for key in keys {
        key.verifying_key()?;
        if !kids.insert(&key.kid) {
            return Err(invalid("kid en double"));
        }
    }
    for key in hybrid {
        key.hybrid_verifying_key()?;
        if !kids.insert(&key.kid) {
            return Err(invalid("kid en double"));
        }
    }
    Ok(())
}

/// The fields of a session whose secret comes from the vault.
fn vault_session_fields(vault: bool, grant: Option<&str>, login: bool) -> Result<(), TunnelError> {
    if vault && !login {
        return Err(invalid("vault sans login_session"));
    }
    let Some(grant) = grant else {
        return Ok(());
    };
    if !vault {
        return Err(invalid("vault_grant sans vault"));
    }
    SignedGrant::from_text(grant)
        .ok()
        .filter(|g| g.format() == Format::Hybrid)
        .map(|_| ())
        .ok_or_else(|| invalid("vault_grant n'est pas un grant v3"))
}

impl CoreMessage {
    /// Checks every value. A policy is compiled as for production: the core
    /// cannot push floor exceptions or unjustified weakenings.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`] for the first invalid value,
    /// [`TunnelError::Version`] for another protocol version.
    #[allow(
        clippy::too_many_lines,
        reason = "one arm per message, without a wildcard"
    )]
    pub fn validate(&self) -> Result<(), TunnelError> {
        match self {
            Self::HelloAck {
                protocol,
                core_version,
                heartbeat_secs,
                term,
                messages: _,
            } => {
                if *protocol != PROTOCOL_VERSION {
                    return Err(TunnelError::Version(*protocol));
                }
                if *term == Some(0) {
                    return Err(invalid("term nul"));
                }
                text("core_version", core_version, 32)?;
                if !HEARTBEAT_SECS.contains(heartbeat_secs) {
                    return Err(invalid("heartbeat_secs hors de 1..=60"));
                }
                Ok(())
            }
            Self::Ping { .. } | Self::Pong { .. } | Self::ReportAck { .. } => Ok(()),
            Self::Policy { policy, .. } => {
                if !policy.floor_exceptions.is_empty() {
                    return Err(invalid(
                        "une politique poussée ne peut pas lever le plancher",
                    ));
                }
                ostena_scope::CompiledPolicy::compile(policy, Mode::Production)
                    .map(|_| ())
                    .map_err(|e| invalid(format!("politique : {e}")))
            }
            Self::KeySet {
                version,
                keys,
                hybrid_keys,
            } => key_set(*version, keys, hybrid_keys),
            Self::SessionParams {
                session_id,
                protocol,
                host,
                port,
                max_session_secs,
                account: name,
                target_p256_public,
                rdp,
                login_session,
                web,
                vnc,
                vault,
                vault_grant,
                ..
            } => {
                uuid("session_id", session_id)?;
                vault_session_fields(*vault, vault_grant.as_deref(), login_session.is_some())?;
                if let Some(login) = login_session {
                    uuid("login_session", login)?;
                }
                ostena_scope::parse_host(host).map_err(|e| invalid(format!("host : {e}")))?;
                if *port == 0 || *max_session_secs == 0 {
                    return Err(invalid("port ou durée de session nuls"));
                }
                ssh_session_fields(*protocol, name.as_deref(), target_p256_public.as_deref())?;
                rdp_session_fields(*protocol, rdp.as_ref())?;
                vnc_session_fields(*protocol, vnc.as_ref())?;
                web_session_fields(*protocol, web.as_ref())
            }
            Self::VaultAnswer { answer, .. } => vault_message(answer),
            Self::AssertionAnswer { url, form, .. } => assertion(url, form.as_deref()),
            Self::SessionRefused { code, message, .. } => {
                if !is_code(code) {
                    return Err(invalid("code de refus mal formé"));
                }
                text("message", message, 256)
            }
            Self::Certificate {
                certificate,
                not_before,
                not_after,
            } => certificate_fields(certificate, *not_before, *not_after),
            Self::Shutdown { reason } => text("reason", reason, 128),
            Self::SshTrust { .. } => self.check_ssh_trust(),
            Self::SshGrant { grant, .. } => SignedGrant::from_text(grant)
                .map(|_| ())
                .map_err(|e| invalid(format!("grant : {e}"))),
            Self::LoginRevoked { login_session } => uuid("login_session", login_session),
            Self::RdpDirectGrant { .. } | Self::RdpListenerCertificate { .. } => {
                check_native_rdp(self)
            }
            Self::SessionDeadline {
                session_id,
                deadline_secs,
                code,
            } => session_deadline(session_id, *deadline_secs, code),
            Self::SessionCut { session_id } | Self::SessionObserved { session_id, .. } => {
                uuid("session_id", session_id)
            }
            Self::SessionMessage { session_id, text } => session_message(session_id, text),
            Self::Notice { banner } => notice(banner),
            Self::TargetProbe { probe, .. } => probe::check(probe),
            Self::UpdateOffer { .. } | Self::UpdateChunk { .. } => update::check_core(self),
        }
    }
}

/// The fields of [`CoreMessage::Certificate`]: a coherent validity and one
/// PEM certificate of at most 8 KiB.
fn certificate_fields(
    certificate: &str,
    not_before: u64,
    not_after: u64,
) -> Result<(), TunnelError> {
    if not_after <= not_before {
        return Err(invalid("validité du certificat incohérente"));
    }
    pem_certificates(certificate, 8 * 1024)
}

/// The fields of [`CoreMessage::SessionDeadline`].
fn session_deadline(session_id: &str, deadline_secs: u32, code: &str) -> Result<(), TunnelError> {
    uuid("session_id", session_id)?;
    if deadline_secs > MAX_DEADLINE_SECS {
        return Err(invalid("deadline_secs au-delà de 12 h"));
    }
    if !DEADLINE_CODES.contains(&code) {
        return Err(invalid("code d'échéance inconnu"));
    }
    Ok(())
}

/// The fields of [`CoreMessage::SessionMessage`].
fn session_message(session_id: &str, text: &str) -> Result<(), TunnelError> {
    uuid("session_id", session_id)?;
    if ostena_common::api::supervision::is_message(text) {
        Ok(())
    } else {
        Err(invalid("message d'un superviseur refusé"))
    }
}

/// The SSH banner of [`CoreMessage::Notice`].
fn notice(banner: &str) -> Result<(), TunnelError> {
    if ostena_common::config::notice::is_banner(banner) {
        Ok(())
    } else {
        Err(invalid(
            "banner vide, trop long ou avec des caractères de contrôle",
        ))
    }
}

/// A stable code, `AAA-A000`.
fn assertion(url: &str, form: Option<&str>) -> Result<(), TunnelError> {
    if !url.starts_with("https://") {
        return Err(invalid("url n'est pas en https"));
    }
    text("url", url, MAX_ASSERTION)?;
    text("form", form.unwrap_or_default(), MAX_ASSERTION)
}

fn is_code(code: &str) -> bool {
    let b = code.as_bytes();
    b.len() == 8
        && b[..3].iter().all(u8::is_ascii_uppercase)
        && b[3] == b'-'
        && b[4].is_ascii_uppercase()
        && b[5..].iter().all(u8::is_ascii_digit)
}

/// The account and the target host key of session parameters: both for
/// SSH, neither otherwise.
fn ssh_session_fields(
    protocol: SessionProtocol,
    name: Option<&str>,
    target: Option<&str>,
) -> Result<(), TunnelError> {
    match (protocol, name, target) {
        (SessionProtocol::Ssh, Some(name), Some(target)) => {
            account(name)?;
            p256_point("target_p256_public", target).map(|_| ())
        }
        (SessionProtocol::Ssh, _, _) => Err(invalid(
            "account et target_p256_public sont requis pour SSH",
        )),
        (_, None, None) => Ok(()),
        _ => Err(invalid("account et target_p256_public sont réservés à SSH")),
    }
}

/// The pushes of the native RDP server (ADR-0028).
fn check_native_rdp(message: &CoreMessage) -> Result<(), TunnelError> {
    match message {
        CoreMessage::RdpDirectGrant {
            account: name,
            target,
            grant,
            expires_at,
        } => {
            account(name)?;
            if name.contains('#') {
                return Err(invalid("account contient #"));
            }
            resource(target)?;
            if *expires_at == 0 {
                return Err(invalid("expires_at nul"));
            }
            SignedGrant::from_text(grant)
                .map(|_| ())
                .map_err(|e| invalid(format!("grant : {e}")))
        }
        CoreMessage::RdpListenerCertificate {
            certificate,
            not_after,
        } => {
            if *not_after == 0 {
                return Err(invalid("not_after nul"));
            }
            pem_certificates(certificate, 16 * 1024)
        }
        _ => Ok(()),
    }
}

impl CoreMessage {
    /// For [`CoreMessage::SshTrust`]: 1 to 4 distinct authorities of each
    /// kind, a structurally valid host certificate if any, a version above
    /// 0. Any other message passes.
    fn check_ssh_trust(&self) -> Result<(), TunnelError> {
        let Self::SshTrust {
            version,
            user_ca_p256_public,
            host_ca_p256_public,
            host_certificate,
        } = self
        else {
            return Ok(());
        };
        ssh_trust(
            *version,
            user_ca_p256_public,
            host_ca_p256_public,
            host_certificate.as_deref(),
        )
    }
}

fn ssh_trust(
    version: u64,
    user_cas: &[String],
    host_cas: &[String],
    certificate: Option<&str>,
) -> Result<(), TunnelError> {
    if version == 0 {
        return Err(invalid("confiance SSH de version 0"));
    }
    authorities("user_ca_p256_public", user_cas, MAX_USER_CAS)?;
    authorities("host_ca_p256_public", host_cas, MAX_HOST_CAS)?;
    if let Some(certificate) = certificate {
        host_certificate(certificate)?;
    }
    Ok(())
}

/// 1 to `max` distinct P-256 points.
fn authorities(field: &str, cas: &[String], max: usize) -> Result<(), TunnelError> {
    if cas.is_empty() || cas.len() > max {
        return Err(invalid(format!("{field} : 1 à {max} autorités attendues")));
    }
    let mut seen = std::collections::HashSet::new();
    for ca in cas {
        if !seen.insert(p256_point(field, ca)?) {
            return Err(invalid(format!("{field} : autorité en double")));
        }
    }
    Ok(())
}

/// A control message type, decoded and checked the same way on both sides.
pub trait Message: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Checks every value.
    ///
    /// # Errors
    ///
    /// See the implementations.
    fn validate(&self) -> Result<(), TunnelError>;
    /// Largest frame accepted for this message (policy pushes are larger).
    fn max_len(&self) -> usize;
    /// The [`MESSAGES_VERSION`] that brought this message, or the most
    /// recent of the fields it carries.
    fn since(&self) -> u16;
    /// The first message of this side, whose unknown fields are ignored:
    /// its `type` and its fields.
    const OPENING: (&'static str, &'static [&'static str]);
    /// A ping.
    fn ping(seq: u64) -> Self;
    /// A pong.
    fn pong(seq: u64) -> Self;
    /// The sequence number if this is a ping.
    fn as_ping(&self) -> Option<u64>;
    /// The sequence number if this is a pong.
    fn as_pong(&self) -> Option<u64>;
}

impl Message for AgentMessage {
    const OPENING: (&'static str, &'static [&'static str]) = (
        "hello",
        &[
            "type",
            "protocol",
            "agent_version",
            "gateway_group",
            "config_fingerprint",
            "term",
            "messages",
        ],
    );
    // No wildcard: a new message chooses its version.
    fn since(&self) -> u16 {
        match self {
            Self::Hello { .. }
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::SessionRequest { .. }
            | Self::SessionClosed { .. }
            | Self::ReportsLost { .. }
            | Self::Renew { .. }
            | Self::SshHostKey { .. }
            | Self::SshGrantRequest { .. }
            | Self::RdpListenerKey { .. } => 0,
            Self::VaultRequest { .. } => 2,
            Self::AssertionRequest { .. } => ASSERTIONS_SINCE,
            Self::ProbeReport { .. } => PROBES_SINCE,
            Self::UpdateStatus { .. } | Self::UpdateFetch { .. } | Self::UpdateProgress { .. } => {
                UPDATES_SINCE
            }
        }
    }
    fn validate(&self) -> Result<(), TunnelError> {
        Self::validate(self)
    }
    fn max_len(&self) -> usize {
        MAX_MESSAGE
    }
    fn ping(seq: u64) -> Self {
        Self::Ping { seq }
    }
    fn pong(seq: u64) -> Self {
        Self::Pong { seq }
    }
    fn as_ping(&self) -> Option<u64> {
        match self {
            Self::Ping { seq } => Some(*seq),
            _ => None,
        }
    }
    fn as_pong(&self) -> Option<u64> {
        match self {
            Self::Pong { seq } => Some(*seq),
            _ => None,
        }
    }
}

impl Message for CoreMessage {
    const OPENING: (&'static str, &'static [&'static str]) = (
        "hello_ack",
        &[
            "type",
            "protocol",
            "core_version",
            "heartbeat_secs",
            "term",
            "messages",
        ],
    );
    // No wildcard: a new message chooses its version.
    fn since(&self) -> u16 {
        match self {
            Self::KeySet { hybrid_keys, .. } if !hybrid_keys.is_empty() => HYBRID_GRANTS_SINCE,
            Self::SessionParams {
                vault_grant: Some(_),
                ..
            } => HYBRID_GRANTS_SINCE,
            Self::SessionCut { .. } | Self::SessionMessage { .. } => SUPERVISION_SINCE,
            Self::SessionObserved { .. } => OBSERVATION_SINCE,
            Self::AssertionAnswer { .. } => ASSERTIONS_SINCE,
            Self::TargetProbe { .. } => PROBES_SINCE,
            Self::Policy { policy, .. } if policy.own_host => OWN_HOST_SINCE,
            Self::UpdateOffer { .. } | Self::UpdateChunk { .. } => UPDATES_SINCE,
            // Its recent fields answer those of the hello.
            Self::HelloAck { .. }
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::Policy { .. }
            | Self::KeySet { .. }
            | Self::SessionParams { vault: false, .. }
            | Self::SessionRefused { .. }
            | Self::Certificate { .. }
            | Self::Shutdown { .. }
            | Self::SshTrust { .. }
            | Self::SshGrant { .. }
            | Self::LoginRevoked { .. }
            | Self::RdpDirectGrant { .. }
            | Self::RdpListenerCertificate { .. }
            | Self::SessionDeadline { .. }
            | Self::ReportAck { .. }
            | Self::Notice { .. } => 0,
            Self::SessionParams {
                vault: true,
                protocol: SessionProtocol::Web,
                ..
            } => 3,
            Self::SessionParams { vault: true, .. } | Self::VaultAnswer { .. } => 2,
        }
    }
    fn validate(&self) -> Result<(), TunnelError> {
        Self::validate(self)
    }
    fn max_len(&self) -> usize {
        match self {
            Self::Policy { .. } => MAX_POLICY_MESSAGE,
            _ => MAX_MESSAGE,
        }
    }
    fn ping(seq: u64) -> Self {
        Self::Ping { seq }
    }
    fn pong(seq: u64) -> Self {
        Self::Pong { seq }
    }
    fn as_ping(&self) -> Option<u64> {
        match self {
            Self::Ping { seq } => Some(*seq),
            _ => None,
        }
    }
    fn as_pong(&self) -> Option<u64> {
        match self {
            Self::Pong { seq } => Some(*seq),
            _ => None,
        }
    }
}

/// Largest frame read from the network, whatever the type.
pub const MAX_FRAME: usize = MAX_POLICY_MESSAGE;

/// Decodes and checks one frame payload (without the length prefix).
///
/// # Errors
///
/// [`TunnelError::Protocol`] or [`TunnelError::Version`].
pub fn decode<M: Message>(payload: &[u8]) -> Result<M, TunnelError> {
    if payload.len() > MAX_FRAME {
        return Err(invalid("message trop long"));
    }
    let message: M =
        serde_json::from_slice(payload).map_err(|e| invalid(format!("JSON refusé : {e}")))?;
    if payload.len() > message.max_len() {
        return Err(invalid("message trop long pour son type"));
    }
    message.validate()?;
    Ok(message)
}

/// Decodes the first message of a peer, as [`decode`], but ignores the
/// fields of the opening message that this build does not know: a more
/// recent peer has not learnt our version yet. Any other message stays
/// strict.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_opening<M: Message>(payload: &[u8]) -> Result<M, TunnelError> {
    let (name, known) = M::OPENING;
    let refused = |e: serde_json::Error| invalid(format!("JSON refusé : {e}"));
    if payload.len() > MAX_MESSAGE {
        return Err(invalid("message trop long"));
    }
    let mut fields: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(payload).map_err(refused)?;
    let opening = fields.get("type").and_then(|t| t.as_str()) == Some(name);
    if !opening || fields.keys().all(|k| known.contains(&k.as_str())) {
        return decode(payload);
    }
    fields.retain(|k, _| known.contains(&k.as_str()));
    let message: M = serde_json::from_value(fields.into()).map_err(refused)?;
    message.validate()?;
    Ok(message)
}

/// Encodes one frame: 4-byte big-endian length, then the JSON payload.
///
/// # Errors
///
/// [`TunnelError::Protocol`] if the message is too long for its type.
pub fn encode<M: Message>(message: &M) -> Result<Vec<u8>, TunnelError> {
    let payload = serde_json::to_vec(message).map_err(|e| invalid(e.to_string()))?;
    if payload.len() > message.max_len() {
        return Err(invalid("message trop long pour son type"));
    }
    let len = u32::try_from(payload.len()).map_err(|_| invalid("message trop long"))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

#[cfg(test)]
mod tests;
