//! CredSSP on the server side of the direct door (ADR-0028 section 2),
//! driven by the agent on `sspi::credssp::CredSspServer`.
//!
//! - SPNEGO restricted to NTLM (`!kerberos,ntlm`): the NTLM answer of the
//!   client is checked against the **pending direct grant** of the pair
//!   `account#target` named in the `AUTHENTICATE` message
//!   ([`PendingGrants`]); a pair without a pending grant is refused before
//!   any check. A client that has no Kerberos ticket to offer sends NTLM
//!   bare, without the SPNEGO wrapping (`mstsc`, FreeRDP): the form of its
//!   first token chooses the one of the whole exchange.
//! - CredSSP version 6 required from the client (`RDP-E027`).
//! - `pubKeyAuth` binds the public key of the listener certificate to the
//!   exchange ([MS-CSSP]): a relay of the TLS fails here.
//! - The client then sends its password in `TSCredentials`: it must be the
//!   same pair and the same grant, compared in constant time; the pending
//!   grant is withdrawn on the spot (used once, whatever comes next). An
//!   empty `TSCredentials` (Restricted Admin) is refused (`RDP-E031`).
//!
//! The NTLM answer only proves the knowledge of the grant; the full
//! verification of the grant (signature, audience, life, jti, binding)
//! comes after, by the caller. MD4, HMAC-MD5 and RC4 of NTLM are the
//! accepted deviation of 2026-12-07 (ADR-0009), confined to this crate on
//! the Windows agent.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ostena_common::secret::SecretString;
use sspi::credssp::{
    CredSspServer, CredentialsProxy, NStatusCode, ServerMode, ServerState, TsRequest,
};
use sspi::generator::GeneratorState;
use sspi::ntlm::NtlmConfig;
use sspi::{AuthIdentity, NegotiateConfig, Username};

use super::login::{self, DirectLogin};
use super::pending::PendingGrants;
use crate::credssp::{MAX_TS_REQUEST, MIN_CREDSSP_VERSION, carries_ntlm, ts_request_size};
use crate::error::RdpError;
use crate::transport::{Transport, read_pdu};

/// Rounds of the exchange before giving up (NTLM takes 3).
const MAX_ROUNDS: usize = 6;
/// The version of CredSSP the server answers with ([MS-CSSP]).
const TS_REQUEST_VERSION: u32 = 6;
/// Workstation name of the server in NTLM.
const SERVER_NAME: &str = "OSTENA";

/// What the exchange proved.
pub struct Proved {
    /// The pair named by the client.
    pub login: DirectLogin,
    /// The grant received in `TSCredentials`, equal to the pending one,
    /// now withdrawn from the table.
    pub grant: SecretString,
    /// Round trips with the client.
    pub rounds: u32,
}

impl std::fmt::Debug for Proved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proved")
            .field("login", &self.login)
            .field("rounds", &self.rounds)
            .finish_non_exhaustive()
    }
}

/// What the NTLM lookup saw: the pair, or why it was refused.
#[derive(Default)]
struct Seen {
    login: Option<DirectLogin>,
    refusal: Option<RdpError>,
}

/// The source of the NTLM passwords: the pending direct grants.
struct GrantProxy {
    pending: Arc<PendingGrants>,
    now: Instant,
    seen: Arc<Mutex<Seen>>,
}

impl GrantProxy {
    fn record(&self, f: impl FnOnce(&mut Seen)) {
        f(&mut self.seen.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

impl CredentialsProxy for GrantProxy {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
        let login = match login::parse(username.inner(), None) {
            Ok(login) => login,
            Err(e) => {
                self.record(|s| s.refusal = Some(e));
                return Err(io::Error::other("nom refusé"));
            }
        };
        let Some(grant) = self.pending.peek(&login.key(), self.now) else {
            self.record(|s| {
                s.refusal = Some(RdpError::NativeAuth(
                    "aucun grant direct en attente pour ce compte et cette cible".into(),
                ));
            });
            return Err(io::Error::other("aucun grant en attente"));
        };
        self.record(|s| s.login = Some(login));
        // SECRET-EXPOSURE: handed to sspi, in its own Secret, to check the
        // NTLM answer.
        #[expect(clippy::disallowed_methods)]
        let password = grant.secret().expose_secret().to_owned();
        Ok(AuthIdentity {
            username: username.clone(),
            password: sspi::Secret::new(password),
        })
    }

    /// SPNEGO takes its candidates when the exchange starts, before the
    /// client names itself: the grants pending at that time, each under
    /// its `account#target`. Only the one the client names is used.
    fn auth_data(&mut self) -> io::Result<Vec<AuthIdentity>> {
        Ok(self
            .pending
            .snapshot(self.now)
            .into_iter()
            .filter_map(|(key, grant)| {
                let username = Username::parse(&format!("{}#{}", key.account, key.target)).ok()?;
                // SECRET-EXPOSURE: handed to sspi, in its own Secret.
                #[expect(clippy::disallowed_methods)]
                let password = grant.secret().expose_secret().to_owned();
                Some(AuthIdentity {
                    username,
                    password: sspi::Secret::new(password),
                })
            })
            .collect())
    }
}

/// The signature of every NTLM message ([MS-NLMP] 2.2.1).
const NTLMSSP: &[u8] = b"NTLMSSP\0";
/// `NTLMSSP_NEGOTIATE_UNICODE`.
const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
/// Longest user or domain name read from an `AUTHENTICATE_MESSAGE`, in
/// bytes.
const MAX_NAME_BYTES: usize = 1024;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// One payload field of an NTLM message (`Len`, `MaxLen`, `BufferOffset`).
fn field(message: &[u8], at: usize, unicode: bool) -> Option<String> {
    let len = usize::from(le16(message, at)?);
    let offset = usize::try_from(le32(message, at + 4)?).ok()?;
    if len > MAX_NAME_BYTES {
        return None;
    }
    let bytes = message.get(offset..offset.checked_add(len)?)?;
    if unicode {
        if len % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16(&units).ok()
    } else {
        bytes
            .is_ascii()
            .then(|| String::from_utf8_lossy(bytes).into_owned())
    }
}

/// The user name and domain of an NTLM `AUTHENTICATE_MESSAGE` ([MS-NLMP]
/// 2.2.1.3), raw or inside SPNEGO; `None` for another message or a
/// malformed one.
pub fn ntlm_user(token: &[u8]) -> Option<(String, String)> {
    let start = token.windows(NTLMSSP.len()).position(|w| w == NTLMSSP)?;
    let message = token.get(start..)?;
    if le32(message, 8)? != 3 {
        return None;
    }
    let flags = le32(message, 60)?;
    let unicode = flags & NEGOTIATE_UNICODE != 0;
    let domain = field(message, 28, unicode)?;
    let user = field(message, 36, unicode)?;
    Some((user, domain))
}

/// Checks the name of an `AUTHENTICATE_MESSAGE` before NTLM runs: a name
/// that is not `account#target` (`RDP-E028`) or a pair without a pending
/// grant (`RDP-E029`) stops the exchange there.
fn check_named(token: &[u8], pending: &PendingGrants, now: Instant) -> Result<(), RdpError> {
    let Some((user, domain)) = ntlm_user(token) else {
        return Ok(());
    };
    let login = login::parse(&user, Some(&domain))?;
    if pending.peek(&login.key(), now).is_none() {
        return Err(RdpError::NativeAuth(
            "aucun grant direct en attente pour ce compte et cette cible".into(),
        ));
    }
    Ok(())
}

/// DER of the NTLMSSP mechanism OID (1.3.6.1.4.1.311.2.2.10).
const NTLM_OID: [u8; 12] = [
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];

/// Replays, without panic, the decoding of a SPNEGO `NegTokenInit` that
/// sspi performs while its negotiation is in its initial state, and tells
/// whether that state stays initial after the token.
///
/// sspi 0.23 decodes that token as `ApplicationTag0<GssApiNegInit>`:
/// picky-krb 0.12.4 reads one TLV of any tag, sets its tag to `SEQUENCE`,
/// and decodes the content with an `unwrap` (`gss_api.rs`). A TLV that
/// reads but whose content is not a `NegTokenInit` would panic the agent;
/// it is refused here as a malformed exchange (`RDP-E012`), with the same
/// decoder, before sspi sees it.
///
/// sspi leaves the initial state after the token, unless NTLM (the only
/// mechanism of the server) is the first one of the client and the token
/// carries no `mechToken`: the next token is then decoded as a
/// `NegTokenInit` again (`Ok(true)`).
fn check_neg_init(token: &[u8]) -> Result<bool, RdpError> {
    const SEQUENCE: u8 = 0x30;
    let malformed = |e: picky_asn1_der::Asn1DerError| {
        RdpError::Protocol(format!("NegTokenInit SPNEGO du client : {e:?}"))
    };
    let picky_asn1_der::Asn1RawDer(mut raw) =
        picky_asn1_der::from_bytes(token).map_err(malformed)?;
    if let Some(first) = raw.first_mut() {
        *first = SEQUENCE;
    }
    let init: picky_krb::gss_api::GssApiNegInit =
        picky_asn1_der::from_bytes(&raw).map_err(malformed)?;
    let init = init.neg_token_init.0;
    if init.mech_token.0.is_some() {
        return Ok(false);
    }
    let ntlm_first = match init.mech_types.0.as_ref().and_then(|m| m.0.0.first()) {
        Some(first) => picky_asn1_der::to_vec(first).map_err(malformed)? == NTLM_OID,
        None => false,
    };
    Ok(ntlm_first)
}

/// The checks of a SPNEGO token of the client before sspi sees it: while
/// sspi is in its initial state (`initial`), the token must decode as a
/// `NegTokenInit` ([`check_neg_init`]); an `AUTHENTICATE_MESSAGE` must name
/// a pending pair ([`check_named`]).
fn check_token(
    token: &[u8],
    initial: &mut bool,
    pending: &PendingGrants,
    now: Instant,
) -> Result<(), RdpError> {
    if *initial {
        *initial = check_neg_init(token)?;
    }
    check_named(token, pending, now)
}

/// Whether the first token of a client is an NTLM message without SPNEGO
/// around it.
fn is_bare_ntlm(token: Option<&[u8]>) -> bool {
    token.is_some_and(|t| t.starts_with(NTLMSSP))
}

/// How sspi reads the exchange: NTLM either way, `bare` or inside SPNEGO.
fn server_mode(bare: bool) -> ServerMode {
    if bare {
        return ServerMode::Ntlm(NtlmConfig::new(SERVER_NAME.to_owned()));
    }
    ServerMode::Negotiate(NegotiateConfig {
        protocol_config: Box::new(NtlmConfig::new(SERVER_NAME.to_owned())),
        package_list: Some("!kerberos,ntlm".to_owned()),
        client_computer_name: SERVER_NAME.to_owned(),
    })
}

/// Checks a `TSRequest` of the client before sspi sees it.
fn check_request(request: &TsRequest) -> Result<(), RdpError> {
    if request.version < MIN_CREDSSP_VERSION {
        return Err(RdpError::NativeRefused(format!(
            "CredSSP version {} du client : la version 6 est exigée",
            request.version
        )));
    }
    if request.error_code.is_some() {
        return Err(RdpError::NativeAuth(
            "le client a abandonné l'échange CredSSP".into(),
        ));
    }
    Ok(())
}

async fn send(transport: &mut Transport, request: &TsRequest) -> Result<(), RdpError> {
    let mut bytes = Vec::new();
    request
        .encode_ts_request(&mut bytes)
        .map_err(|e| RdpError::Protocol(format!("TSRequest : {e}")))?;
    transport.write_all(&bytes).await
}

/// Runs CredSSP over the TLS of `transport`, binding `public_key` (the
/// `subjectPublicKey` of the listener certificate), against the grants of
/// `pending` at `now`.
///
/// # Errors
///
/// `RDP-E027` CredSSP older than 6, `RDP-E028` user name, `RDP-E029` no
/// pending grant, wrong NTLM answer or other `TSCredentials`, `RDP-E031`
/// Restricted Admin, `RDP-E012` malformed exchange.
pub async fn authenticate(
    transport: &mut Transport,
    pending: &Arc<PendingGrants>,
    public_key: Vec<u8>,
    now: Instant,
) -> Result<Proved, RdpError> {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let proxy = GrantProxy {
        pending: pending.clone(),
        now,
        seen: seen.clone(),
    };
    let mut start = Some((public_key, proxy));
    let mut server = None;
    let take_refusal = |fallback: RdpError| {
        seen.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refusal
            .take()
            .unwrap_or(fallback)
    };
    let mut rounds = 0u32;
    let mut ntlm = false;
    let mut initial = false;
    for _ in 0..MAX_ROUNDS {
        let bytes = read_pdu(transport, MAX_TS_REQUEST, ts_request_size).await?;
        let request = TsRequest::from_buffer(&bytes)
            .map_err(|e| RdpError::Protocol(format!("TSRequest du client : {e}")))?;
        check_request(&request)?;
        if let Some((public_key, proxy)) = start.take() {
            let bare = is_bare_ntlm(request.nego_tokens.as_deref());
            initial = !bare;
            server = Some(
                CredSspServer::new(public_key, proxy, server_mode(bare))
                    .map_err(|e| RdpError::Protocol(format!("CredSSP : {}", e.description)))?,
            );
        }
        let Some(server) = server.as_mut() else {
            return Err(RdpError::Protocol("CredSSP sans serveur".into()));
        };
        if let Some(token) = request.nego_tokens.as_deref() {
            ntlm |= carries_ntlm(token);
            if let Err(refusal) = check_token(token, &mut initial, pending, now) {
                // A refused logon, as Windows reports it, without running
                // NTLM.
                let answer = TsRequest {
                    version: request.version.min(TS_REQUEST_VERSION),
                    error_code: Some(NStatusCode::LOGON_FAILURE),
                    ..TsRequest::default()
                };
                let _ = send(transport, &answer).await;
                return Err(refusal);
            }
        }
        rounds += 1;
        let result = match server.process(request).start() {
            GeneratorState::Completed(result) => result,
            GeneratorState::Suspended(_) => {
                return Err(RdpError::Protocol(
                    "CredSSP serveur : requête réseau inattendue".into(),
                ));
            }
        };
        match result {
            Ok(ServerState::ReplyNeeded(answer)) => send(transport, &answer).await?,
            Ok(ServerState::Finished(identity)) => {
                if !ntlm {
                    return Err(RdpError::NativeAuth("échange sans NTLM".into()));
                }
                return delegated(pending, &seen, &identity, now, rounds);
            }
            Err(error) => {
                let refusal = take_refusal(RdpError::NativeAuth(format!(
                    "échange refusé ({:?})",
                    error.error.error_type
                )));
                if let Some(mut answer) = error.ts_request.map(|t| *t) {
                    // A refused logon, as Windows reports it.
                    answer.error_code = Some(NStatusCode::LOGON_FAILURE);
                    answer.nego_tokens = None;
                    answer.pub_key_auth = None;
                    let _ = send(transport, &answer).await;
                }
                return Err(refusal);
            }
        }
    }
    Err(RdpError::Protocol("échange CredSSP sans fin".into()))
}

/// Checks the `TSCredentials` of the client against the pair and the grant
/// that NTLM proved, and withdraws the grant.
fn delegated(
    pending: &PendingGrants,
    seen: &Mutex<Seen>,
    identity: &AuthIdentity,
    now: Instant,
    rounds: u32,
) -> Result<Proved, RdpError> {
    let proved = seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .login
        .take()
        .ok_or_else(|| RdpError::NativeAuth("aucun compte prouvé par NTLM".into()))?;
    let password = SecretString::from(identity.password.as_ref().clone());
    // SECRET-EXPOSURE: only the emptiness is read.
    #[expect(clippy::disallowed_methods)]
    let empty_password = password.expose_secret().is_empty();
    if identity.username.inner().is_empty() || empty_password {
        // Restricted Admin and Remote Credential Guard send no password.
        return Err(RdpError::NativeMode(
            "aucun mot de passe délégué (Restricted Admin ou Remote Credential Guard)".into(),
        ));
    }
    let login = login::parse(identity.username.inner(), None)?;
    if login.key() != proved.key() {
        return Err(RdpError::NativeAuth(
            "TSCredentials nomme un autre compte ou une autre cible que NTLM".into(),
        ));
    }
    if !pending.take_matching(&proved.key(), &password, now) {
        return Err(RdpError::NativeAuth(
            "TSCredentials ne porte pas le grant en attente".into(),
        ));
    }
    Ok(Proved {
        login: proved,
        grant: password,
        rounds,
    })
}

/// CredSSP on arbitrary `TSRequest`s (fuzz target `rdp_server_credssp`).
#[doc(hidden)]
pub fn fuzz_exchange(data: &[u8]) {
    let now = Instant::now();
    let _ = ntlm_user(data);
    let pending = Arc::new(PendingGrants::new());
    if let Ok(login) = login::parse("CORP\\admin#srv01", None) {
        let _ = pending.push(
            login.key(),
            SecretString::from("grant".to_owned()),
            std::time::Duration::from_secs(60),
            now,
        );
    }
    let proxy = GrantProxy {
        pending: pending.clone(),
        now,
        seen: Arc::default(),
    };
    // An uncompressed P-256 point stands for the listener key.
    let mut key = vec![4u8; 65];
    key[1] = 0x6b;
    let mut start = Some((key, proxy));
    let mut server = None;
    let mut rest = data;
    let mut initial = false;
    for _ in 0..MAX_ROUNDS {
        let Ok(Some(size)) = ts_request_size(rest) else {
            return;
        };
        let Some(bytes) = rest.get(..size) else {
            return;
        };
        rest = &rest[size..];
        let Ok(request) = TsRequest::from_buffer(bytes) else {
            return;
        };
        if check_request(&request).is_err() {
            return;
        }
        if let Some((key, proxy)) = start.take() {
            let bare = is_bare_ntlm(request.nego_tokens.as_deref());
            initial = !bare;
            server = CredSspServer::new(key, proxy, server_mode(bare)).ok();
        }
        let Some(server) = server.as_mut() else {
            return;
        };
        if let Some(token) = request.nego_tokens.as_deref()
            && check_token(token, &mut initial, &pending, now).is_err()
        {
            return;
        }
        match server.process(request).start() {
            GeneratorState::Completed(Ok(ServerState::ReplyNeeded(_))) => {}
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    /// An `AUTHENTICATE_MESSAGE` naming `user` in `domain` (Unicode).
    pub(super) fn authenticate_message(domain: &str, user: &str) -> Vec<u8> {
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let (domain, user) = (utf16(domain), utf16(user));
        let mut m = Vec::new();
        m.extend_from_slice(NTLMSSP);
        m.extend_from_slice(&3u32.to_le_bytes());
        let base = 64u32;
        let fields = [
            (0u16, base),
            (0, base),
            (u16::try_from(domain.len()).unwrap(), base),
            (
                u16::try_from(user.len()).unwrap(),
                base + u32::try_from(domain.len()).unwrap(),
            ),
            (0, base),
            (0, base),
        ];
        for (len, offset) in fields {
            m.extend_from_slice(&len.to_le_bytes());
            m.extend_from_slice(&len.to_le_bytes());
            m.extend_from_slice(&offset.to_le_bytes());
        }
        m.extend_from_slice(&NEGOTIATE_UNICODE.to_le_bytes());
        m.extend_from_slice(&domain);
        m.extend_from_slice(&user);
        m
    }

    #[test]
    fn names_of_authenticate_messages() {
        let mut token = vec![0xa1, 0x82, 0x01, 0x00];
        token.extend(authenticate_message("CORP", "admin#srv01"));
        assert_eq!(
            ntlm_user(&token),
            Some(("admin#srv01".into(), "CORP".into()))
        );
        // A NEGOTIATE message (type 1), garbage, a field beyond the end.
        let mut negotiate = NTLMSSP.to_vec();
        negotiate.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(ntlm_user(&negotiate), None);
        assert_eq!(ntlm_user(b"garbage"), None);
        let mut cut = authenticate_message("CORP", "admin#srv01");
        cut.truncate(70);
        assert_eq!(ntlm_user(&cut), None);
        let pending = PendingGrants::new();
        let now = Instant::now();
        assert_eq!(
            check_named(&authenticate_message("CORP", "admin"), &pending, now)
                .unwrap_err()
                .code(),
            "RDP-E028"
        );
        assert_eq!(
            check_named(&authenticate_message("CORP", "admin#srv01"), &pending, now)
                .unwrap_err()
                .code(),
            "RDP-E029"
        );
        assert!(check_named(b"no ntlm here", &pending, now).is_ok());
    }

    /// A SPNEGO `NegTokenInit` offering NTLM only.
    const NEG_TOKEN_INIT: [u8; 30] = [
        0x60, 0x1c, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x12, 0x30, 0x10, 0xa0,
        0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
    ];

    /// The same, with an empty `mechToken`.
    const WITH_MECH_TOKEN: [u8; 34] = [
        0x60, 0x20, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x16, 0x30, 0x14, 0xa0,
        0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
        0xa2, 0x02, 0x04, 0x00,
    ];

    /// Kerberos (1.2.840.113554.1.2.2), then NTLM, no `mechToken`.
    const KERBEROS_FIRST: [u8; 41] = [
        0x60, 0x27, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x1d, 0x30, 0x1b, 0xa0,
        0x19, 0x30, 0x17, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x06,
        0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
    ];

    #[test]
    fn a_first_token_that_is_not_a_neg_token_init_is_refused() {
        // NTLM first, no mechToken: sspi stays in its initial state.
        assert!(check_neg_init(&NEG_TOKEN_INIT).unwrap());
        // TLVs that read, whose content is not a NegTokenInit: sspi 0.23
        // with picky-krb 0.12.4 panicked on them.
        for token in [
            vec![0x60, 0x02, 0x05, 0x00],
            vec![0x04, 0x01, 0x00],
            vec![0x60, 0x00],
            vec![0x60, 0x03, 0x06, 0x01, 0x2b],
            NEG_TOKEN_INIT[..20].to_vec(),
            Vec::new(),
        ] {
            assert_eq!(check_neg_init(&token).unwrap_err().code(), "RDP-E012");
            let request = TsRequest {
                nego_tokens: Some(token),
                ..TsRequest::default()
            };
            let mut bytes = Vec::new();
            request.encode_ts_request(&mut bytes).unwrap();
            fuzz_exchange(&bytes);
        }
        let pending = PendingGrants::new();
        let now = Instant::now();
        let mut initial = true;
        assert!(check_token(&NEG_TOKEN_INIT, &mut initial, &pending, now).is_ok());
        assert!(initial);
        // The token sspi decodes next is a NegTokenInit again.
        assert_eq!(
            check_token(&[0xa1, 0x00], &mut initial, &pending, now)
                .unwrap_err()
                .code(),
            "RDP-E012"
        );
        // With a mechToken, sspi leaves its initial state: later tokens
        // (NegTokenResp) are no longer NegTokenInit.
        assert!(check_token(&WITH_MECH_TOKEN, &mut initial, &pending, now).is_ok());
        assert!(!initial);
        assert!(check_token(&[0xa1, 0x00], &mut initial, &pending, now).is_ok());
        // Kerberos first: sspi picks NTLM in second place, leaves its
        // initial state without using the token.
        assert!(!check_neg_init(&KERBEROS_FIRST).unwrap());
    }

    /// A `NEGOTIATE_MESSAGE` of version 2 ([MS-NLMP] 2.2.1.1), no domain
    /// nor workstation.
    fn negotiate_message() -> Vec<u8> {
        let mut m = NTLMSSP.to_vec();
        m.extend_from_slice(&1u32.to_le_bytes());
        m.extend_from_slice(&0xE208_8297_u32.to_le_bytes());
        m.extend_from_slice(&[0; 16]);
        m.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
        m
    }

    /// `mstsc` and `FreeRDP`, without a Kerberos ticket, send NTLM without
    /// SPNEGO around it: it is answered in the same form.
    #[tokio::test]
    async fn a_bare_ntlm_client_is_answered_in_the_same_form() {
        let token = negotiate_message();
        assert!(is_bare_ntlm(Some(&token)));
        assert!(!is_bare_ntlm(Some(&NEG_TOKEN_INIT)));
        assert!(!is_bare_ntlm(None));
        let proxy = GrantProxy {
            pending: Arc::new(PendingGrants::new()),
            now: Instant::now(),
            seen: Arc::default(),
        };
        let mut key = vec![4u8; 65];
        key[1] = 0x6b;
        let mut server = CredSspServer::new(key, proxy, server_mode(true)).unwrap();
        let request = TsRequest {
            nego_tokens: Some(token),
            ..TsRequest::default()
        };
        let GeneratorState::Completed(Ok(ServerState::ReplyNeeded(answer))) =
            server.process(request).start()
        else {
            panic!("CHALLENGE_MESSAGE expected");
        };
        let answer = answer.nego_tokens.unwrap();
        assert!(answer.starts_with(NTLMSSP));
        assert_eq!(le32(&answer, 8), Some(2));
    }

    proptest::proptest! {
        #[test]
        fn a_bare_ntlm_exchange_never_panics(
            first in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
            second in proptest::collection::vec(proptest::num::u8::ANY, 0..160),
            cut in proptest::num::u8::ANY,
        ) {
            let mut bytes = Vec::new();
            let mut opening = if cut.is_multiple_of(2) { negotiate_message() } else { NTLMSSP.to_vec() };
            opening.extend_from_slice(&first);
            let mut closing = authenticate_message("CORP", "admin#srv01");
            closing.extend_from_slice(&second);
            closing.truncate(usize::from(cut).max(8));
            for token in [opening, closing] {
                let request = TsRequest { nego_tokens: Some(token), ..TsRequest::default() };
                request.encode_ts_request(&mut bytes).unwrap();
            }
            fuzz_exchange(&bytes);
        }

        #[test]
        fn the_first_token_never_panics(token in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let _ = check_neg_init(&token);
            let mut retagged = token.clone();
            if let Some(first) = retagged.first_mut() {
                *first = 0x60;
            }
            let request = TsRequest {
                nego_tokens: Some(retagged),
                ..TsRequest::default()
            };
            let mut bytes = Vec::new();
            request.encode_ts_request(&mut bytes).unwrap();
            fuzz_exchange(&bytes);
        }
    }

    #[test]
    fn requests_older_than_version_6_are_refused() {
        let request = TsRequest {
            version: 5,
            ..TsRequest::default()
        };
        assert_eq!(check_request(&request).unwrap_err().code(), "RDP-E027");
        let request = TsRequest {
            error_code: Some(NStatusCode::LOGON_FAILURE),
            ..TsRequest::default()
        };
        assert_eq!(check_request(&request).unwrap_err().code(), "RDP-E029");
        assert!(check_request(&TsRequest::default()).is_ok());
    }

    #[test]
    fn the_proxy_knows_only_pending_pairs() {
        let pending = Arc::new(PendingGrants::new());
        let now = Instant::now();
        let login = login::parse("CORP\\admin#srv01", None).unwrap();
        pending
            .push(
                login.key(),
                SecretString::from("grant".to_owned()),
                std::time::Duration::from_secs(60),
                now,
            )
            .unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let mut proxy = GrantProxy {
            pending,
            now,
            seen: seen.clone(),
        };
        let user = Username::new("admin#srv01", Some("CORP")).unwrap();
        let identity = proxy.auth_data_by_user(&user).unwrap();
        assert_eq!(identity.password.as_ref(), "grant");
        assert_eq!(seen.lock().unwrap().login.as_ref().unwrap(), &login);
        let other = Username::new("admin#srv02", Some("CORP")).unwrap();
        assert!(proxy.auth_data_by_user(&other).is_err());
        assert_eq!(
            seen.lock().unwrap().refusal.take().unwrap().code(),
            "RDP-E029"
        );
        let bad = Username::new("admin", Some("CORP")).unwrap();
        assert!(proxy.auth_data_by_user(&bad).is_err());
        assert_eq!(
            seen.lock().unwrap().refusal.take().unwrap().code(),
            "RDP-E028"
        );
        let candidates = proxy.auth_data().unwrap();
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].username.eq_ignore_ascii_case(&user));
    }
}
