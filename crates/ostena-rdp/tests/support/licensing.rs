//! The licensing of the test target ([MS-RDPELE] 1.3.3): a licence
//! request, then what a licence server makes the host answer. The hashes
//! of the protocol (MD5, SHA-1, RC4) are written here because no crate of
//! the tests may call them; the connector checks what they produce.

#![allow(
    clippy::many_single_char_names,
    reason = "the names of the specifications of the hashes"
)]

use std::borrow::Cow;

use ironrdp_core::{Decode as _, ReadCursor, encode_vec};
use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
use ironrdp_pdu::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};
use ironrdp_pdu::rdp::server_license::cert::{
    CertificateType, ProprietaryCertificate, RsaPublicKey,
};
use ironrdp_pdu::rdp::server_license::{
    BlobHeader, ClientNewLicenseRequest, LicenseEncryptionData, LicenseErrorCode, LicenseHeader,
    LicenseInformation, LicensePdu, LicensingErrorMessage, LicensingStateTransition, PreambleFlags,
    PreambleType, PreambleVersion, ProductInfo, Scope, ServerCertificate, ServerLicenseRequest,
    ServerPlatformChallenge, ServerUpgradeLicense,
};
use ironrdp_pdu::x224::X224;

use super::{IO_CHANNEL, Stream, err};

/// What the server does with the licence the client presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presented {
    /// Takes it: `STATUS_VALID_CLIENT`.
    Accept,
    /// Challenges the client, then issues [`LicenseServer::issues`].
    Renew,
    /// `ERR_INVALID_CLIENT`.
    Refuse,
    /// Closes the connection.
    Close,
    /// Answers nothing.
    Hang,
}

/// A target that asks for a licence.
#[derive(Debug, Clone, Copy)]
pub struct LicenseServer {
    /// For a client with a licence.
    pub presented: Presented,
    /// The licence issued to a client without one; `None`: no licence
    /// server, `ERR_NO_LICENSE_SERVER`. Empty: a licence cut after its scope,
    /// on which `ironrdp-pdu` panics.
    pub issues: Option<&'static [u8]>,
}

/// What the client showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseAsked {
    /// The licence presented; `None` for a request of a new one.
    pub license: Option<Vec<u8>>,
    /// The hardware identifier.
    pub hardware_id: String,
}

fn header(kind: PreambleType, body: usize) -> LicenseHeader {
    LicenseHeader {
        security_header: BasicSecurityHeader {
            flags: BasicSecurityHeaderFlags::LICENSE_PKT,
        },
        preamble_message_type: kind,
        preamble_flags: PreambleFlags::empty(),
        preamble_version: PreambleVersion::V3,
        preamble_message_size: u16::try_from(body + 4).unwrap(),
    }
}

fn request() -> ServerLicenseRequest {
    ServerLicenseRequest {
        license_header: header(PreambleType::LicenseRequest, 0),
        server_random: vec![0x33; 32],
        product_info: ProductInfo {
            version: 0x000a_0000,
            company_name: "Microsoft Corporation".into(),
            product_id: "A02".into(),
        },
        server_certificate: Some(ServerCertificate {
            issued_permanently: true,
            certificate: CertificateType::Proprietary(ProprietaryCertificate {
                // Exponent 1 (as the connector reads these bytes): the
                // premaster secret arrives as it is.
                public_key: RsaPublicKey {
                    public_exponent: 0x0100_0000,
                    modulus: vec![0xff; 64],
                },
                signature: vec![0; 72],
            }),
        }),
        scope_list: vec![Scope("microsoft.com".into())],
    }
}

/// Sends `pdu` on the I/O channel.
fn send(stream: &mut Stream, pdu: &LicensePdu) -> Result<(), String> {
    let pdu = X224(McsMessage::SendDataIndication(SendDataIndication {
        initiator_id: 1002,
        channel_id: IO_CHANNEL,
        user_data: Cow::Owned(encode_vec(pdu).unwrap()),
    }));
    stream
        .write_all(&encode_vec(&pdu).unwrap())
        .map_err(|e| err("licence", e))
}

fn read(stream: &mut Stream) -> Result<Vec<u8>, String> {
    let frame = stream.read_frame().map_err(|e| err("licence", e))?;
    match ironrdp_core::decode::<X224<McsMessage<'_>>>(&frame) {
        Ok(X224(McsMessage::SendDataRequest(data))) => Ok(data.user_data.into_owned()),
        other => Err(format!("licence: {other:?}")),
    }
}

/// The keys of the exchange, computed as the client does from the same
/// secrets.
fn keys(
    request: &ServerLicenseRequest,
    random: &[u8],
    encrypted_premaster: &[u8],
) -> LicenseEncryptionData {
    let mut premaster = encrypted_premaster.to_vec();
    premaster.resize(48, 0);
    ClientNewLicenseRequest::from_server_license_request(request, random, &premaster, "", "")
        .unwrap()
        .1
}

/// The fields of a Client License Info (2.2.2.3), which `ironrdp-pdu` does
/// not decode.
fn license_info(data: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut src = ReadCursor::new(&data[16..]);
    let random = src.read_slice(32).to_vec();
    let mut blob = || {
        let header = BlobHeader::decode(&mut src).unwrap();
        src.read_slice(header.length).to_vec()
    };
    (random, blob(), blob(), blob())
}

/// Plays the licensing. True when the client is served without anything
/// more: otherwise `STATUS_VALID_CLIENT` is still to be sent.
pub(super) fn serve(
    stream: &mut Stream,
    server: LicenseServer,
    asked: &mut Option<LicenseAsked>,
) -> Result<bool, String> {
    let request = request();
    send(stream, &LicensePdu::ServerLicenseRequest(self::request()))?;
    let answer = read(stream)?;
    let refuse = |stream: &mut Stream, error_code| {
        send(
            stream,
            &LicensePdu::LicensingErrorMessage(LicensingErrorMessage {
                license_header: header(PreambleType::ErrorAlert, 12),
                error_code,
                state_transition: LicensingStateTransition::TotalAbort,
                error_info: Vec::new(),
            }),
        )?;
        let _ = stream.read_frame();
        Err(format!("{error_code:?} (scénario)"))
    };
    let (keys, kind) = if answer[4] == 0x12 {
        let (random, premaster, license, hardware) = license_info(&answer);
        let keys = keys(&request, &random, &premaster);
        let hardware: Vec<String> = rc4(&keys.license_key, &hardware)[4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| format!("{:X}", u32::from_le_bytes(*w)))
            .collect();
        *asked = Some(LicenseAsked {
            license: Some(license),
            hardware_id: hardware.join("-"),
        });
        match server.presented {
            Presented::Accept => return Ok(false),
            Presented::Renew => {}
            Presented::Refuse => return refuse(stream, LicenseErrorCode::InvalidClient),
            Presented::Close => return Err("connexion fermée (scénario)".into()),
            Presented::Hang => {
                let _ = stream.read_frame();
                return Err("sans réponse (scénario)".into());
            }
        }
        (keys, PreambleType::UpgradeLicense)
    } else {
        let Ok(LicensePdu::ClientNewLicenseRequest(new)) = ironrdp_core::decode(&answer) else {
            return Err("demande de licence attendue".into());
        };
        *asked = Some(LicenseAsked {
            license: None,
            hardware_id: new.client_machine_name,
        });
        let keys = keys(
            &request,
            &new.client_random,
            &new.encrypted_premaster_secret,
        );
        (keys, PreambleType::NewLicense)
    };
    let Some(blob) = server.issues else {
        return refuse(stream, LicenseErrorCode::NoLicenseServer);
    };
    let challenge = b"TEST\0";
    send(
        stream,
        &LicensePdu::ServerPlatformChallenge(ServerPlatformChallenge {
            license_header: header(PreambleType::PlatformChallenge, 8 + challenge.len() + 16),
            encrypted_platform_challenge: rc4(&keys.license_key, challenge),
            mac_data: mac(&keys.mac_salt_key, challenge),
        }),
    )?;
    read(stream)?;
    let mut info = encode_vec(&LicenseInformation {
        version: 0x000a_0000,
        scope: "microsoft.com".into(),
        company_name: "Microsoft Corporation".into(),
        product_id: "A02".into(),
        license_info: blob.to_vec(),
    })
    .unwrap();
    if blob.is_empty() {
        info.truncate(4 + 4 + 14);
    }
    send(
        stream,
        &LicensePdu::ServerUpgradeLicense(ServerUpgradeLicense {
            license_header: header(kind, 4 + info.len() + 16),
            encrypted_license_info: rc4(&keys.license_key, &info),
            mac_data: mac(&keys.mac_salt_key, &info),
        }),
    )?;
    Ok(true)
}

/// The MAC of the protocol (5.1.6).
fn mac(salt: &[u8], data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).unwrap().to_le_bytes();
    let inner = sha1(&[salt, &[0x36; 40], &len, data].concat());
    md5(&[salt, &[0x5c; 48], &inner].concat()).to_vec()
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0;
    for i in 0..256 {
        j = (j + usize::from(s[i]) + usize::from(key[i % key.len()])) % 256;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0, 0);
    data.iter()
        .map(|b| {
            i = (i + 1) % 256;
            j = (j + usize::from(s[i])) % 256;
            s.swap(i, j);
            b ^ s[(usize::from(s[i]) + usize::from(s[j])) % 256]
        })
        .collect()
}

/// The message padded to 64-byte blocks, its length at the end.
fn padded(data: &[u8], length: [u8; 8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.push(0x80);
    while out.len() % 64 != 56 {
        out.push(0);
    }
    out.extend_from_slice(&length);
    out
}

fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    let bits = (data.len() as u64 * 8).to_le_bytes();
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in padded(data, bits).as_chunks::<64>().0 {
        let word = |i: usize| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss,
                reason = "the constants of RFC 1321"
            )]
            let k = (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32;
            let sum = a.wrapping_add(f).wrapping_add(k).wrapping_add(word(g));
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i / 16][i % 4]));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 16];
    for (o, s) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        o.copy_from_slice(&s.to_le_bytes());
    }
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let bits = (data.len() as u64 * 8).to_be_bytes();
    let mut state = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in padded(data, bits).as_chunks::<64>().0 {
        let mut w: Vec<u32> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_be_bytes(*b))
            .collect();
        for i in 16..80 {
            w.push((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1));
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, w) in w.into_iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 20];
    for (o, s) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        o.copy_from_slice(&s.to_be_bytes());
    }
    out
}
