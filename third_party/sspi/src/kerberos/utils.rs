use std::io::Write;

use picky_krb::constants::key_usages::{ACCEPTOR_SIGN, INITIATOR_SIGN};
use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
use picky_krb::gss_api::MicToken;
use serde::Serialize;

use crate::kerberos::encryption_params::EncryptionParams;
use crate::{Error, ErrorKind, Result, Secret};

pub(super) fn serialize_message<T: ?Sized + Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    // 4 bytes: length of the message
    data.write_all(&[0, 0, 0, 0])?;

    picky_asn1_der::to_writer(v, &mut data)?;

    let len = u32::try_from(data.len())? - 4;
    data[0..4].copy_from_slice(&len.to_be_bytes());

    Ok(data)
}

pub(crate) fn validate_mic_token(
    is_client: bool,
    expected_seq_number: u64,
    raw_token: &[u8],
    params: &EncryptionParams,
    mech_types: &[u8],
) -> Result<()> {
    let key_usage = if is_client { ACCEPTOR_SIGN } else { INITIATOR_SIGN };

    let token = MicToken::decode(raw_token)?;
    let token_flags = token.flags;

    // OSTENA PATCH (third_party/sspi/OSTENA-PATCH.md): a Windows acceptor
    // signs its SPNEGO mechListMIC with sequence number 0, not with the
    // seq-number of its AP-REP. The checksum below is still verified with
    // the sub-session key; only that sequence value is admitted besides
    // the expected one, from the acceptor.
    if token.seq_num != expected_seq_number && !(is_client && token.seq_num == 0) {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!(
                "invalid MIC token sequence number: expected {expected_seq_number} but got {}",
                token.seq_num
            ),
        ));
    }

    // [Flags Field](https://datatracker.ietf.org/doc/html/rfc4121#section-4.2.2):
    //
    // The meanings of bits in this field (the least significant bit is bit
    // 0) are as follows:
    //        Bit    Name             Description
    //       --------------------------------------------------------------
    //        0   SentByAcceptor   When set, this flag indicates the sender
    //                             is the context acceptor.  When not set,
    //                             it indicates the sender is the context
    //                             initiator.
    if token_flags & 0b01 != u8::from(is_client) {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "invalid MIC token SentByAcceptor flag",
        ));
    }
    //        1   Sealed           When set in Wrap tokens, this flag
    //                             indicates confidentiality is provided
    //                             for.  It SHALL NOT be set in MIC tokens.
    if token_flags & 0b10 == 0b10 {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "the Sealed flag has not to be set in the MIC token",
        ));
    }

    let payload = [mech_types, token.header().as_slice()].concat();

    // The sub-session key is always preferred over the session key.
    let key = if let Some(key) = params.sub_session_key.as_ref() {
        key
    } else if let Some(key) = params.session_key.as_ref() {
        key
    } else {
        return Err(Error::new(ErrorKind::DecryptFailure, "unable to obtain decryption key"));
    };

    let checksum = checksum_sha_aes(
        key.as_ref(),
        key_usage,
        &payload,
        &params
            .active_key_aes_size()
            .or_else(|| params.aes_size())
            .unwrap_or(AesSize::Aes256),
    )?;

    if checksum != token.checksum {
        return Err(Error::new(ErrorKind::MessageAltered, "bad checksum of the mic token"));
    }

    Ok(())
}

pub(crate) fn generate_mic_token(
    is_client: bool,
    seq_number: u64,
    mut payload: Vec<u8>,
    session_key: &Secret<Vec<u8>>,
    aes_size: &AesSize,
) -> Result<Vec<u8>> {
    let (mic_token, key_usage) = if is_client {
        (MicToken::with_initiator_flags(), INITIATOR_SIGN)
    } else {
        (MicToken::with_acceptor_flags(), ACCEPTOR_SIGN)
    };

    let mut mic_token = mic_token.with_seq_number(seq_number);

    payload.extend_from_slice(&mic_token.header());

    mic_token.set_checksum(checksum_sha_aes(session_key.as_ref(), key_usage, &payload, aes_size)?);

    let mut mic_token_raw = Vec::new();
    mic_token.encode(&mut mic_token_raw)?;

    Ok(mic_token_raw)
}

// OSTENA PATCH (third_party/sspi/OSTENA-PATCH.md): regression tests for the
// mechListMIC of a Windows Server 2022 acceptor, signed with sequence 0.
#[cfg(test)]
mod ostena_patch_tests {
    use super::*;

    /// The seq-number announced in the AP-REP during the laboratory run.
    const AP_REP_SEQ: u64 = 1_549_677_521;
    const MECH_TYPES: &[u8] = &[
        0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x06, 0x0b, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03,
    ];

    fn sub_session_key() -> Secret<Vec<u8>> {
        Secret::new((0u8..32).collect())
    }

    fn client_params() -> EncryptionParams {
        let mut params = EncryptionParams::default_for_client();
        params.sub_session_key = Some(sub_session_key());
        params
    }

    fn acceptor_mic(seq: u64) -> Vec<u8> {
        generate_mic_token(false, seq, MECH_TYPES.to_vec(), &sub_session_key(), &AesSize::Aes256).unwrap()
    }

    #[test]
    fn windows_acceptor_mic_with_sequence_zero_is_accepted() {
        validate_mic_token(true, AP_REP_SEQ, &acceptor_mic(0), &client_params(), MECH_TYPES).unwrap();
    }

    #[test]
    fn acceptor_mic_with_the_expected_sequence_is_accepted() {
        validate_mic_token(
            true,
            AP_REP_SEQ,
            &acceptor_mic(AP_REP_SEQ),
            &client_params(),
            MECH_TYPES,
        )
        .unwrap();
    }

    #[test]
    fn acceptor_mic_with_another_sequence_is_refused() {
        let err = validate_mic_token(true, AP_REP_SEQ, &acceptor_mic(7), &client_params(), MECH_TYPES).unwrap_err();
        assert_eq!(err.error_type, ErrorKind::InvalidToken);
    }

    #[test]
    fn sequence_zero_still_needs_a_valid_checksum() {
        let mut params = client_params();
        params.sub_session_key = Some(Secret::new(vec![0x55; 32]));
        let err = validate_mic_token(true, AP_REP_SEQ, &acceptor_mic(0), &params, MECH_TYPES).unwrap_err();
        assert_eq!(err.error_type, ErrorKind::MessageAltered);
    }

    #[test]
    fn sequence_zero_is_not_admitted_from_an_initiator() {
        let initiator_mic =
            generate_mic_token(true, 0, MECH_TYPES.to_vec(), &sub_session_key(), &AesSize::Aes256).unwrap();
        let err = validate_mic_token(false, AP_REP_SEQ, &initiator_mic, &client_params(), MECH_TYPES).unwrap_err();
        assert_eq!(err.error_type, ErrorKind::InvalidToken);
    }
}
