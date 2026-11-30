//! A simulated KDC (feature `testing`): it issues the keytab of a service
//! and the tokens a browser would send after obtaining a ticket, with
//! every field under the test's control. Never in a release binary.

use ostena_common::secret::SecretBytes;
use ostena_crypto::kerberos::{self, AES256_CTS_HMAC_SHA384_192, KerberosKey};

use crate::KerberosError;
use crate::der::{GENERAL_STRING, OCTET_STRING, SEQUENCE, app, constructed, ctx, tlv};
use crate::der::{write_integer, write_time};
use crate::keytab::{Keytab, KeytabEntry};
use crate::messages::{
    self, ApReq, EncryptedData, EncryptionKey, MUTUAL_REQUIRED, PrincipalName, Ticket, write_flags,
};
use crate::spnego::{self, KRB5_OID, MS_KRB5_OID, NTLM_OID};

/// The test KDC of one realm and one service principal.
pub struct TestKdc {
    /// The realm.
    pub realm: String,
    /// The service principal's components.
    pub service: Vec<String>,
    /// The version of the service key.
    pub kvno: u32,
    key: KerberosKey,
}

/// How a token looks.
#[derive(Debug, Clone)]
pub struct TokenRequest {
    /// The client's components.
    pub client: Vec<String>,
    /// The client's realm.
    pub client_realm: String,
    /// Ticket times.
    pub authtime: u64,
    /// `starttime`, if any.
    pub starttime: Option<u64>,
    /// `endtime`.
    pub endtime: u64,
    /// Authenticator time.
    pub ctime: u64,
    /// Ticket flags.
    pub flags: u32,
    /// Mutual authentication asked (GSS flag).
    pub mutual: bool,
    /// SPNEGO mechanisms, in order; empty for a bare Kerberos token.
    pub mechs: Vec<&'static [u8]>,
    /// Type of the session key: a key of that type when it is offered,
    /// otherwise (RC4, DES) a key of type 20 written under that number.
    pub session_etype: i32,
    /// Type written for the ticket's encryption, if not the service key's
    /// (a ticket of a type the keytab does not hold).
    pub ticket_etype: Option<i32>,
    /// The GSS checksum is present.
    pub checksum: bool,
    /// The `kvno` written in the ticket.
    pub kvno: Option<u32>,
    /// The service named by the ticket, if not the KDC's.
    pub service: Option<Vec<String>>,
}

impl TokenRequest {
    /// A valid token for `client@realm` at `now`, through SPNEGO with the
    /// standard Kerberos mechanism, mutual authentication asked.
    pub fn new(client: &str, realm: &str, now: u64) -> Self {
        Self {
            client: vec![client.to_owned()],
            client_realm: realm.to_owned(),
            authtime: now - 60,
            starttime: None,
            endtime: now + 36_000,
            ctime: now,
            flags: 0x4081_0000,
            mutual: true,
            mechs: vec![KRB5_OID],
            session_etype: AES256_CTS_HMAC_SHA384_192,
            ticket_etype: None,
            checksum: true,
            kvno: None,
            service: None,
        }
    }

    /// The same through the legacy mechanism of Windows clients.
    #[must_use]
    pub fn windows(mut self) -> Self {
        self.mechs = vec![MS_KRB5_OID, KRB5_OID];
        self
    }
}

fn name(components: &[String]) -> PrincipalName {
    PrincipalName {
        name_type: 1,
        components: components.to_vec(),
    }
}

impl TestKdc {
    /// A KDC for `service@realm` with a fresh key of version 2, of type
    /// `aes256-cts-hmac-sha384-192`.
    ///
    /// # Panics
    ///
    /// If the system random generator fails.
    pub fn new(realm: &str, service: &[&str]) -> Self {
        Self::with_etype(realm, service, AES256_CTS_HMAC_SHA384_192)
    }

    /// The same with a service key of type `etype` (17, 18 or 20).
    ///
    /// # Panics
    ///
    /// If `etype` is not offered or the system random generator fails.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn with_etype(realm: &str, service: &[&str], etype: i32) -> Self {
        Self {
            realm: realm.to_owned(),
            service: service.iter().map(|s| (*s).to_owned()).collect(),
            kvno: 2,
            key: KerberosKey::generate(etype).expect("offered type"),
        }
    }

    /// The keytab file of the service.
    pub fn keytab_file(&self) -> SecretBytes {
        // SECRET-EXPOSURE: the test key is copied into the keytab entry.
        #[expect(clippy::disallowed_methods)]
        let key = SecretBytes::from(self.key.bytes().expose_secret().to_vec());
        Keytab::encode(&[KeytabEntry {
            components: self.service.clone(),
            realm: self.realm.clone(),
            kvno: self.kvno,
            etype: self.key.etype(),
            key,
        }])
    }

    /// The parsed keytab of the service.
    ///
    /// # Panics
    ///
    /// Never: the file is well formed.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn keytab(&self) -> Keytab {
        Keytab::parse(&self.keytab_file()).expect("keytab")
    }

    /// The token of `r` and its session key.
    ///
    /// # Panics
    ///
    /// If the system random generator fails.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn token(&self, r: &TokenRequest) -> (Vec<u8>, KerberosKey) {
        let session = KerberosKey::generate(if kerberos::is_supported(r.session_etype) {
            r.session_etype
        } else {
            AES256_CTS_HMAC_SHA384_192
        })
        .expect("random key");
        // SECRET-EXPOSURE: the session key is written into the test ticket.
        #[expect(clippy::disallowed_methods)]
        let session_bytes = session.bytes().expose_secret().to_vec();
        let cname = name(&r.client);
        let mut fields = vec![
            tlv(ctx(0), &write_flags(r.flags)),
            tlv(
                ctx(1),
                &EncryptionKey::encode(r.session_etype, &session_bytes),
            ),
            tlv(ctx(2), &tlv(GENERAL_STRING, r.client_realm.as_bytes())),
            tlv(ctx(3), &cname.encode()),
            tlv(
                ctx(4),
                &constructed(
                    SEQUENCE,
                    &[
                        &tlv(ctx(0), &write_integer(1)),
                        &tlv(ctx(1), &tlv(OCTET_STRING, b"")),
                    ],
                ),
            ),
            tlv(ctx(5), &write_time(r.authtime)),
        ];
        if let Some(start) = r.starttime {
            fields.push(tlv(ctx(6), &write_time(start)));
        }
        fields.push(tlv(ctx(7), &write_time(r.endtime)));
        let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        let enc_ticket = tlv(app(3), &constructed(SEQUENCE, &fields));
        let ticket_cipher = self
            .key
            .encrypt(messages::usage::TICKET, &enc_ticket)
            .expect("encrypt");

        let mut auth = vec![
            tlv(ctx(0), &write_integer(5)),
            tlv(ctx(1), &tlv(GENERAL_STRING, r.client_realm.as_bytes())),
            tlv(ctx(2), &cname.encode()),
        ];
        if r.checksum {
            let mut value = vec![0u8; 24];
            value[..4].copy_from_slice(&16u32.to_le_bytes());
            let flags: u32 = if r.mutual { 0x02 | 0x20 } else { 0x20 };
            value[20..].copy_from_slice(&flags.to_le_bytes());
            auth.push(tlv(
                ctx(3),
                &constructed(
                    SEQUENCE,
                    &[
                        &tlv(ctx(0), &write_integer(0x8003)),
                        &tlv(ctx(1), &tlv(OCTET_STRING, &value)),
                    ],
                ),
            ));
        }
        auth.push(tlv(ctx(4), &write_integer(123_456)));
        auth.push(tlv(ctx(5), &write_time(r.ctime)));
        let auth: Vec<&[u8]> = auth.iter().map(Vec::as_slice).collect();
        let authenticator = tlv(app(2), &constructed(SEQUENCE, &auth));
        let auth_cipher = session
            .encrypt(messages::usage::AUTHENTICATOR, &authenticator)
            .expect("encrypt");

        let ap_req = ApReq {
            options: if r.mutual { MUTUAL_REQUIRED } else { 0 },
            ticket: Ticket {
                realm: self.realm.clone(),
                sname: name(r.service.as_ref().unwrap_or(&self.service)),
                enc_part: EncryptedData {
                    etype: r.ticket_etype.unwrap_or(self.key.etype()),
                    kvno: r.kvno.or(Some(self.kvno)),
                    cipher: &ticket_cipher,
                },
            },
            authenticator: EncryptedData {
                etype: r.session_etype,
                kvno: None,
                cipher: &auth_cipher,
            },
        }
        .encode();
        let token = match r.mechs.first() {
            None => spnego::krb5_ap_req_token(KRB5_OID, &ap_req),
            Some(_) => {
                spnego::neg_token_init(&r.mechs, &spnego::krb5_ap_req_token(KRB5_OID, &ap_req))
            }
        };
        (token, session)
    }
}

/// A raw NTLM negotiate message.
pub fn ntlm_token() -> Vec<u8> {
    let mut t = b"NTLMSSP\0".to_vec();
    t.extend_from_slice(&[1, 0, 0, 0, 0x07, 0x82, 0x08, 0xA2]);
    t.extend_from_slice(&[0; 16]);
    t
}

/// A SPNEGO token offering NTLM first, then Kerberos.
pub fn spnego_ntlm_first() -> Vec<u8> {
    spnego::neg_token_init(&[NTLM_OID, KRB5_OID], &ntlm_token())
}

/// Opens the `AP-REP` of an answer under `session`: its `ctime` and
/// `cusec`.
///
/// # Errors
///
/// [`KerberosError`] if the answer has no `AP-REP` or it does not open.
pub fn open_response(token: &[u8], session: &KerberosKey) -> Result<(u64, u32), KerberosError> {
    let rep = spnego::response_ap_rep(token)?.ok_or(KerberosError::Malformed("sans AP-REP"))?;
    let enc = messages::parse_ap_rep(rep)?;
    let part = session
        .decrypt(messages::usage::AP_REP, enc.cipher)
        .map_err(|_| KerberosError::Integrity)?;
    // SECRET-EXPOSURE: the test reads back the answer it opened.
    #[expect(clippy::disallowed_methods)]
    messages::parse_enc_ap_rep_part(part.expose_secret())
}
