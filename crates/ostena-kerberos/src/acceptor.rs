//! The acceptor of one realm: checks an `AP-REQ` as RFC 4120 § 3.2.3 asks,
//! with the keys of the service principal from its keytab.
//!
//! In order: the ticket names this realm and this service; its key type is
//! admitted (`aes256-cts-hmac-sha384-192`, and the SHA-1 types of RFC 3962
//! unless the realm requires SHA-2; never RC4 or DES) and the keytab has
//! the key of its version; the ticket opens
//! (usage 2) and is valid (start and end, within the clock skew, flag
//! `invalid` clear); its session key is of an admitted type; the
//! authenticator opens (usage 11), names the client of the ticket, is
//! within the skew and carries the GSS checksum (type `0x8003`); it was
//! never seen (replay cache); the client realm is admitted and the client
//! is a user (one component). Mutual authentication, when asked, is
//! answered with an `AP-REP` (usage 12).

use std::collections::HashMap;
use std::sync::Mutex;

use ostena_crypto::kerberos::{self, KerberosKey};

use crate::KerberosError;
use crate::keytab::Keytab;
use crate::messages::{
    ApReq, Authenticator, EncTicketPart, EncryptedData, MUTUAL_REQUIRED, TICKET_INVALID, ap_rep,
    enc_ap_rep_part, usage,
};
use crate::spnego::{self, InitialToken};

type Result<T> = std::result::Result<T, KerberosError>;

/// Default clock skew, seconds (RFC 4120 § 1.6).
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;
/// Authenticators kept against replay, at most.
pub const MAX_REPLAY_ENTRIES: usize = 65_536;
/// Type of the GSS-API checksum of an authenticator (RFC 4121 § 4.1.1).
const GSS_CHECKSUM: i32 = 0x8003;
/// `GSS_C_MUTUAL_FLAG`.
const GSS_MUTUAL: u32 = 0x02;

/// What an acceptor serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptorConfig {
    /// The realm of the service (`CORP.EXAMPLE`).
    pub realm: String,
    /// The components of the service principal (`HTTP`,
    /// `bastion.corp.example`).
    pub service: Vec<String>,
    /// The realms whose clients are admitted (the service realm, and
    /// trusted realms if listed).
    pub client_realms: Vec<String>,
    /// Clock skew tolerated, seconds.
    pub max_skew_secs: u64,
    /// Refuse the SHA-1 types of RFC 3962 (`aes256-cts-hmac-sha1-96`,
    /// `aes128-cts-hmac-sha1-96`): RFC 8009 only, for the ticket and the
    /// session key. Without it they are admitted, a deviation of ADR-0009
    /// that [`Accepted`] names for the records.
    pub require_sha2: bool,
}

/// An accepted token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The client's name, its only component, as the KDC wrote it.
    pub client: String,
    /// The client's realm.
    pub client_realm: String,
    /// End of the ticket.
    pub ticket_end: u64,
    /// Encryption type of the ticket (service key).
    pub ticket_etype: i32,
    /// Encryption type of the session key (authenticator, `AP-REP`).
    pub session_etype: i32,
    /// The answer token (`WWW-Authenticate: Negotiate …`), if any.
    pub response: Option<Vec<u8>>,
}

struct ReplayCache {
    seen: HashMap<[u8; 32], u64>,
    next_sweep: u64,
}

/// The acceptor of one realm. Implements neither `Clone` nor `Debug`
/// beyond its public settings: it holds keys.
pub struct Acceptor {
    config: AcceptorConfig,
    keys: Vec<(u32, KerberosKey)>,
    replay: Mutex<ReplayCache>,
}

impl std::fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acceptor")
            .field("config", &self.config)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl Acceptor {
    /// The acceptor of `config`, with the keys of its service principal
    /// in `keytab` (offered types only).
    ///
    /// # Errors
    ///
    /// [`KerberosError::Keytab`] if the keytab has no such key.
    pub fn new(config: AcceptorConfig, keytab: Keytab) -> Result<Self> {
        let mut keys = Vec::new();
        for entry in keytab.entries {
            if entry.realm == config.realm
                && entry.components == config.service
                && admits(&config, entry.etype)
            {
                let key = KerberosKey::new(entry.etype, entry.key)
                    .map_err(|_| KerberosError::Keytab("clé de longueur invalide".into()))?;
                keys.push((entry.kvno, key));
            }
        }
        if keys.is_empty() {
            return Err(KerberosError::Keytab(format!(
                "aucune clé d'un type admis ({}) pour {}@{}",
                if config.require_sha2 {
                    "aes256-cts-hmac-sha384-192"
                } else {
                    "aes256-cts-hmac-sha384-192, aes256-cts-hmac-sha1-96 ou \
                     aes128-cts-hmac-sha1-96"
                },
                config.service.join("/"),
                config.realm
            )));
        }
        // The preferred type first (RFC 8009, then AES-256, AES-128).
        keys.sort_by_key(|(_, k)| std::cmp::Reverse(kerberos::preference(k.etype())));
        Ok(Self {
            config,
            keys,
            replay: Mutex::new(ReplayCache {
                seen: HashMap::new(),
                next_sweep: 0,
            }),
        })
    }

    /// Its settings.
    pub fn config(&self) -> &AcceptorConfig {
        &self.config
    }

    /// The types of the keys kept from the keytab, preferred first, without
    /// repetition (for the start-up log).
    pub fn etypes(&self) -> Vec<i32> {
        let mut etypes: Vec<i32> = self.keys.iter().map(|(_, k)| k.etype()).collect();
        etypes.dedup();
        etypes
    }

    /// Whether the ticket of `ap_req` is for this acceptor.
    pub fn serves(&self, ap_req: &ApReq<'_>) -> bool {
        ap_req.ticket.realm == self.config.realm
            && ap_req.ticket.sname.components == self.config.service
    }

    fn key(&self, data: &EncryptedData<'_>) -> Result<&KerberosKey> {
        self.keys
            .iter()
            .filter(|(_, k)| k.etype() == data.etype)
            .filter(|(v, _)| data.kvno.is_none_or(|kvno| kvno == *v))
            .max_by_key(|(v, _)| *v)
            .map(|(_, k)| k)
            .ok_or(KerberosError::Etype)
    }

    /// Checks `ap_req` (of the initial token `token`) at `now`.
    ///
    /// # Errors
    ///
    /// The [`KerberosError`] of the first check that fails.
    pub fn accept(
        &self,
        token: &InitialToken<'_>,
        ap_req: &ApReq<'_>,
        now: u64,
    ) -> Result<Accepted> {
        if !self.serves(ap_req) {
            return Err(KerberosError::UnknownService);
        }
        let skew = self.config.max_skew_secs;
        // The ticket.
        let enc = &ap_req.ticket.enc_part;
        let service_key = self.key(enc)?;
        let opened = service_key
            .decrypt(usage::TICKET, enc.cipher)
            .map_err(|_| KerberosError::Integrity)?;
        // SECRET-EXPOSURE: the decrypted ticket is parsed in place; its
        // session key is copied into its own secret.
        #[expect(clippy::disallowed_methods)]
        let ticket = EncTicketPart::parse(opened.expose_secret())?;
        if ticket.flags & TICKET_INVALID != 0 {
            return Err(KerberosError::Time("ticket marqué invalide"));
        }
        let start = ticket.starttime.unwrap_or(ticket.authtime);
        if start > now.saturating_add(skew) {
            return Err(KerberosError::Time("ticket pas encore valide"));
        }
        if now > ticket.endtime.saturating_add(skew) {
            return Err(KerberosError::Time("ticket expiré"));
        }
        if !admits(&self.config, ticket.key.etype) || ap_req.authenticator.etype != ticket.key.etype
        {
            return Err(KerberosError::Etype);
        }
        let session = KerberosKey::new(ticket.key.etype, ticket.key.value)
            .map_err(|_| KerberosError::Etype)?;
        // The authenticator.
        let opened = session
            .decrypt(usage::AUTHENTICATOR, ap_req.authenticator.cipher)
            .map_err(|_| KerberosError::Integrity)?;
        // SECRET-EXPOSURE: the decrypted authenticator is parsed in place.
        #[expect(clippy::disallowed_methods)]
        let auth = Authenticator::parse(opened.expose_secret())?;
        if auth.crealm != ticket.crealm || auth.cname.components != ticket.cname.components {
            return Err(KerberosError::Client(
                "l'authentifiant ne nomme pas le client du ticket",
            ));
        }
        if auth.ctime.abs_diff(now) > skew {
            return Err(KerberosError::Time("horloge du client hors tolérance"));
        }
        let gss_flags = match &auth.cksum {
            Some(c) if c.ctype == GSS_CHECKSUM && c.value.len() >= 24 => {
                let lgth = u32::from_le_bytes([c.value[0], c.value[1], c.value[2], c.value[3]]);
                if lgth != 16 {
                    return Err(KerberosError::Malformed("somme GSS invalide"));
                }
                u32::from_le_bytes([c.value[20], c.value[21], c.value[22], c.value[23]])
            }
            _ => return Err(KerberosError::Malformed("somme GSS absente")),
        };
        if !self.config.client_realms.contains(&ticket.crealm) {
            return Err(KerberosError::Client("royaume du client non admis"));
        }
        let [client] = ticket.cname.components.as_slice() else {
            return Err(KerberosError::Client("le client n'est pas un utilisateur"));
        };
        self.remember(ap_req.authenticator.cipher, now)?;
        let mutual = gss_flags & GSS_MUTUAL != 0 || ap_req.options & MUTUAL_REQUIRED != 0;
        let answer = if mutual {
            let seq = u32::from_be_bytes(
                ostena_crypto::rand::array::<4>().map_err(|_| KerberosError::Busy)?,
            ) & 0x3FFF_FFFF;
            let part = enc_ap_rep_part(auth.ctime, auth.cusec, seq);
            let cipher = session
                .encrypt(usage::AP_REP, &part)
                .map_err(|_| KerberosError::Busy)?;
            Some(ap_rep(&EncryptedData {
                etype: session.etype(),
                kvno: None,
                cipher: &cipher,
            }))
        } else {
            None
        };
        Ok(Accepted {
            client: client.clone(),
            client_realm: ticket.crealm,
            ticket_end: ticket.endtime,
            ticket_etype: service_key.etype(),
            session_etype: session.etype(),
            response: spnego::accept_completed(token.spnego_mech, answer.as_deref()),
        })
    }

    /// Records an authenticator; refuses one already seen.
    fn remember(&self, cipher: &[u8], now: u64) -> Result<()> {
        let digest = ostena_crypto::sha256::digest(cipher);
        let mut cache = self.replay.lock().map_err(|_| KerberosError::Busy)?;
        if now >= cache.next_sweep || cache.seen.len() >= MAX_REPLAY_ENTRIES {
            cache.seen.retain(|_, until| *until > now);
            cache.next_sweep = now.saturating_add(self.config.max_skew_secs.max(1));
        }
        if cache.seen.contains_key(&digest) {
            return Err(KerberosError::Replay);
        }
        if cache.seen.len() >= MAX_REPLAY_ENTRIES {
            return Err(KerberosError::Busy);
        }
        // Kept while its ctime can still be within the skew.
        let until = now.saturating_add(self.config.max_skew_secs.saturating_mul(2));
        cache.seen.insert(digest, until);
        Ok(())
    }
}

/// Whether a key of type `etype` is admitted by `config`: RFC 8009
/// always, the SHA-1 types of RFC 3962 unless SHA-2 is required, nothing
/// else (RC4, DES).
fn admits(config: &AcceptorConfig, etype: i32) -> bool {
    kerberos::is_supported(etype) && !(config.require_sha2 && kerberos::is_sha1(etype))
}

/// Parses `token` and accepts it with the acceptor of its ticket among
/// `acceptors`: its index and the result.
///
/// # Errors
///
/// [`KerberosError`]: [`KerberosError::UnknownService`] if no acceptor
/// serves the ticket.
pub fn accept(acceptors: &[Acceptor], token: &[u8], now: u64) -> Result<(usize, Accepted)> {
    let initial = spnego::parse_initial(token)?;
    let ap_req = ApReq::parse(initial.ap_req)?;
    let (i, acceptor) = acceptors
        .iter()
        .enumerate()
        .find(|(_, a)| a.serves(&ap_req))
        .ok_or(KerberosError::UnknownService)?;
    acceptor.accept(&initial, &ap_req, now).map(|a| (i, a))
}
