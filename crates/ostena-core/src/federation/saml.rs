//! SAML 2.0 (ADR-0047, section 4). The person chooses the account and the
//! grant is written as for `OpenID` Connect ([`Federation::pending`],
//! [`Federation::answer`]); what differs is here:
//!
//! 1. [`Federation::begin_saml`]: the request, by HTTP-Redirect or
//!    HTTP-POST, is checked and kept;
//! 2. [`Federation::respond`]: the answer decided is signed, once, for the
//!    browser of the person, which posts it to the application;
//! 3. [`Federation::saml_metadata`]: what an application is configured with.
//!
//! No server of an application calls anything here.

use std::net::SocketAddr;

use ostena_authn::saml::SamlError;
use ostena_authn::saml_provider::{self, Answer, Context, Entering, Received, Signing, Status};
use ostena_crypto::assertion::PublicKey;
use ostena_crypto::assertion_signer::AssertionSigner;
use ostena_crypto::pki::Validity;
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};

use super::flow::{Client, From, Kept, Read, Refused, attributes, expired, refused};
use super::{FedCode, Federation, FederationKeys, new_id};
use crate::audit;
use crate::error::CoreError;
use crate::store::{i64_of, unix_now, uuid};
use crate::web::session::SessionRecord;

/// The metadata document, which is also what the applications call Ostena
/// (`entityID`).
pub const SAML_METADATA_PATH: &str = "/api/v1/federation/saml/metadata";
/// The same for the applications admitted to RSA.
pub const SAML_METADATA_RSA_PATH: &str = "/api/v1/federation/saml/metadata-rsa";
/// Where the applications send the browser.
pub const SAML_SSO_PATH: &str = "/api/v1/federation/saml/sso";
/// How long an answer decided waits for its browser, seconds.
const RESPONSE_SECS: u64 = 60;
/// Life of the certificates of the signing keys, seconds: ten years. The
/// applications pin the key; many refuse a certificate out of its dates.
const CERTIFICATE_SECS: u64 = 3650 * 86_400;

/// The certificates of the signing keys, by `kid`.
#[derive(Debug, Clone, Default)]
pub struct Certificates(Vec<(String, Vec<u8>)>);

impl Certificates {
    /// The certificates of `keys`, made and kept at their first use: the
    /// applications configured with one must find it again.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`], [`CoreError::Database`].
    pub async fn load(pool: &PgPool, keys: &FederationKeys) -> Result<Self, CoreError> {
        let now = unix_now();
        let validity = Validity {
            not_before: now.saturating_sub(86_400),
            not_after: now + CERTIFICATE_SECS,
        };
        let mut out = Vec::new();
        for key in keys.all() {
            let made = key
                .certificate("Ostena federation", validity)
                .map_err(|e| CoreError::Keys(format!("certificat SAML : {e}")))?;
            sqlx::query!(
                "INSERT INTO federation_certificate (kid, certificate) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
                key.kid(),
                made,
            )
            .execute(pool)
            .await?;
            let kept = sqlx::query_scalar!(
                "SELECT certificate FROM federation_certificate WHERE kid = $1",
                key.kid(),
            )
            .fetch_one(pool)
            .await?;
            out.push((key.kid().to_owned(), kept));
        }
        Ok(Self(out))
    }

    fn of(&self, key: &AssertionSigner) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(kid, _)| kid == key.kid())
            .map(|(_, certificate)| certificate.as_slice())
    }
}

/// An answer that the browser posts to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    /// The address declared for the application.
    pub acs_url: String,
    /// Where it lives: it may send the browser there at once.
    pub start_url: String,
    /// The signed response.
    pub response: String,
    /// `RelayState`, as received.
    pub relay_state: Option<String>,
}

/// Where the browser goes with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Landing {
    /// To the portal.
    Portal(String),
    /// Back to the application, with a refusal of its protocol.
    Application(Posted),
}

/// An application of SAML 2.0.
pub(super) struct Application {
    pub(super) client: Client,
    entity_id: String,
    acs_url: String,
    start_url: String,
    /// `name=value`, as declared.
    attributes: Vec<String>,
}

/// What an application asked.
pub(super) struct Asked {
    pub(super) saml_id: String,
    pub(super) relay_state: Option<String>,
    /// Whether the answer must say « unspecified ».
    pub(super) unspecified: bool,
    /// When the person authenticated.
    pub(super) auth_time: u64,
}

fn document(e: &SamlError) -> Refused {
    refused(FedCode::Request, e.to_string())
}

/// An `ID` of a document: never a digit first (`xs:ID`).
fn document_id() -> Result<String, CoreError> {
    Ok(format!("_{}", new_id()?))
}

impl Federation {
    fn entity_id(&self) -> String {
        format!("{}{SAML_METADATA_PATH}", self.portal)
    }

    fn sso_url(&self) -> String {
        format!("{}{SAML_SSO_PATH}", self.portal)
    }

    fn signing(&self, rsa: bool) -> Result<Signing<'_>, Refused> {
        let signer = self
            .signer(rsa)
            .ok_or_else(|| refused(FedCode::NoRsaKey, FedCode::NoRsaKey.label()))?;
        let certificate = self
            .certificates
            .of(signer)
            .ok_or_else(|| CoreError::Keys("certificat SAML absent".into()))?;
        Ok(Signing {
            signer,
            certificate,
        })
    }

    /// The metadata for the applications that verify ECDSA, or those
    /// admitted to `rsa`; `None` without such a key.
    pub fn saml_metadata(&self, rsa: bool) -> Option<String> {
        self.signer(rsa)?;
        let certificates: Vec<&[u8]> = self
            .keys
            .all()
            .filter(|key| key.p256_public().is_none() == rsa)
            .filter_map(|key| self.certificates.of(key))
            .collect();
        Some(saml_provider::metadata(
            &self.entity_id(),
            &self.sso_url(),
            &certificates,
        ))
    }

    /// Checks the request received and says where the browser goes.
    ///
    /// # Errors
    ///
    /// [`Refused`]: unreadable, from an application unknown, unsigned where
    /// it must be; the browser then stays at Ostena.
    pub async fn begin_saml(
        &self,
        received: Result<Received, SamlError>,
        peer: SocketAddr,
    ) -> Result<Landing, Refused> {
        let from = From::Peer(peer);
        match self.read_saml(received, from).await? {
            Read::Back(posted) => Ok(Landing::Application(posted)),
            Read::Kept((app, request)) => {
                self.direct(&app.client, from)?;
                Ok(Landing::Portal(self.keep(&request, unix_now()).await?))
            }
        }
    }

    /// Checks the request received.
    pub(super) async fn read_saml(
        &self,
        received: Result<Received, SamlError>,
        from: From,
    ) -> Result<Read<(Application, Kept), Posted>, Refused> {
        let now = unix_now();
        let received = received.map_err(|e| document(&e))?;
        let issuer = received.issuer().map_err(|e| document(&e))?;
        let row = sqlx::query!(
            r#"SELECT c.id::text AS "id!", r.name, c.redirect_uris, c.start_url, c.rsa,
                      c.request_key, c.attributes, r.web_mode IS NOT NULL AS "by_agent!"
               FROM federation_client c JOIN resource r ON r.id = c.resource_id
               WHERE c.entity_id = $1 AND c.protocol = 'saml' AND c.removed_at IS NULL
                 AND r.disabled_at IS NULL"#,
            issuer,
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| refused(FedCode::UnknownClient, "entityID inconnu"))?;
        let app = Application {
            client: Client {
                id: uuid(&row.id)?,
                resource: row.name,
                rsa: row.rsa,
                by_agent: row.by_agent,
            },
            entity_id: issuer,
            acs_url: row.redirect_uris.into_iter().next().unwrap_or_default(),
            start_url: row.start_url,
            attributes: row.attributes,
        };
        let refuse = |code: FedCode, e: &SamlError| {
            let reason = e.to_string();
            self.refusal(Some(&app.client), code.as_str(), &reason, from);
            refused(code, reason)
        };
        if let Some(pem) = &row.request_key {
            let key = request_key(pem)?;
            received
                .verify(&key)
                .map_err(|e| refuse(FedCode::ClientProof, &e))?;
        }
        let request = received
            .request(&self.sso_url(), &app.acs_url, now)
            .map_err(|e| refuse(FedCode::Request, &e))?;
        // Said now rather than once the person has signed in.
        if let Err(e) = self.signing(app.client.rsa) {
            if let Refused::Federation(code, reason) = &e {
                self.refusal(Some(&app.client), code.as_str(), reason, from);
            }
            return Err(e);
        }
        let context = match request.outcome {
            Ok(context) => context,
            Err(status) => {
                // A silent renewal: the answer is always to ask the person.
                if status != Status::NoPassive {
                    let reason = format!("{status:?}");
                    self.refusal(Some(&app.client), FedCode::Request.as_str(), &reason, from);
                }
                return Ok(Read::Back(self.status(
                    &app,
                    &request.id,
                    received.relay_state().map(str::to_owned),
                    status,
                )?));
            }
        };
        let kept = Kept {
            client: app.client.id,
            redirect_uri: app.acs_url.clone(),
            state: received.relay_state().map(str::to_owned),
            nonce: None,
            challenge: None,
            max_age: request.force_authn.then_some(0),
            saml: Some((request.id, context == Context::Unspecified)),
        };
        Ok(Read::Kept((app, kept)))
    }

    fn status(
        &self,
        app: &Application,
        request: &str,
        relay_state: Option<String>,
        status: Status,
    ) -> Result<Posted, Refused> {
        let id = document_id()?;
        let response = saml_provider::status_response(
            &Answer {
                idp: &self.entity_id(),
                sp: &app.entity_id,
                acs_url: &app.acs_url,
                request,
                id: &id,
                now: unix_now(),
            },
            status,
            self.signing(app.client.rsa)?,
        )
        .map_err(|e| CoreError::Keys(format!("réponse SAML : {e}")))?;
        Ok(Posted {
            acs_url: app.acs_url.clone(),
            start_url: app.start_url.clone(),
            response,
            relay_state,
        })
    }

    /// Keeps, in `tx`, the answer decided for the request `id`; where the
    /// browser fetches it.
    pub(super) async fn decided(
        &self,
        tx: &mut audit::Tx<'_>,
        id: Uuid,
        decided: &Decided<'_>,
    ) -> Result<String, CoreError> {
        sqlx::query!(
            "INSERT INTO federation_response (id, client_id, login_session_id, session_id, saml_id,
                                              relay_state, unspecified, auth_time, expires_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7,
                     $8, $9)",
            id.to_string(),
            decided.client.to_string(),
            decided.by.login_session.to_string(),
            decided.session.map(|s| s.to_string()),
            decided.saml_id,
            decided.relay_state,
            decided.unspecified,
            i64_of(decided.by.authenticated_at),
            i64_of(unix_now() + RESPONSE_SECS),
        )
        .execute(&mut **tx)
        .await?;
        Ok(format!(
            "{}/api/v1/federation/requests/{id}/response",
            self.portal
        ))
    }

    /// The answer decided for the request `id`, once, for the person who
    /// gave it.
    ///
    /// # Errors
    ///
    /// [`Refused`].
    pub async fn respond(&self, by: &SessionRecord, id: Uuid) -> Result<Posted, Refused> {
        let now = unix_now();
        let r = sqlx::query!(
            r#"DELETE FROM federation_response p USING federation_client c, resource r
               WHERE p.id = $1::text::uuid AND p.login_session_id = $2::text::uuid
                 AND p.expires_at > $3 AND c.id = p.client_id AND c.removed_at IS NULL
                 AND r.id = c.resource_id
               RETURNING c.id::text AS "client!", r.name, c.rsa, c.entity_id AS "entity_id!",
                         c.redirect_uris, c.start_url, c.attributes, p.session_id::text AS session,
                         p.saml_id, p.relay_state, p.unspecified, p.auth_time"#,
            id.to_string(),
            by.login_session.to_string(),
            i64_of(now),
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(expired)?;
        let app = Application {
            client: Client {
                id: uuid(&r.client)?,
                resource: r.name,
                rsa: r.rsa,
                by_agent: false,
            },
            entity_id: r.entity_id,
            acs_url: r.redirect_uris.into_iter().next().unwrap_or_default(),
            start_url: r.start_url,
            attributes: r.attributes,
        };
        let Some(session) = r.session else {
            return self.status(&app, &r.saml_id, r.relay_state, Status::RequestDenied);
        };
        let asked = Asked {
            saml_id: r.saml_id,
            relay_state: r.relay_state,
            unspecified: r.unspecified,
            auth_time: u64::try_from(r.auth_time).unwrap_or(0),
        };
        let mut connection = self.pool.acquire().await?;
        self.asserted(&mut connection, app, asked, uuid(&session)?)
            .await
    }

    /// Signs the answer to what `app` asked, for the open `session`.
    pub(super) async fn asserted(
        &self,
        connection: &mut PgConnection,
        app: Application,
        asked: Asked,
        session: Uuid,
    ) -> Result<Posted, Refused> {
        let now = unix_now();
        let s = sqlx::query!(
            r#"SELECT f.sid::text AS "sid!", g.account, u.name, u.display_name, s.deadline_at AS "deadline_at!"
               FROM federation_session f
               JOIN access_session s ON s.id = f.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id
               WHERE f.session_id = $1::text::uuid AND s.closed_at IS NULL AND s.cut_at IS NULL
                 AND NOT s.deadline_refused AND s.deadline_at > $2"#,
            session.to_string(),
            i64_of(now),
        )
        .fetch_optional(connection)
        .await?
        .ok_or_else(expired)?;
        let (id, assertion) = (document_id()?, document_id()?);
        let given = attributes(&app.attributes, (&s.account, &s.name, &s.display_name));
        let response = saml_provider::assertion_response(
            &Answer {
                idp: &self.entity_id(),
                sp: &app.entity_id,
                acs_url: &app.acs_url,
                request: &asked.saml_id,
                id: &id,
                now,
            },
            &Entering {
                id: &assertion,
                account: &s.account,
                session_index: &s.sid,
                authenticated_at: asked.auth_time,
                ends_at: u64::try_from(s.deadline_at).unwrap_or(0),
                context: if asked.unspecified {
                    Context::Unspecified
                } else {
                    Context::PasswordProtected
                },
                attributes: &given,
            },
            self.signing(app.client.rsa)?,
        )
        .map_err(|e| CoreError::Keys(format!("réponse SAML : {e}")))?;
        Ok(Posted {
            acs_url: app.acs_url,
            start_url: app.start_url,
            response,
            relay_state: asked.relay_state,
        })
    }
}

/// An answer decided by a person.
pub(super) struct Decided<'a> {
    pub(super) client: Uuid,
    pub(super) by: &'a SessionRecord,
    /// The session opened; `None`: the person went back.
    pub(super) session: Option<Uuid>,
    pub(super) saml_id: &'a str,
    pub(super) relay_state: Option<&'a str>,
    pub(super) unspecified: bool,
}

/// The only key of `pem`, as declared.
pub(super) fn request_key(pem: &str) -> Result<PublicKey, CoreError> {
    let keys = PublicKey::all_from_pem(pem.as_bytes())
        .map_err(|e| CoreError::Invalid(format!("clé des demandes : {e}")))?;
    match <[PublicKey; 1]>::try_from(keys) {
        Ok([key]) => Ok(key),
        Err(_) => Err(CoreError::Invalid(
            "clé des demandes : un seul certificat ou une seule clé attendus (PEM)".into(),
        )),
    }
}
